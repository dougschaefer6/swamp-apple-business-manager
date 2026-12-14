/**
 * Read and administer an Apple Business Manager organization over the Apple
 * Business API — device inventory, Activation Lock status, device management
 * service assignment, blueprints and their membership, directory objects,
 * content, webhooks, device management commands, and the organization audit
 * log. Every write — device assignment and non-GET passthrough requests
 * included — previews by default (dryRun=true), and destructive writes also
 * need confirm=true.
 *
 * @module
 */
import { z } from "npm:zod@4.3.6";
import {
  apiFetch,
  type AppleBusinessGlobalArgs,
  AppleBusinessGlobalArgsSchema,
  type AppleResource,
  type ClientLogger,
  endpointProblems,
  fetchAllPages,
  flatten,
  importSigningKey,
  resolveApiUrl,
  tally,
} from "./_client.ts";
import {
  BLUEPRINT_RELATIONSHIPS,
  type BlueprintRelationship,
  buildBlueprintCreate,
  buildBlueprintLinkage,
  buildBlueprintUpdate,
  buildMdmCommand,
  buildWebhookCreate,
  buildWebhookPing,
  buildWebhookRedelivery,
  buildWebhookUpdate,
  DESTRUCTIVE_MDM_COMMANDS,
  MDM_COMMAND_TYPES,
  MDM_MAX_TARGETS,
  type MdmCommandType,
  redactBody,
  shouldSend,
  WEBHOOK_EVENT_TYPES,
} from "./_writes.ts";

/** Arguments shared by every method that reads a paged collection. */
const CollectionArgsSchema = z.object({
  limit: z.number().int().min(1).max(1000).default(100).describe(
    "Records per page. Apple defaults to 100 and caps most collections at 1000",
  ),
  maxPages: z.number().int().min(1).max(500).default(50).describe(
    "Page ceiling, so a large organization can't run unbounded",
  ),
  fields: z.string().default("").describe(
    "Comma-separated attribute names to return instead of the full record, e.g. serialNumber,productFamily,status",
  ),
  selector: z.string().default("").describe(
    'Optional CEL predicate filtered client-side over each flattened record, e.g. productFamily == "Mac" && status == "UNASSIGNED". Apple\'s collections have no server-side filtering',
  ),
});

type CollectionArgs = z.infer<typeof CollectionArgsSchema>;

/** Optional sparse-fieldset argument shared by the single-object reads. */
const FieldsArg = z.string().default("").describe(
  "Comma-separated attribute names to return instead of the full record",
);

/** Paging arguments shared by the linkage (member ID) reads. */
const LinkagePagingArgs = {
  limit: z.number().int().min(1).max(1000).default(1000).describe(
    "IDs per page; Apple caps linkage pages at 1000",
  ),
  maxPages: z.number().int().min(1).max(500).default(50).describe(
    "Page ceiling, so a very large container can't run unbounded",
  ),
};

/** Optional list of member IDs for a blueprint relationship. */
function IdListArg(description: string) {
  return z.array(z.string().min(1)).max(1000).default([]).describe(description);
}

/** Apple's undocumented ceiling on a webhook delivery query window. */
const MAX_DELIVERY_WINDOW_DAYS = 10;

/** Every write method previews by default; a live write must opt out. */
const DryRunArg = z.boolean().default(true).describe(
  "Default true: validate and record the exact request without sending it. Set false to send it",
);

/** Second key for destructive writes, on top of dryRun=false. */
const ConfirmArg = z.boolean().default(false).describe(
  "Must be true, together with dryRun=false, for a destructive write to be sent",
);

/**
 * Stable, instance-name-safe key for a free-form target (a name, URL, or set of
 * IDs): a short readable slug plus an FNV-1a hash of the full value, so two
 * different targets never share a name and the same target always gets one.
 */
export function targetKey(value: string | string[]): string {
  const text = Array.isArray(value) ? [...value].sort().join(",") : value;
  const hash = fnv1a(text);
  const slug =
    (Array.isArray(value)
      ? (value.length === 1 ? value[0] : `${value.length}-targets`)
      : value)
      .toLowerCase()
      .replace(/[^a-z0-9]+/g, "-")
      .replace(/^-+|-+$/g, "")
      .slice(0, 40);
  return slug ? `${slug}-${hash}` : hash;
}

/** 32-bit FNV-1a of `text` as 8 hex digits — a name key, not a secret hash. */
export function fnv1a(text: string): string {
  let h = 0x811c9dc5;
  for (let i = 0; i < text.length; i++) {
    h ^= text.charCodeAt(i);
    h = Math.imul(h, 0x01000193) >>> 0;
  }
  return h.toString(16).padStart(8, "0");
}

/**
 * Instance name for a passthrough write: method, path, and the sorted query
 * KEYS only. Nothing derived from a query value — not the value, not a hash of
 * it — is in the name, so a short value such as a PIN cannot be recovered from
 * it. Requests that differ only in values share a name; the latest version
 * wins, and every version keeps its own full (masked) request.
 */
export function requestRecordName(
  method: string,
  path: string,
  query: Record<string, string>,
): string {
  const keys = Object.keys(query).map(safeQueryKey).sort();
  return `mutation-request-${method.toLowerCase()}-${
    targetKey(keys.length > 0 ? `${path}?${keys.join("&")}` : path)
  }`;
}

/**
 * A query parameter name the passthrough accepts: letters, digits, and
 * `_ . - [ ]`. Anything else (an `=`, an encoded value smuggled into the key)
 * is refused, because keys appear in record names and log lines.
 */
const QUERY_KEY = /^[A-Za-z0-9_.\-\[\]]{1,100}$/;

/** A query key as it may appear in a name or log line; odd keys collapse. */
function safeQueryKey(k: string): string {
  return QUERY_KEY.test(k) ? k : "invalid-key";
}

/** The query as it appears in log lines: keys only, every value `***`. */
export function queryForLog(query?: Record<string, string>): string {
  const keys = Object.keys(query ?? {}).map(safeQueryKey);
  return keys.length > 0 ? `?${keys.map((k) => `${k}=***`).join("&")}` : "";
}

/** The context fields the collection helper reads. */
interface CollectContext {
  globalArgs: AppleBusinessGlobalArgs;
  signal?: AbortSignal;
  logger: ClientLogger;
  readResource?: (
    instanceName: string,
  ) => Promise<Record<string, unknown> | null>;
  createCelEnvironment: () => {
    parse: (expr: string) => (vars: Record<string, unknown>) => unknown;
  };
  writeResource: (
    specName: string,
    name: string,
    data: Record<string, unknown>,
  ) => Promise<{ name: string }>;
}

/**
 * Read every page of one collection, apply the optional CEL selector, and store
 * the result as a `collection` resource named after `kind`.
 */
async function collect(
  kind: string,
  path: string,
  fieldsKey: string,
  args: CollectionArgs,
  ctx: CollectContext,
): Promise<
  {
    dataHandles: Array<{ name: string }>;
    records: Array<Record<string, unknown>>;
  }
> {
  const query: Record<string, string | number | undefined> = {
    limit: args.limit,
  };
  if (args.fields) query[`fields[${fieldsKey}]`] = args.fields;

  const { resources, pages, truncated } = await fetchAllPages(
    ctx.globalArgs,
    path,
    { query, maxPages: args.maxPages, signal: ctx.signal, logger: ctx.logger },
  );

  let records = resources.map(flatten);
  const total = records.length;
  if (args.selector) {
    const predicate = ctx.createCelEnvironment().parse(args.selector);
    records = records.filter((r) => predicate(r) === true);
  }

  ctx.logger.info("Read {kept}/{total} {kind} across {pages} page(s)", {
    kept: records.length,
    total,
    kind,
    pages,
  });

  const handle = await ctx.writeResource("collection", `collection-${kind}`, {
    kind,
    count: records.length,
    matchedFrom: total,
    selector: args.selector,
    pages,
    truncated,
    // Stored records are masked like every other stored response.
    items: redactBody(records) as Array<Record<string, unknown>>,
    capturedAt: new Date().toISOString(),
  });
  return { dataHandles: [handle], records };
}

/**
 * `@dougschaefer/apple-business-manager` model — one Apple Business Manager
 * organization. Its reads sweep or fetch devices, management services, users,
 * groups, organizational units, apps, packages, blueprints, configurations,
 * webhooks and command executions, and drill into the IDs inside a group, unit
 * or blueprint. Its writes create and change blueprints and webhooks and send
 * device management commands, each recorded as a `mutation` resource and held
 * at a dry run until the caller opts out.
 */
export const model = {
  type: "@dougschaefer/apple-business-manager",
  version: "2026.12.14.2",
  globalArguments: AppleBusinessGlobalArgsSchema,
  upgrades: [
    {
      toVersion: "2026.12.14.1",
      description:
        "Adds single-object reads, membership drills, Activation Lock status, blueprint and webhook management, and device management commands; global arguments unchanged. " +
        "Behaviour changes for existing callers: assignDevices and unassignDevices now default to dryRun=true and need confirm=true to send; the request passthrough is dry-run by default for POST/PATCH/DELETE (recorded as a mutation, masked), needs confirm=true for every POST/PATCH/DELETE, refuses a GET body, and only accepts literal /v1/ paths on the https apiBaseUrl origin (no encoded dots or slashes, backslashes, or control characters); webhook URLs must be https;" +
        " dry runs are stored under a -dryrun instance name and create/command/assignment records are keyed by target; 5xx is no longer retried for POST/PATCH; deleteBlueprint/deleteWebhook treat 404 as already gone; createWebhook needs confirm=true; createBlueprint needs confirm=true when it seeds devices, users, or groups; updateBlueprintMembers add needs confirm=true like remove;" +
        " updateWebhook needs confirm=true to change the url, eventTypes, or secret, or to set enabled=false; stored request, response, query, and read records mask values under secret-looking keys per the README rule (keyId/keyType/booleans exempt); record names and log lines never contain query values (names use method, path, and query keys only); errors never carry body text outside Apple's errors envelope, and scrub sent values from envelope detail; requests never follow redirects; the cached token is keyed by apiBaseUrl too; mutation records store the query;" +
        " tokenUrl and apiBaseUrl are pinned to Apple's https origins unless allowNonAppleEndpoints=true; activity records no longer store Apple's presigned downloadUrl (it grants access by itself) — downloadHost and downloadExpiresAt replace it, and the passthrough masks downloadUrl",
      upgradeAttributes: (old: Record<string, unknown>) => old,
    },
    {
      toVersion: "2026.12.14.2",
      description:
        "License metadata only. No change to globalArguments, methods or resource data.",
      upgradeAttributes: (old: Record<string, unknown>) => old,
    },
  ],

  resources: {
    org: {
      description:
        "Organization rollup — device totals by product family, status, and purchase source, plus device management service inventory",
      schema: z.object({
        apiBaseUrl: z.string(),
        deviceCount: z.number(),
        devicesByProductFamily: z.record(z.string(), z.number()),
        devicesByStatus: z.record(z.string(), z.number()),
        devicesByPurchaseSource: z.record(z.string(), z.number()),
        mdmServiceCount: z.number(),
        mdmServices: z.array(z.unknown()),
        unassignedDeviceCount: z.number(),
        truncated: z.boolean(),
        capturedAt: z.iso.datetime(),
      }),
      lifetime: "30d",
      garbageCollection: 20,
    },
    collection: {
      description:
        "A list of one kind of Apple Business object (devices, device management services, blueprints, configurations, users, user groups, organizational units, apps, packages, webhooks, webhook deliveries) or the member IDs inside one container",
      schema: z.object({
        kind: z.string(),
        count: z.number(),
        matchedFrom: z.number(),
        selector: z.string(),
        pages: z.number(),
        truncated: z.boolean(),
        items: z.array(z.unknown()),
        capturedAt: z.iso.datetime(),
      }),
      lifetime: "30d",
      garbageCollection: 10,
    },
    detail: {
      description:
        "Single-object drill-down (one device, its AppleCare coverage, Activation Lock status, or assigned device management service; one management service, enrolled device, user, user group, organizational unit, app, package, blueprint, configuration, webhook, or device management command execution)",
      schema: z.object({
        kind: z.string(),
        id: z.string(),
        data: z.unknown(),
        truncated: z.boolean().optional(),
        capturedAt: z.iso.datetime(),
      }),
      lifetime: "30d",
      garbageCollection: 10,
    },
    activity: {
      description:
        "An assign or unassign device activity — Apple processes these asynchronously, so status and subStatus advance after creation",
      schema: z.object({
        activityId: z.string(),
        activityType: z.string(),
        mdmServerId: z.string(),
        deviceIds: z.array(z.string()),
        status: z.string(),
        subStatus: z.string(),
        createdDateTime: z.string(),
        completedDateTime: z.string(),
        downloadHost: z.string().describe(
          "Host of Apple's presigned result-log URL, empty until it exists. The URL itself grants access, so it is never stored",
        ),
        downloadExpiresAt: z.string().describe(
          "When that presigned URL expires (ISO-8601), when the URL says; empty otherwise",
        ),
        capturedAt: z.iso.datetime(),
      }),
      lifetime: "90d",
      garbageCollection: 50,
    },
    auditEvents: {
      description:
        "A window of the organization audit log, covering device, account, domain, subscription, and API-account events",
      schema: z.object({
        startTimestamp: z.string(),
        endTimestamp: z.string(),
        count: z.number(),
        eventsByType: z.record(z.string(), z.number()),
        items: z.array(z.unknown()),
        truncated: z.boolean(),
        capturedAt: z.iso.datetime(),
      }),
      lifetime: "90d",
      garbageCollection: 20,
    },
    mutation: {
      description:
        "One write request — a blueprint, blueprint membership, webhook, device management command, device assignment, or passthrough write. A dry run records the exact request it would send with executed=false under a name ending -dryrun, so it never supersedes the live record; a live run adds Apple's status and response. " +
        "Record names and log lines never contain query values. In the stored request, response, and query, values of secret-looking keys (see the README's masking rule: secret, password, token, credential, assertion, auth, cookie, signature, pin, passcode and compounds such as apikey or accesstoken) are stored as ***; keyId, keyType, and booleans are exempt",
      schema: z.object({
        operation: z.string(),
        method: z.string(),
        path: z.string(),
        query: z.record(z.string(), z.unknown()).optional().describe(
          "Query parameters sent with the request (secret-named ones masked)",
        ),
        dryRun: z.boolean(),
        executed: z.boolean(),
        request: z.unknown(),
        status: z.number(),
        data: z.unknown(),
        capturedAt: z.iso.datetime(),
      }),
      lifetime: "90d",
      garbageCollection: 50,
    },
    response: {
      description: "Raw response from the generic authenticated passthrough",
      schema: z.object({
        method: z.string(),
        path: z.string(),
        status: z.number(),
        data: z.unknown(),
        capturedAt: z.iso.datetime(),
      }),
      lifetime: "7d",
      garbageCollection: 10,
    },
  },

  checks: {
    credentialsConfigured: {
      description:
        "Confirm the Client ID, Key ID, and private key are all set and the key parses as EC P-256",
      labels: ["policy"],
      execute: async (
        context: { globalArgs: Record<string, unknown> },
      ): Promise<{ pass: boolean; errors?: string[] }> => {
        // Read the raw values rather than the parsed schema, so a missing
        // field is reported as missing instead of silently taking a default.
        const g = context.globalArgs as Partial<AppleBusinessGlobalArgs>;
        const errors: string[] = [];
        if (!g.clientId) {
          errors.push(
            "clientId is empty — copy it from Apple Business Manager under Preferences > API",
          );
        } else if (!/^(BUSINESSAPI|SCHOOLAPI)\./.test(g.clientId)) {
          errors.push(
            `clientId "${g.clientId}" does not start with BUSINESSAPI. or SCHOOLAPI. — check it was copied whole`,
          );
        }
        if (!g.keyId) errors.push("keyId is empty");
        if (!g.privateKey) {
          errors.push(
            "privateKey is empty — wire it to vault, e.g. ${{ vault.get(apple-business, abm-private-key) }}",
          );
        } else {
          try {
            await importSigningKey(g.privateKey);
          } catch (err) {
            errors.push(err instanceof Error ? err.message : String(err));
          }
        }
        errors.push(...endpointProblems({
          tokenUrl: g.tokenUrl ?? "https://account.apple.com/auth/oauth2/token",
          apiBaseUrl: g.apiBaseUrl ?? "https://api-business.apple.com",
          allowNonAppleEndpoints: g.allowNonAppleEndpoints ?? false,
        }));
        return errors.length > 0 ? { pass: false, errors } : { pass: true };
      },
    },
  },

  methods: {
    testConnection: {
      description:
        "Mint an access token and read one device, proving the credentials and the API account's role both work. Deliberately a method rather than a pre-flight check: checks run ahead of every method, and on a cold cache this is the call that spends a token mint — the scarcest thing in this API. Run it when you want to prove connectivity, not on every operation.",
      arguments: z.object({}),
      execute: async (
        _args: Record<string, never>,
        ctx: CollectContext,
      ): Promise<{ dataHandles: Array<{ name: string }> }> => {
        const { status, data } = await apiFetch(
          ctx.globalArgs,
          "GET",
          "/v1/orgDevices",
          { query: { limit: 1 }, signal: ctx.signal, logger: ctx.logger },
        );
        const first = (data as { data?: AppleResource[] })?.data?.[0];
        ctx.logger.info("Connected to {apiBaseUrl} as {clientId}", {
          apiBaseUrl: ctx.globalArgs.apiBaseUrl,
          clientId: ctx.globalArgs.clientId,
        });
        const handle = await ctx.writeResource("response", "response-latest", {
          method: "GET",
          path: "/v1/orgDevices",
          status,
          data: { reachable: true, sampleDeviceId: first?.id ?? null },
          capturedAt: new Date().toISOString(),
        });
        return { dataHandles: [handle] };
      },
    },

    sync: {
      description:
        "Roll up the whole organization in one call — every device tallied by product family, status, and purchase source, alongside the device management service inventory (Apple returns no per-service device count; use listMdmServiceDevices for that). The cheapest way to see fleet shape and spot devices sitting unassigned.",
      arguments: z.object({
        maxPages: z.number().int().min(1).max(500).default(50).describe(
          "Page ceiling while sweeping devices",
        ),
        limit: z.number().int().min(1).max(1000).default(1000).describe(
          "Devices per page while sweeping",
        ),
      }),
      execute: async (
        args: { maxPages: number; limit: number },
        ctx: CollectContext,
      ): Promise<{ dataHandles: Array<{ name: string }> }> => {
        const g = ctx.globalArgs;
        const [devicePage, servicePage] = await Promise.all([
          fetchAllPages(g, "/v1/orgDevices", {
            query: { limit: args.limit },
            maxPages: args.maxPages,
            signal: ctx.signal,
            logger: ctx.logger,
          }),
          fetchAllPages(g, "/v1/mdmServers", {
            query: { limit: 100 },
            maxPages: 20,
            signal: ctx.signal,
            logger: ctx.logger,
          }),
        ]);

        const devices = devicePage.resources.map(flatten);
        const services = servicePage.resources.map(flatten);
        const byStatus = tally(devices, "status");

        ctx.logger.info(
          "Organization holds {devices} device(s) across {services} device management service(s)",
          { devices: devices.length, services: services.length },
        );

        const handle = await ctx.writeResource("org", "org-summary", {
          apiBaseUrl: g.apiBaseUrl,
          deviceCount: devices.length,
          devicesByProductFamily: tally(devices, "productFamily"),
          devicesByStatus: byStatus,
          devicesByPurchaseSource: tally(devices, "purchaseSourceType"),
          mdmServiceCount: services.length,
          mdmServices: redactBody(services) as unknown[],
          unassignedDeviceCount: byStatus["UNASSIGNED"] ?? 0,
          truncated: devicePage.truncated || servicePage.truncated,
          capturedAt: new Date().toISOString(),
        });
        return { dataHandles: [handle] };
      },
    },

    listDevices: {
      description:
        "List every device the organization owns, with serial number, model, product family, purchase source, MAC addresses, and assignment status. Use `selector` to narrow — the Apple collection accepts no server-side filters.",
      arguments: CollectionArgsSchema,
      execute: async (
        args: CollectionArgs,
        ctx: CollectContext,
      ): Promise<{ dataHandles: Array<{ name: string }> }> => {
        const { dataHandles } = await collect(
          "orgDevices",
          "/v1/orgDevices",
          "orgDevices",
          args,
          ctx,
        );
        return { dataHandles };
      },
    },

    getDevice: {
      description:
        "Read one device by its Apple Business Manager device ID (for organization devices this is the serial number).",
      arguments: z.object({
        deviceId: z.string().min(1).describe("Device ID / serial number"),
        fields: z.string().default("").describe(
          "Comma-separated attribute names to return instead of the full record",
        ),
      }),
      execute: async (
        args: { deviceId: string; fields: string },
        ctx: CollectContext,
      ): Promise<{ dataHandles: Array<{ name: string }> }> => {
        const handle = await getOne(
          "orgDevice",
          `/v1/orgDevices/${encodeURIComponent(args.deviceId)}`,
          "orgDevices",
          args.deviceId,
          args.fields,
          `detail-device-${args.deviceId}`,
          ctx,
        );
        return { dataHandles: [handle] };
      },
    },

    getDeviceCoverage: {
      description:
        "Read AppleCare coverage for one device — plan, status, payment type, and coverage dates. Useful for warranty reporting across a deployed fleet.",
      arguments: z.object({
        deviceId: z.string().min(1).describe("Device ID / serial number"),
        limit: z.number().int().min(1).max(1000).default(100),
      }),
      execute: async (
        args: { deviceId: string; limit: number },
        ctx: CollectContext,
      ): Promise<{ dataHandles: Array<{ name: string }> }> => {
        const { resources, truncated } = await fetchAllPages(
          ctx.globalArgs,
          `/v1/orgDevices/${
            encodeURIComponent(args.deviceId)
          }/appleCareCoverage`,
          {
            query: { limit: args.limit },
            maxPages: 10,
            signal: ctx.signal,
            logger: ctx.logger,
          },
        );
        ctx.logger.info(
          "Read {count} AppleCare coverage record(s) for {id}{partial}",
          {
            count: resources.length,
            id: args.deviceId,
            partial: truncated ? " (truncated at the page ceiling)" : "",
          },
        );
        const handle = await ctx.writeResource(
          "detail",
          `detail-coverage-${args.deviceId}`,
          {
            kind: "appleCareCoverage",
            id: args.deviceId,
            data: redactBody(resources.map(flatten)),
            truncated,
            capturedAt: new Date().toISOString(),
          },
        );
        return { dataHandles: [handle] };
      },
    },

    getAssignedService: {
      description:
        "Read the device management service a device is currently assigned to, returning the full service record rather than just its ID.",
      arguments: z.object({
        deviceId: z.string().min(1).describe("Device ID / serial number"),
      }),
      execute: async (
        args: { deviceId: string },
        ctx: CollectContext,
      ): Promise<{ dataHandles: Array<{ name: string }> }> => {
        const handle = await getOne(
          "assignedServer",
          `/v1/orgDevices/${encodeURIComponent(args.deviceId)}/assignedServer`,
          "",
          args.deviceId,
          "",
          `detail-assignedservice-${args.deviceId}`,
          ctx,
        );
        return { dataHandles: [handle] };
      },
    },

    listMdmServices: {
      description:
        "List the organization's device management services — MDM servers, Apple Configurator instances, and Apple's own MDM — with name, type, and created/updated times. Apple returns no per-service device count; read `count` from listMdmServiceDevices for that.",
      arguments: CollectionArgsSchema,
      execute: async (
        args: CollectionArgs,
        ctx: CollectContext,
      ): Promise<{ dataHandles: Array<{ name: string }> }> => {
        const { dataHandles } = await collect(
          "mdmServers",
          "/v1/mdmServers",
          "mdmServers",
          args,
          ctx,
        );
        return { dataHandles };
      },
    },

    getMdmService: {
      description: "Read one device management service by ID.",
      arguments: z.object({
        mdmServerId: z.string().min(1).describe("Device management service ID"),
      }),
      execute: async (
        args: { mdmServerId: string },
        ctx: CollectContext,
      ): Promise<{ dataHandles: Array<{ name: string }> }> => {
        const handle = await getOne(
          "mdmServer",
          `/v1/mdmServers/${encodeURIComponent(args.mdmServerId)}`,
          "",
          args.mdmServerId,
          "",
          `detail-mdmservice-${args.mdmServerId}`,
          ctx,
        );
        return { dataHandles: [handle] };
      },
    },

    listMdmServiceDevices: {
      description:
        "List the device IDs currently assigned to one device management service. Returns linkage records, so pair it with listDevices when you need full device attributes.",
      arguments: z.object({
        mdmServerId: z.string().min(1).describe("Device management service ID"),
        limit: z.number().int().min(1).max(1000).default(1000),
        maxPages: z.number().int().min(1).max(500).default(50),
      }),
      execute: async (
        args: { mdmServerId: string; limit: number; maxPages: number },
        ctx: CollectContext,
      ): Promise<{ dataHandles: Array<{ name: string }> }> => {
        const { resources, pages, truncated } = await fetchAllPages(
          ctx.globalArgs,
          `/v1/mdmServers/${
            encodeURIComponent(args.mdmServerId)
          }/relationships/devices`,
          {
            query: { limit: args.limit },
            maxPages: args.maxPages,
            signal: ctx.signal,
            logger: ctx.logger,
          },
        );
        const items = resources.map((r) => ({ id: r.id, type: r.type }));
        ctx.logger.info(
          "Service {id} holds {count} device(s) across {pages} page(s)",
          { id: args.mdmServerId, count: items.length, pages },
        );
        const handle = await ctx.writeResource(
          "collection",
          `collection-mdmservice-devices-${args.mdmServerId}`,
          {
            kind: "mdmServerDevices",
            count: items.length,
            matchedFrom: items.length,
            selector: "",
            pages,
            truncated,
            items,
            capturedAt: new Date().toISOString(),
          },
        );
        return { dataHandles: [handle] };
      },
    },

    assignDevices: {
      description:
        "Assign devices to a device management service, moving them off whatever service holds them now. WRITES to the organization: dryRun defaults to true and only records the request; sending needs dryRun=false and confirm=true. Apple queues the batch asynchronously and returns an activity ID — poll it with getActivity.",
      arguments: z.object({
        mdmServerId: z.string().min(1).describe(
          "Device management service to assign the devices to",
        ),
        deviceIds: z.array(z.string().min(1)).min(1).max(1000).describe(
          "Device IDs / serial numbers to assign",
        ),
        dryRun: DryRunArg,
        confirm: ConfirmArg,
      }),
      execute: async (
        args: {
          mdmServerId: string;
          deviceIds: string[];
          dryRun: boolean;
          confirm: boolean;
        },
        ctx: CollectContext,
      ): Promise<{ dataHandles: Array<{ name: string }> }> => {
        const handle = await createActivity(
          "ASSIGN_DEVICES",
          args.mdmServerId,
          args.deviceIds,
          { dryRun: args.dryRun, confirm: args.confirm },
          ctx,
        );
        return { dataHandles: [handle] };
      },
    },

    unassignDevices: {
      description:
        "Unassign devices from a device management service, returning them to the unassigned pool. WRITES to the organization: dryRun defaults to true and only records the request; sending needs dryRun=false and confirm=true. Asynchronous like assignDevices — poll the returned activity ID with getActivity.",
      arguments: z.object({
        mdmServerId: z.string().min(1).describe(
          "Device management service to unassign the devices from",
        ),
        deviceIds: z.array(z.string().min(1)).min(1).max(1000).describe(
          "Device IDs / serial numbers to unassign",
        ),
        dryRun: DryRunArg,
        confirm: ConfirmArg,
      }),
      execute: async (
        args: {
          mdmServerId: string;
          deviceIds: string[];
          dryRun: boolean;
          confirm: boolean;
        },
        ctx: CollectContext,
      ): Promise<{ dataHandles: Array<{ name: string }> }> => {
        const handle = await createActivity(
          "UNASSIGN_DEVICES",
          args.mdmServerId,
          args.deviceIds,
          { dryRun: args.dryRun, confirm: args.confirm },
          ctx,
        );
        return { dataHandles: [handle] };
      },
    },

    getActivity: {
      description:
        "Read an assign or unassign activity by ID to see whether it completed. When Apple finishes processing, Apple offers a presigned URL for the per-device CSV result log; because that URL grants access by itself, only its host and expiry are stored (downloadHost, downloadExpiresAt) — fetch the log from Apple Business Manager or a fresh getActivity call outside stored data.",
      arguments: z.object({
        activityId: z.string().min(1).describe(
          "Activity ID returned by assignDevices or unassignDevices",
        ),
      }),
      execute: async (
        args: { activityId: string },
        ctx: CollectContext,
      ): Promise<{ dataHandles: Array<{ name: string }> }> => {
        const { data } = await apiFetch(
          ctx.globalArgs,
          "GET",
          `/v1/orgDeviceActivities/${encodeURIComponent(args.activityId)}`,
          { signal: ctx.signal, logger: ctx.logger },
        );
        const record = (data as { data?: AppleResource })?.data;
        const attrs = record?.attributes ?? {};
        // Apple's activity record does not echo the batch, so carry the
        // service and device list forward from what createActivity stored.
        const prior = await ctx.readResource?.(`activity-${args.activityId}`)
          .catch(() => null) ?? null;
        const rel = record?.relationships as
          | { mdmServer?: { data?: { id?: string } } }
          | undefined;
        const mdmServerId = typeof prior?.mdmServerId === "string" &&
            prior.mdmServerId
          ? prior.mdmServerId
          : rel?.mdmServer?.data?.id ?? "";
        const deviceIds = Array.isArray(prior?.deviceIds)
          ? (prior.deviceIds as unknown[]).map(String)
          : [];
        ctx.logger.info("Activity {id} is {status} / {subStatus}", {
          id: args.activityId,
          status: String(attrs.status ?? "UNKNOWN"),
          subStatus: String(attrs.subStatus ?? "UNKNOWN"),
        });
        const handle = await ctx.writeResource(
          "activity",
          `activity-${args.activityId}`,
          {
            activityId: args.activityId,
            activityType: String(
              attrs.activityType ?? prior?.activityType ?? "",
            ),
            mdmServerId,
            deviceIds,
            status: String(attrs.status ?? ""),
            subStatus: String(attrs.subStatus ?? ""),
            createdDateTime: String(attrs.createdDateTime ?? ""),
            completedDateTime: String(attrs.completedDateTime ?? ""),
            ...describeDownloadUrl(attrs.downloadUrl),
            capturedAt: new Date().toISOString(),
          },
        );
        return { dataHandles: [handle] };
      },
    },

    listEnrolledDevices: {
      description:
        "List devices enrolled in Apple's own device management service. Distinct from listDevices, which covers everything the organization owns regardless of who manages it.",
      arguments: CollectionArgsSchema,
      execute: async (
        args: CollectionArgs,
        ctx: CollectContext,
      ): Promise<{ dataHandles: Array<{ name: string }> }> => {
        const { dataHandles } = await collect(
          "mdmDevices",
          "/v1/mdmDevices",
          "mdmDevices",
          args,
          ctx,
        );
        return { dataHandles };
      },
    },

    getEnrolledDeviceDetail: {
      description:
        "Read hardware and posture detail for a device enrolled in Apple's device management service — OS version, storage, last check-in, FileVault and firewall state, lock and erase status.",
      arguments: z.object({
        deviceId: z.string().min(1).describe("Enrolled device ID"),
        fields: z.string().default(""),
      }),
      execute: async (
        args: { deviceId: string; fields: string },
        ctx: CollectContext,
      ): Promise<{ dataHandles: Array<{ name: string }> }> => {
        const handle = await getOne(
          "mdmDeviceDetail",
          `/v1/mdmDevices/${encodeURIComponent(args.deviceId)}/details`,
          "mdmDeviceDetails",
          args.deviceId,
          args.fields,
          `detail-enrolled-${args.deviceId}`,
          ctx,
        );
        return { dataHandles: [handle] };
      },
    },

    listBlueprints: {
      description:
        "List declarative device configuration blueprints, with status and whether app licences are short for the devices assigned.",
      arguments: CollectionArgsSchema,
      execute: async (
        args: CollectionArgs,
        ctx: CollectContext,
      ): Promise<{ dataHandles: Array<{ name: string }> }> => {
        const { dataHandles } = await collect(
          "blueprints",
          "/v1/blueprints",
          "blueprints",
          args,
          ctx,
        );
        return { dataHandles };
      },
    },

    listConfigurations: {
      description:
        "List the settings payloads that blueprints reference, by type and platform.",
      arguments: CollectionArgsSchema,
      execute: async (
        args: CollectionArgs,
        ctx: CollectContext,
      ): Promise<{ dataHandles: Array<{ name: string }> }> => {
        const { dataHandles } = await collect(
          "configurations",
          "/v1/configurations",
          "configurations",
          args,
          ctx,
        );
        return { dataHandles };
      },
    },

    listUsers: {
      description:
        "List managed Apple Accounts in the organization, with status, role and organizational-unit mappings, and directory attributes. Needs an API account role that covers people management.",
      arguments: CollectionArgsSchema,
      execute: async (
        args: CollectionArgs,
        ctx: CollectContext,
      ): Promise<{ dataHandles: Array<{ name: string }> }> => {
        const { dataHandles } = await collect(
          "users",
          "/v1/users",
          "users",
          args,
          ctx,
        );
        return { dataHandles };
      },
    },

    listUserGroups: {
      description: "List user groups, with type and status.",
      arguments: CollectionArgsSchema,
      execute: async (
        args: CollectionArgs,
        ctx: CollectContext,
      ): Promise<{ dataHandles: Array<{ name: string }> }> => {
        const { dataHandles } = await collect(
          "userGroups",
          "/v1/userGroups",
          "userGroups",
          args,
          ctx,
        );
        return { dataHandles };
      },
    },

    listOrganizationalUnits: {
      description:
        "List organizational units — the locations and sites that scope roles and device assignment.",
      arguments: CollectionArgsSchema,
      execute: async (
        args: CollectionArgs,
        ctx: CollectContext,
      ): Promise<{ dataHandles: Array<{ name: string }> }> => {
        const { dataHandles } = await collect(
          "organizationalUnits",
          "/v1/organizationalUnits",
          "organizationalUnits",
          args,
          ctx,
        );
        return { dataHandles };
      },
    },

    listApps: {
      description:
        "List apps available to the organization through Apps and Books.",
      arguments: CollectionArgsSchema,
      execute: async (
        args: CollectionArgs,
        ctx: CollectContext,
      ): Promise<{ dataHandles: Array<{ name: string }> }> => {
        const { dataHandles } = await collect(
          "apps",
          "/v1/apps",
          "apps",
          args,
          ctx,
        );
        return { dataHandles };
      },
    },

    listPackages: {
      description: "List packages available to the organization.",
      arguments: CollectionArgsSchema,
      execute: async (
        args: CollectionArgs,
        ctx: CollectContext,
      ): Promise<{ dataHandles: Array<{ name: string }> }> => {
        const { dataHandles } = await collect(
          "packages",
          "/v1/packages",
          "packages",
          args,
          ctx,
        );
        return { dataHandles };
      },
    },

    auditEvents: {
      description:
        "Read the organization audit log for a time window — devices added, released, assigned and unassigned, account and role changes, domain changes, and API account key events. Apple requires both window bounds and pages this collection by cursor.",
      arguments: z.object({
        startTimestamp: z.string().default("").describe(
          "ISO-8601 window start. Defaults to `days` ago when left empty",
        ),
        endTimestamp: z.string().default("").describe(
          "ISO-8601 window end. Defaults to now when left empty",
        ),
        days: z.number().int().min(1).max(365).default(7).describe(
          "Window size used when startTimestamp is empty",
        ),
        eventType: z.string().default("").describe(
          "Optional filter[type] value, e.g. DEVICE_ASSIGNED_TO_SERVER",
        ),
        actorId: z.string().default("").describe("Optional filter[actorId]"),
        subjectId: z.string().default("").describe(
          "Optional filter[subjectId]",
        ),
        limit: z.number().int().min(1).max(1000).default(1000),
        maxPages: z.number().int().min(1).max(500).default(50),
      }),
      execute: async (
        args: {
          startTimestamp: string;
          endTimestamp: string;
          days: number;
          eventType: string;
          actorId: string;
          subjectId: string;
          limit: number;
          maxPages: number;
        },
        ctx: CollectContext,
      ): Promise<{ dataHandles: Array<{ name: string }> }> => {
        const end = args.endTimestamp || new Date().toISOString();
        const start = args.startTimestamp ||
          new Date(Date.now() - args.days * 86400_000).toISOString();

        const query: Record<string, string | number | undefined> = {
          "filter[startTimestamp]": start,
          "filter[endTimestamp]": end,
          limit: args.limit,
        };
        if (args.eventType) query["filter[type]"] = args.eventType;
        if (args.actorId) query["filter[actorId]"] = args.actorId;
        if (args.subjectId) query["filter[subjectId]"] = args.subjectId;

        const { resources, truncated } = await fetchAllPages(
          ctx.globalArgs,
          "/v1/auditEvents",
          {
            query,
            maxPages: args.maxPages,
            signal: ctx.signal,
            logger: ctx.logger,
          },
        );
        const items = resources.map(flatten);
        ctx.logger.info(
          "Read {count} audit event(s) between {start} and {end}",
          {
            count: items.length,
            start,
            end,
          },
        );

        const handle = await ctx.writeResource(
          "auditEvents",
          "auditevents-window",
          {
            startTimestamp: start,
            endTimestamp: end,
            count: items.length,
            eventsByType: tally(items, "type"),
            items: redactBody(items),
            truncated,
            capturedAt: new Date().toISOString(),
          },
        );
        return { dataHandles: [handle] };
      },
    },

    getActivationLockStatus: {
      description:
        "Read whether one organization device is Activation Locked, and by what — its device management service (MDM), a personal Apple Account (USER), or nothing (NONE). Check it before reassigning, reselling, or offboarding a device, since a USER lock blocks reuse.",
      arguments: z.object({
        deviceId: z.string().min(1).describe("Device ID / serial number"),
      }),
      execute: async (
        args: { deviceId: string },
        ctx: CollectContext,
      ): Promise<{ dataHandles: Array<{ name: string }> }> => {
        const handle = await getOne(
          "activationLockStatus",
          `/v1/orgDevices/${
            encodeURIComponent(args.deviceId)
          }/activationLockStatus`,
          "",
          args.deviceId,
          "",
          `detail-activationlock-${args.deviceId}`,
          ctx,
        );
        return { dataHandles: [handle] };
      },
    },

    getUser: {
      description:
        "Read one managed Apple Account by user ID — name, status, email, role and organizational-unit mappings, and directory attributes.",
      arguments: z.object({
        userId: z.string().min(1).describe("User ID"),
        fields: FieldsArg,
      }),
      execute: async (
        args: { userId: string; fields: string },
        ctx: CollectContext,
      ): Promise<{ dataHandles: Array<{ name: string }> }> => {
        const handle = await getOne(
          "user",
          `/v1/users/${encodeURIComponent(args.userId)}`,
          "users",
          args.userId,
          args.fields,
          `detail-user-${args.userId}`,
          ctx,
        );
        return { dataHandles: [handle] };
      },
    },

    getUserGroup: {
      description:
        "Read one user group by ID — name, type, status, owning organizational unit, and member count.",
      arguments: z.object({
        userGroupId: z.string().min(1).describe("User group ID"),
        fields: FieldsArg,
      }),
      execute: async (
        args: { userGroupId: string; fields: string },
        ctx: CollectContext,
      ): Promise<{ dataHandles: Array<{ name: string }> }> => {
        const handle = await getOne(
          "userGroup",
          `/v1/userGroups/${encodeURIComponent(args.userGroupId)}`,
          "userGroups",
          args.userGroupId,
          args.fields,
          `detail-usergroup-${args.userGroupId}`,
          ctx,
        );
        return { dataHandles: [handle] };
      },
    },

    getOrganizationalUnit: {
      description: "Read one organizational unit by ID.",
      arguments: z.object({
        organizationalUnitId: z.string().min(1).describe(
          "Organizational unit ID",
        ),
        fields: FieldsArg,
      }),
      execute: async (
        args: { organizationalUnitId: string; fields: string },
        ctx: CollectContext,
      ): Promise<{ dataHandles: Array<{ name: string }> }> => {
        const handle = await getOne(
          "organizationalUnit",
          `/v1/organizationalUnits/${
            encodeURIComponent(args.organizationalUnitId)
          }`,
          "organizationalUnits",
          args.organizationalUnitId,
          args.fields,
          `detail-ou-${args.organizationalUnitId}`,
          ctx,
        );
        return { dataHandles: [handle] };
      },
    },

    getApp: {
      description:
        "Read one app by ID — name, bundle ID, version, supported OS, and whether it is a custom app.",
      arguments: z.object({
        appId: z.string().min(1).describe("App ID"),
        fields: FieldsArg,
      }),
      execute: async (
        args: { appId: string; fields: string },
        ctx: CollectContext,
      ): Promise<{ dataHandles: Array<{ name: string }> }> => {
        const handle = await getOne(
          "app",
          `/v1/apps/${encodeURIComponent(args.appId)}`,
          "apps",
          args.appId,
          args.fields,
          `detail-app-${args.appId}`,
          ctx,
        );
        return { dataHandles: [handle] };
      },
    },

    getPackage: {
      description:
        "Read one package by ID — name, URL, hash, bundle IDs, and version.",
      arguments: z.object({
        packageId: z.string().min(1).describe("Package ID"),
        fields: FieldsArg,
      }),
      execute: async (
        args: { packageId: string; fields: string },
        ctx: CollectContext,
      ): Promise<{ dataHandles: Array<{ name: string }> }> => {
        const handle = await getOne(
          "package",
          `/v1/packages/${encodeURIComponent(args.packageId)}`,
          "packages",
          args.packageId,
          args.fields,
          `detail-package-${args.packageId}`,
          ctx,
        );
        return { dataHandles: [handle] };
      },
    },

    getBlueprint: {
      description:
        "Read one blueprint by ID — name, description, status, and whether its app licences fall short. Use listBlueprintMembers for what it targets.",
      arguments: z.object({
        blueprintId: z.string().min(1).describe("Blueprint ID"),
        fields: FieldsArg,
      }),
      execute: async (
        args: { blueprintId: string; fields: string },
        ctx: CollectContext,
      ): Promise<{ dataHandles: Array<{ name: string }> }> => {
        const handle = await getOne(
          "blueprint",
          `/v1/blueprints/${encodeURIComponent(args.blueprintId)}`,
          "blueprints",
          args.blueprintId,
          args.fields,
          `detail-blueprint-${args.blueprintId}`,
          ctx,
        );
        return { dataHandles: [handle] };
      },
    },

    getConfiguration: {
      description:
        "Read one configuration by ID — type, name, target platforms, and its custom settings values.",
      arguments: z.object({
        configurationId: z.string().min(1).describe("Configuration ID"),
        fields: FieldsArg,
      }),
      execute: async (
        args: { configurationId: string; fields: string },
        ctx: CollectContext,
      ): Promise<{ dataHandles: Array<{ name: string }> }> => {
        const handle = await getOne(
          "configuration",
          `/v1/configurations/${encodeURIComponent(args.configurationId)}`,
          "configurations",
          args.configurationId,
          args.fields,
          `detail-configuration-${args.configurationId}`,
          ctx,
        );
        return { dataHandles: [handle] };
      },
    },

    listUserGroupMembers: {
      description:
        "List the user IDs in one user group. Returns linkage records, so pair it with getUser or listUsers for full user attributes.",
      arguments: z.object({
        userGroupId: z.string().min(1).describe("User group ID"),
        ...LinkagePagingArgs,
      }),
      execute: async (
        args: { userGroupId: string; limit: number; maxPages: number },
        ctx: CollectContext,
      ): Promise<{ dataHandles: Array<{ name: string }> }> => {
        const handle = await collectLinkage(
          "userGroupUsers",
          `/v1/userGroups/${
            encodeURIComponent(args.userGroupId)
          }/relationships/users`,
          `collection-usergroup-users-${args.userGroupId}`,
          args,
          ctx,
        );
        return { dataHandles: [handle] };
      },
    },

    listOrganizationalUnitUsers: {
      description:
        "List the user IDs in one organizational unit. Returns linkage records, so pair it with getUser or listUsers for full user attributes.",
      arguments: z.object({
        organizationalUnitId: z.string().min(1).describe(
          "Organizational unit ID",
        ),
        ...LinkagePagingArgs,
      }),
      execute: async (
        args: { organizationalUnitId: string; limit: number; maxPages: number },
        ctx: CollectContext,
      ): Promise<{ dataHandles: Array<{ name: string }> }> => {
        const handle = await collectLinkage(
          "organizationalUnitUsers",
          `/v1/organizationalUnits/${
            encodeURIComponent(args.organizationalUnitId)
          }/relationships/users`,
          `collection-ou-users-${args.organizationalUnitId}`,
          args,
          ctx,
        );
        return { dataHandles: [handle] };
      },
    },

    listBlueprintMembers: {
      description:
        "List the IDs a blueprint targets for one relationship — its apps, configurations, packages, org devices, users, or user groups. Returns linkage records; pair them with the matching get or list method for attributes.",
      arguments: z.object({
        blueprintId: z.string().min(1).describe("Blueprint ID"),
        relationship: z.enum(BLUEPRINT_RELATIONSHIPS).describe(
          "Which relationship to read: apps, configurations, packages, orgDevices, users, or userGroups",
        ),
        ...LinkagePagingArgs,
      }),
      execute: async (
        args: {
          blueprintId: string;
          relationship: BlueprintRelationship;
          limit: number;
          maxPages: number;
        },
        ctx: CollectContext,
      ): Promise<{ dataHandles: Array<{ name: string }> }> => {
        const handle = await collectLinkage(
          `blueprint-${args.relationship}`,
          `/v1/blueprints/${
            encodeURIComponent(args.blueprintId)
          }/relationships/${args.relationship}`,
          `collection-blueprint-${args.relationship}-${args.blueprintId}`,
          args,
          ctx,
        );
        return { dataHandles: [handle] };
      },
    },

    createBlueprint: {
      description:
        "Create a blueprint, optionally seeded with apps, configurations, packages, org devices, users, and user groups. WRITES to the organization: dryRun defaults to true and only records the request it would send — set dryRun=false to create it, and seeding org devices, users, or user groups also needs confirm=true because the blueprint then reaches live devices. Apple silently drops invalid member IDs on create.",
      arguments: z.object({
        name: z.string().min(1).describe("Blueprint name"),
        description: z.string().default("").describe("Optional description"),
        appIds: IdListArg("App IDs to include"),
        configurationIds: IdListArg("Configuration IDs to include"),
        packageIds: IdListArg("Package IDs to include"),
        orgDeviceIds: IdListArg("Org device IDs (serial numbers) to include"),
        userIds: IdListArg("User IDs to include"),
        userGroupIds: IdListArg("User group IDs to include"),
        dryRun: DryRunArg,
        confirm: ConfirmArg.describe(
          "Must be true, with dryRun=false, when orgDeviceIds, userIds, or userGroupIds is non-empty — the blueprint then reaches live devices",
        ),
      }),
      execute: async (
        args: {
          name: string;
          description: string;
          appIds: string[];
          configurationIds: string[];
          packageIds: string[];
          orgDeviceIds: string[];
          userIds: string[];
          userGroupIds: string[];
          dryRun: boolean;
          confirm: boolean;
        },
        ctx: CollectContext,
      ): Promise<{ dataHandles: Array<{ name: string }> }> => {
        const body = buildBlueprintCreate({
          name: args.name,
          description: args.description,
          members: {
            apps: args.appIds,
            configurations: args.configurationIds,
            packages: args.packageIds,
            orgDevices: args.orgDeviceIds,
            users: args.userIds,
            userGroups: args.userGroupIds,
          },
        });
        const handle = await runWrite(
          "createBlueprint",
          "POST",
          "/v1/blueprints",
          body,
          {
            dryRun: args.dryRun,
            confirm: args.confirm,
            // Seeding devices, users, or groups pushes configuration to live
            // devices the moment the blueprint exists.
            destructive: args.orgDeviceIds.length > 0 ||
              args.userIds.length > 0 || args.userGroupIds.length > 0,
          },
          `mutation-blueprint-create-${targetKey(args.name)}`,
          ctx,
        );
        return { dataHandles: [handle] };
      },
    },

    updateBlueprint: {
      description:
        "Rename a blueprint or change its description. Membership changes go through updateBlueprintMembers. WRITES to the organization: dryRun defaults to true and only records the request — set dryRun=false to apply it.",
      arguments: z.object({
        blueprintId: z.string().min(1).describe("Blueprint ID"),
        name: z.string().default("").describe("New name; empty keeps it"),
        description: z.string().default("").describe(
          "New description; empty keeps it",
        ),
        dryRun: DryRunArg,
      }),
      execute: async (
        args: {
          blueprintId: string;
          name: string;
          description: string;
          dryRun: boolean;
        },
        ctx: CollectContext,
      ): Promise<{ dataHandles: Array<{ name: string }> }> => {
        const body = buildBlueprintUpdate(args);
        const handle = await runWrite(
          "updateBlueprint",
          "PATCH",
          `/v1/blueprints/${encodeURIComponent(args.blueprintId)}`,
          body,
          { dryRun: args.dryRun, confirm: false, destructive: false },
          `mutation-blueprint-update-${args.blueprintId}`,
          ctx,
        );
        return { dataHandles: [handle] };
      },
    },

    deleteBlueprint: {
      description:
        "Delete a blueprint. DESTRUCTIVE: dryRun defaults to true, and a live delete needs both dryRun=false and confirm=true. Read it first with getBlueprint and listBlueprintMembers so the record of what it targeted survives.",
      arguments: z.object({
        blueprintId: z.string().min(1).describe("Blueprint ID"),
        dryRun: DryRunArg,
        confirm: ConfirmArg,
      }),
      execute: async (
        args: { blueprintId: string; dryRun: boolean; confirm: boolean },
        ctx: CollectContext,
      ): Promise<{ dataHandles: Array<{ name: string }> }> => {
        const handle = await runWrite(
          "deleteBlueprint",
          "DELETE",
          `/v1/blueprints/${encodeURIComponent(args.blueprintId)}`,
          undefined,
          {
            dryRun: args.dryRun,
            confirm: args.confirm,
            destructive: true,
            goneOk: true,
          },
          `mutation-blueprint-delete-${args.blueprintId}`,
          ctx,
        );
        return { dataHandles: [handle] };
      },
    },

    updateBlueprintMembers: {
      description:
        "Add IDs to, or remove IDs from, one blueprint relationship — apps, configurations, packages, orgDevices, users, or userGroups — in a single request. WRITES to the organization: dryRun defaults to true, and both add and remove need dryRun=false and confirm=true — add pushes configuration onto live devices and people, remove pulls it off them.",
      arguments: z.object({
        blueprintId: z.string().min(1).describe("Blueprint ID"),
        relationship: z.enum(BLUEPRINT_RELATIONSHIPS).describe(
          "Relationship to change: apps, configurations, packages, orgDevices, users, or userGroups",
        ),
        action: z.enum(["add", "remove"]).describe(
          "add posts the IDs to the relationship; remove deletes them from it",
        ),
        ids: z.array(z.string().min(1)).min(1).max(1000).describe(
          "IDs to add or remove",
        ),
        dryRun: DryRunArg,
        confirm: ConfirmArg,
      }),
      execute: async (
        args: {
          blueprintId: string;
          relationship: BlueprintRelationship;
          action: "add" | "remove";
          ids: string[];
          dryRun: boolean;
          confirm: boolean;
        },
        ctx: CollectContext,
      ): Promise<{ dataHandles: Array<{ name: string }> }> => {
        const handle = await runWrite(
          `updateBlueprintMembers:${args.action}`,
          args.action === "add" ? "POST" : "DELETE",
          `/v1/blueprints/${
            encodeURIComponent(args.blueprintId)
          }/relationships/${args.relationship}`,
          buildBlueprintLinkage(args.relationship, args.ids),
          {
            dryRun: args.dryRun,
            confirm: args.confirm,
            // add pushes apps, configurations, or scope onto live devices and
            // people; remove pulls it off them. Both need confirm.
            destructive: true,
          },
          `mutation-blueprint-${args.action}-${args.relationship}-${args.blueprintId}`,
          ctx,
        );
        return { dataHandles: [handle] };
      },
    },

    listWebhooks: {
      description:
        "List the organization's webhooks — name, target URL, subscribed event types, and whether each is enabled. The signing secret is never returned.",
      arguments: CollectionArgsSchema,
      execute: async (
        args: CollectionArgs,
        ctx: CollectContext,
      ): Promise<{ dataHandles: Array<{ name: string }> }> => {
        const { dataHandles } = await collect(
          "webhooks",
          "/v1/webhooks",
          "webhooks",
          args,
          ctx,
        );
        return { dataHandles };
      },
    },

    getWebhook: {
      description: "Read one webhook by ID.",
      arguments: z.object({
        webhookId: z.string().min(1).describe("Webhook ID"),
        fields: FieldsArg,
      }),
      execute: async (
        args: { webhookId: string; fields: string },
        ctx: CollectContext,
      ): Promise<{ dataHandles: Array<{ name: string }> }> => {
        const handle = await getOne(
          "webhook",
          `/v1/webhooks/${encodeURIComponent(args.webhookId)}`,
          "webhooks",
          args.webhookId,
          args.fields,
          `detail-webhook-${args.webhookId}`,
          ctx,
        );
        return { dataHandles: [handle] };
      },
    },

    listWebhookDeliveries: {
      description:
        "List deliveries for one webhook over a creation window — state, error message, the response code the receiver returned, and whether it was a redelivery. Apple requires both window bounds and rejects a window longer than 10 days (undocumented, verified live), so the window defaults to the last `days` days.",
      arguments: z.object({
        webhookId: z.string().min(1).describe("Webhook ID"),
        deliveryState: z.enum(["", "SUCCEEDED", "FAILED", "PENDING"]).default(
          "",
        ).describe("Optional filter[deliveryState]"),
        createdAtOrAfter: z.string().default("").describe(
          "ISO-8601 window start, sent as filter[createdDateTimeAtOrAfter]. Defaults to `days` before the window end",
        ),
        createdBefore: z.string().default("").describe(
          "ISO-8601 window end, sent as filter[createdDateTimeAtBefore]. Defaults to now",
        ),
        days: z.number().int().min(1).max(MAX_DELIVERY_WINDOW_DAYS).default(7)
          .describe(
            "Window size used when createdAtOrAfter is empty; Apple allows at most 10 days",
          ),
        includeEvent: z.boolean().default(false).describe(
          "Also return each delivery's webhook event (include=event)",
        ),
        limit: z.number().int().min(1).max(1000).default(100),
        maxPages: z.number().int().min(1).max(500).default(20),
      }),
      execute: async (
        args: {
          webhookId: string;
          deliveryState: string;
          createdAtOrAfter: string;
          createdBefore: string;
          days: number;
          includeEvent: boolean;
          limit: number;
          maxPages: number;
        },
        ctx: CollectContext,
      ): Promise<{ dataHandles: Array<{ name: string }> }> => {
        const end = args.createdBefore || new Date().toISOString();
        const start = args.createdAtOrAfter ||
          new Date(Date.parse(end) - args.days * 86400_000).toISOString();
        const span = Date.parse(end) - Date.parse(start);
        if (!Number.isFinite(span) || span <= 0) {
          throw new Error(
            `createdAtOrAfter (${start}) must be an ISO-8601 time before createdBefore (${end})`,
          );
        }
        if (span > MAX_DELIVERY_WINDOW_DAYS * 86400_000) {
          throw new Error(
            `Apple rejects a delivery window longer than ${MAX_DELIVERY_WINDOW_DAYS} days; ${start} to ${end} is wider`,
          );
        }
        const query: Record<string, string | number | undefined> = {
          limit: args.limit,
          "filter[deliveryState]": args.deliveryState,
          "filter[createdDateTimeAtOrAfter]": start,
          "filter[createdDateTimeAtBefore]": end,
          include: args.includeEvent ? "event" : undefined,
        };
        const { resources, included, pages, truncated } = await fetchAllPages(
          ctx.globalArgs,
          `/v1/webhooks/${encodeURIComponent(args.webhookId)}/deliveries`,
          {
            query,
            maxPages: args.maxPages,
            signal: ctx.signal,
            logger: ctx.logger,
          },
        );
        const events = new Map(included.map((r) => [r.id, flatten(r)]));
        const items = resources.map((r) => {
          const flat = flatten(r);
          const eventId = (r.relationships as
            | { event?: { data?: { id?: string } } }
            | undefined)?.event?.data?.id;
          return eventId && events.has(eventId)
            ? { ...flat, event: events.get(eventId) }
            : flat;
        });
        ctx.logger.info("Read {count} delivery record(s) for webhook {id}", {
          count: items.length,
          id: args.webhookId,
        });
        const handle = await ctx.writeResource(
          "collection",
          `collection-webhook-deliveries-${args.webhookId}`,
          {
            kind: "webhookDeliveries",
            count: items.length,
            matchedFrom: items.length,
            selector: "",
            pages,
            truncated,
            items: redactBody(items),
            capturedAt: new Date().toISOString(),
          },
        );
        return { dataHandles: [handle] };
      },
    },

    createWebhook: {
      description:
        "Create a webhook that posts organization device events to a URL. WRITES to the organization and starts exporting its device events: dryRun defaults to true and only records the request (with the secret masked); sending needs dryRun=false and confirm=true. Wire the signing secret from a vault.",
      arguments: z.object({
        name: z.string().min(1).describe("Webhook name"),
        url: z.url({ protocol: /^https$/ }).describe(
          "HTTPS URL that receives the event notifications (https only)",
        ),
        eventTypes: z.array(z.enum(WEBHOOK_EVENT_TYPES)).min(1).describe(
          "Event types to subscribe to",
        ),
        enabled: z.boolean().default(true).describe(
          "Whether the webhook starts enabled",
        ),
        secret: z.string().min(1).meta({ sensitive: true }).describe(
          "Signing secret, e.g. ${{ vault.get(<vault>, <key>) }}. Apple never returns it",
        ),
        dryRun: DryRunArg,
        confirm: ConfirmArg,
      }),
      execute: async (
        args: {
          name: string;
          url: string;
          eventTypes: string[];
          enabled: boolean;
          secret: string;
          dryRun: boolean;
          confirm: boolean;
        },
        ctx: CollectContext,
      ): Promise<{ dataHandles: Array<{ name: string }> }> => {
        const handle = await runWrite(
          "createWebhook",
          "POST",
          "/v1/webhooks",
          buildWebhookCreate(args),
          { dryRun: args.dryRun, confirm: args.confirm, destructive: true },
          // Named by the webhook name alone: the URL is not in the name. The
          // URL is stored as sent in the record body (key `url`), so a
          // receiver URL that embeds a token is readable there.
          `mutation-webhook-create-${targetKey(args.name)}`,
          ctx,
        );
        return { dataHandles: [handle] };
      },
    },

    updateWebhook: {
      description:
        "Change a webhook's name, URL, event types, enabled flag, or signing secret; only the arguments you set are sent. WRITES to the organization: dryRun defaults to true — set dryRun=false to apply it. Changing the URL, the event types, or the signing secret, or setting enabled=false, also needs confirm=true, since each redirects, narrows, breaks verification of, or silently stops the organization's device events; a rename or enabled=true does not.",
      arguments: z.object({
        webhookId: z.string().min(1).describe("Webhook ID"),
        name: z.string().default("").describe("New name; empty keeps it"),
        url: z.union([z.literal(""), z.url({ protocol: /^https$/ })])
          .default("").describe("New https URL; empty keeps it"),
        eventTypes: z.array(z.enum(WEBHOOK_EVENT_TYPES)).default([]).describe(
          "Replacement event type list; empty keeps it",
        ),
        enabled: z.boolean().optional().describe(
          "Enable or disable; unset keeps it",
        ),
        secret: z.string().default("").meta({ sensitive: true }).describe(
          "New signing secret; empty keeps it",
        ),
        dryRun: DryRunArg,
        confirm: ConfirmArg.describe(
          "Must be true, with dryRun=false, when the change sets a new url, eventTypes, or secret, or enabled=false",
        ),
      }),
      execute: async (
        args: {
          webhookId: string;
          name: string;
          url: string;
          eventTypes: string[];
          enabled?: boolean;
          secret: string;
          dryRun: boolean;
          confirm: boolean;
        },
        ctx: CollectContext,
      ): Promise<{ dataHandles: Array<{ name: string }> }> => {
        const handle = await runWrite(
          "updateWebhook",
          "PATCH",
          `/v1/webhooks/${encodeURIComponent(args.webhookId)}`,
          buildWebhookUpdate(args),
          {
            dryRun: args.dryRun,
            confirm: args.confirm,
            // Each of these changes where device events go, which events go,
            // whether they go at all, or how a receiver verifies them.
            destructive: Boolean(args.url) || args.enabled === false ||
              args.eventTypes.length > 0 || Boolean(args.secret),
          },
          `mutation-webhook-update-${args.webhookId}`,
          ctx,
        );
        return { dataHandles: [handle] };
      },
    },

    deleteWebhook: {
      description:
        "Delete a webhook. DESTRUCTIVE: dryRun defaults to true, and a live delete needs both dryRun=false and confirm=true.",
      arguments: z.object({
        webhookId: z.string().min(1).describe("Webhook ID"),
        dryRun: DryRunArg,
        confirm: ConfirmArg,
      }),
      execute: async (
        args: { webhookId: string; dryRun: boolean; confirm: boolean },
        ctx: CollectContext,
      ): Promise<{ dataHandles: Array<{ name: string }> }> => {
        const handle = await runWrite(
          "deleteWebhook",
          "DELETE",
          `/v1/webhooks/${encodeURIComponent(args.webhookId)}`,
          undefined,
          {
            dryRun: args.dryRun,
            confirm: args.confirm,
            destructive: true,
            goneOk: true,
          },
          `mutation-webhook-delete-${args.webhookId}`,
          ctx,
        );
        return { dataHandles: [handle] };
      },
    },

    pingWebhook: {
      description:
        "Send a test ping event to a webhook's URL to prove the receiver is reachable. dryRun defaults to true — set dryRun=false to send it; check the result with listWebhookDeliveries.",
      arguments: z.object({
        webhookId: z.string().min(1).describe("Webhook ID"),
        dryRun: DryRunArg,
      }),
      execute: async (
        args: { webhookId: string; dryRun: boolean },
        ctx: CollectContext,
      ): Promise<{ dataHandles: Array<{ name: string }> }> => {
        const handle = await runWrite(
          "pingWebhook",
          "POST",
          "/v1/webhookPings",
          buildWebhookPing(args.webhookId),
          { dryRun: args.dryRun, confirm: false, destructive: false },
          `mutation-webhook-ping-${args.webhookId}`,
          ctx,
        );
        return { dataHandles: [handle] };
      },
    },

    redeliverWebhookDelivery: {
      description:
        "Re-send an earlier webhook delivery, using it as the template for a new one — for replaying events a receiver missed. dryRun defaults to true — set dryRun=false to send it.",
      arguments: z.object({
        deliveryId: z.string().min(1).describe(
          "ID of the existing delivery to re-send",
        ),
        dryRun: DryRunArg,
      }),
      execute: async (
        args: { deliveryId: string; dryRun: boolean },
        ctx: CollectContext,
      ): Promise<{ dataHandles: Array<{ name: string }> }> => {
        const handle = await runWrite(
          "redeliverWebhookDelivery",
          "POST",
          "/v1/webhookDeliveries",
          buildWebhookRedelivery(args.deliveryId),
          { dryRun: args.dryRun, confirm: false, destructive: false },
          `mutation-webhook-redeliver-${args.deliveryId}`,
          ctx,
        );
        return { dataHandles: [handle] };
      },
    },

    getMdmCommandExecution: {
      description:
        "Read a device management command execution by ID — command type, devices accepted and rejected, the pending/acknowledged/error summary, and each device's status with its error chain. Poll this after createMdmCommandExecution.",
      arguments: z.object({
        executionId: z.string().min(1).describe("Command execution ID"),
        fields: FieldsArg,
      }),
      execute: async (
        args: { executionId: string; fields: string },
        ctx: CollectContext,
      ): Promise<{ dataHandles: Array<{ name: string }> }> => {
        const handle = await getOne(
          "mdmCommandExecution",
          `/v1/mdmCommandExecutions/${encodeURIComponent(args.executionId)}`,
          "mdmCommandExecutions",
          args.executionId,
          args.fields,
          `detail-mdmcommand-${args.executionId}`,
          ctx,
        );
        return { dataHandles: [handle] };
      },
    },

    createMdmCommandExecution: {
      description:
        "Send a device management command (lock, erase, clear passcode, recovery lock, FileVault key rotation, firmware password, Lost Mode) to up to 100 devices by serial number. ACTS ON REAL DEVICES: dryRun defaults to true and only validates and records the request. Sending needs dryRun=false, and every command except DISABLE_LOST_MODE and PLAY_LOST_MODE_SOUND also needs confirm=true. Passwords are stored as ***.",
      arguments: z.object({
        commandType: z.enum(MDM_COMMAND_TYPES).describe(
          "Apple MdmCommandType to send",
        ),
        serialNumbers: z.array(z.string().min(1)).min(1).max(MDM_MAX_TARGETS)
          .describe("Target device serial numbers, at most 100"),
        channel: z.string().min(1).describe(
          "The required channel attribute of MdmCommandExecutionCreateRequest. Apple documents it as a string without listing values; pass the value Apple's documentation or support gives for your command",
        ),
        message: z.string().default("").describe(
          "Lock Screen message (DEVICE_LOCK, ENABLE_LOST_MODE)",
        ),
        phoneNumber: z.string().default("").describe(
          "Lock Screen phone number (DEVICE_LOCK, ENABLE_LOST_MODE)",
        ),
        footnote: z.string().default("").describe(
          "Lock Screen footnote (ENABLE_LOST_MODE)",
        ),
        newPassword: z.string().default("").meta({ sensitive: true }).describe(
          "New password (SET_RECOVERY_LOCK, SET_FIRMWARE_PASSWORD)",
        ),
        currentPassword: z.string().default("").meta({ sensitive: true })
          .describe(
            "Current password, if set (SET_RECOVERY_LOCK, SET_FIRMWARE_PASSWORD)",
          ),
        password: z.string().default("").meta({ sensitive: true }).describe(
          "Password value (SET_FIRMWARE_PASSWORD)",
        ),
        keyType: z.string().default("").describe(
          "FileVault key type to rotate (ROTATE_FILE_VAULT_KEY)",
        ),
        preserveDataPlan: z.boolean().optional().describe(
          "Keep the cellular plan when erasing (ERASE_DEVICE)",
        ),
        disallowProximitySetup: z.boolean().optional().describe(
          "Block proximity setup after erase (ERASE_DEVICE)",
        ),
        dryRun: DryRunArg,
        confirm: ConfirmArg,
      }),
      execute: async (
        args: {
          commandType: MdmCommandType;
          serialNumbers: string[];
          channel: string;
          message: string;
          phoneNumber: string;
          footnote: string;
          newPassword: string;
          currentPassword: string;
          password: string;
          keyType: string;
          preserveDataPlan?: boolean;
          disallowProximitySetup?: boolean;
          dryRun: boolean;
          confirm: boolean;
        },
        ctx: CollectContext,
      ): Promise<{ dataHandles: Array<{ name: string }> }> => {
        const body = buildMdmCommand({
          commandType: args.commandType,
          channel: args.channel,
          serialNumbers: args.serialNumbers,
          params: {
            message: args.message,
            phoneNumber: args.phoneNumber,
            footnote: args.footnote,
            newPassword: args.newPassword,
            currentPassword: args.currentPassword,
            password: args.password,
            keyType: args.keyType,
            preserveDataPlan: args.preserveDataPlan,
            disallowProximitySetup: args.disallowProximitySetup,
          },
        });
        const handle = await runWrite(
          `createMdmCommandExecution:${args.commandType}`,
          "POST",
          "/v1/mdmCommandExecutions",
          body,
          {
            dryRun: args.dryRun,
            confirm: args.confirm,
            destructive: DESTRUCTIVE_MDM_COMMANDS.has(args.commandType),
          },
          `mutation-mdmcommand-${args.commandType.toLowerCase()}-${
            targetKey(args.serialNumbers)
          }`,
          ctx,
        );
        return { dataHandles: [handle] };
      },
    },

    request: {
      description:
        "Authenticated passthrough to any Apple Business API /v1/ path, for endpoints this model does not wrap yet. Handles token minting, retries, and error decoding; you supply the method, path, and optional body. The path must start with /v1/ and the request never leaves apiBaseUrl's origin. GET runs immediately. " +
        "POST, PATCH, and DELETE are WRITES: dryRun defaults to true and only records the request as a mutation; sending needs both dryRun=false and confirm=true, whatever the endpoint, because a passthrough cannot know what an endpoint does. GET takes no body. Secret-named fields are masked in everything stored.",
      arguments: z.object({
        method: z.enum(["GET", "POST", "PATCH", "DELETE"]).default("GET"),
        path: z.string().regex(/^\/v1\/[^?#]*$/, {
          message:
            "path must be API-relative, start with /v1/, and carry no query string (use the query argument)",
        }).describe(
          "API-relative path beginning with /v1/, e.g. /v1/blueprints/ABC/relationships/apps",
        ),
        query: z.string().default("").describe(
          "Optional query string, e.g. limit=200&fields[apps]=name",
        ),
        body: z.string().default("").describe(
          "Optional JSON request body as a string",
        ),
        dryRun: z.boolean().default(true).describe(
          "Ignored for GET. For POST/PATCH/DELETE, default true: record the request without sending it. Set false to send it",
        ),
        confirm: z.boolean().default(false).describe(
          "Required (with dryRun=false) for every POST, PATCH, and DELETE — a passthrough cannot know what an endpoint does",
        ),
      }),
      execute: async (
        args: {
          method: "GET" | "POST" | "PATCH" | "DELETE";
          path: string;
          query: string;
          body: string;
          dryRun: boolean;
          confirm: boolean;
        },
        ctx: CollectContext,
      ): Promise<{ dataHandles: Array<{ name: string }> }> => {
        // Empty values are never sent (apiFetch drops them), so they are not
        // stored, logged, or used in the record name either.
        const query: Record<string, string> = {};
        let position = 0;
        for (const [k, v] of new URLSearchParams(args.query)) {
          position++;
          if (!QUERY_KEY.test(k)) {
            throw new Error(
              `query parameter ${position} has an invalid name: use letters, digits, and _ . - [ ] only`,
            );
          }
          if (v !== "") query[k] = v;
        }
        let body: unknown;
        if (args.body) {
          try {
            body = JSON.parse(args.body);
          } catch {
            throw new Error("body is not valid JSON");
          }
        }
        // Validate the target before anything is recorded or sent.
        resolveApiUrl(ctx.globalArgs.apiBaseUrl, args.path);
        if (args.method === "GET" && body !== undefined) {
          throw new Error("request: a GET cannot carry a body");
        }

        if (args.method !== "GET") {
          // A passthrough cannot know what an endpoint does (a POST may erase a
          // device, a PATCH on a relationship replaces it), so every non-GET
          // is treated as destructive: dryRun=false AND confirm=true to send.
          const handle = await runWrite(
            `request:${args.method}`,
            args.method,
            args.path,
            body,
            { dryRun: args.dryRun, confirm: args.confirm, destructive: true },
            requestRecordName(args.method, args.path, query),
            ctx,
            query,
          );
          return { dataHandles: [handle] };
        }

        const { status, data } = await apiFetch(
          ctx.globalArgs,
          "GET",
          args.path,
          { query, body, signal: ctx.signal, logger: ctx.logger },
        );
        ctx.logger.info("request: GET {path} returned {status}", {
          path: args.path,
          status,
        });
        const handle = await ctx.writeResource("response", "response-latest", {
          method: args.method,
          path: args.path,
          status,
          data: redactBody(data),
          capturedAt: new Date().toISOString(),
        });
        return { dataHandles: [handle] };
      },
    },
  },
};

/**
 * Submit an assign or unassign activity and store the queued result. Apple
 * accepts the whole device batch in one request, so this stays a single call
 * rather than a per-device loop.
 */
async function createActivity(
  activityType: "ASSIGN_DEVICES" | "UNASSIGN_DEVICES",
  mdmServerId: string,
  deviceIds: string[],
  gate: { dryRun: boolean; confirm: boolean },
  ctx: CollectContext,
): Promise<{ name: string }> {
  const payload = {
    data: {
      type: "orgDeviceActivities",
      attributes: { activityType },
      relationships: {
        devices: {
          data: deviceIds.map((id) => ({ type: "orgDevices", id })),
        },
        mdmServer: { data: { type: "mdmServers", id: mdmServerId } },
      },
    },
  };

  // Moving a batch of devices between services changes who manages them, so
  // both directions take the same dry-run and confirm gate as the other writes.
  const operation = activityType === "ASSIGN_DEVICES"
    ? "assignDevices"
    : "unassignDevices";
  const send = shouldSend(operation, { ...gate, destructive: true });
  if (!send) {
    return await runWrite(
      operation,
      "POST",
      "/v1/orgDeviceActivities",
      payload,
      { ...gate, destructive: true },
      `mutation-activity-${activityType.toLowerCase()}-${
        targetKey([mdmServerId, ...deviceIds])
      }`,
      ctx,
    );
  }

  ctx.logger.info(
    "{operation}: sending {count} device(s) for service {mdmServerId}",
    { operation, count: deviceIds.length, mdmServerId },
  );
  const { status, data } = await apiFetch(
    ctx.globalArgs,
    "POST",
    "/v1/orgDeviceActivities",
    { body: payload, signal: ctx.signal, logger: ctx.logger },
  );

  const record = (data as { data?: AppleResource })?.data;
  const attrs = record?.attributes ?? {};
  const activityId = record?.id ?? "";
  if (!activityId) {
    throw new Error(
      `${operation}: Apple returned ${status} but no activity ID, so the batch cannot be polled. ` +
        "Check the organization's activity log before retrying.",
    );
  }

  ctx.logger.info(
    "Queued {activityType} for {count} device(s) on service {mdmServerId} as activity {activityId}",
    {
      activityType,
      count: deviceIds.length,
      mdmServerId,
      activityId,
    },
  );

  return await ctx.writeResource(
    "activity",
    `activity-${activityId}`,
    {
      activityId,
      activityType,
      mdmServerId,
      deviceIds,
      status: String(attrs.status ?? ""),
      subStatus: String(attrs.subStatus ?? ""),
      createdDateTime: String(attrs.createdDateTime ?? ""),
      completedDateTime: String(attrs.completedDateTime ?? ""),
      ...describeDownloadUrl(attrs.downloadUrl),
      capturedAt: new Date().toISOString(),
    },
  );
}

/**
 * Read one object and store it as a `detail` resource. `fieldsKey` names the
 * `fields[...]` sparse fieldset; pass an empty string for endpoints without one.
 */
async function getOne(
  kind: string,
  path: string,
  fieldsKey: string,
  id: string,
  fields: string,
  resourceName: string,
  ctx: CollectContext,
): Promise<{ name: string }> {
  const query: Record<string, string> = {};
  if (fieldsKey && fields) query[`fields[${fieldsKey}]`] = fields;
  const { data } = await apiFetch(ctx.globalArgs, "GET", path, {
    query,
    signal: ctx.signal,
    logger: ctx.logger,
  });
  ctx.logger.info("Read {kind} {id}", { kind, id });
  return await ctx.writeResource("detail", resourceName, {
    kind,
    id,
    data: redactBody((data as { data?: AppleResource })?.data ?? data),
    capturedAt: new Date().toISOString(),
  });
}

/**
 * Page through a `/relationships/...` linkage endpoint and store the member
 * IDs as a `collection` resource of `{ id, type }` records.
 */
async function collectLinkage(
  kind: string,
  path: string,
  resourceName: string,
  args: { limit: number; maxPages: number },
  ctx: CollectContext,
): Promise<{ name: string }> {
  const { resources, pages, truncated } = await fetchAllPages(
    ctx.globalArgs,
    path,
    {
      query: { limit: args.limit },
      maxPages: args.maxPages,
      signal: ctx.signal,
      logger: ctx.logger,
    },
  );
  const items = resources.map((r) => ({ id: r.id, type: r.type }));
  ctx.logger.info("Read {count} {kind} linkage(s) across {pages} page(s)", {
    count: items.length,
    kind,
    pages,
  });
  return await ctx.writeResource("collection", resourceName, {
    kind,
    count: items.length,
    matchedFrom: items.length,
    selector: "",
    pages,
    truncated,
    items,
    capturedAt: new Date().toISOString(),
  });
}

/**
 * Gate, send, and record one write. A dry run stores the planned request with
 * `executed: false` under `<resourceName>-dryrun` and never calls Apple, so it
 * can never become the latest version of a live record; a live destructive
 * write without `confirm=true` throws before anything is sent. With `goneOk`, a
 * 404 is recorded as already gone rather than thrown (deletes). Secrets in the
 * request and the response are masked before they are stored.
 */
async function runWrite(
  operation: string,
  method: "POST" | "PATCH" | "DELETE",
  path: string,
  body: unknown,
  gate: {
    dryRun: boolean;
    confirm: boolean;
    destructive: boolean;
    goneOk?: boolean;
  },
  resourceName: string,
  ctx: CollectContext,
  query?: Record<string, string>,
): Promise<{ name: string }> {
  const send = shouldSend(operation, gate);
  if (query) {
    query = Object.fromEntries(
      Object.entries(query).filter(([, v]) => v !== undefined && v !== ""),
    );
  }
  // Log lines show query keys only; values never reach a log, whatever the
  // key-masking rule makes of them.
  const shownQuery = queryForLog(query);
  let status = 0;
  let data: unknown = null;
  if (send) {
    ctx.logger.info("{operation}: sending {method} {path}{query}", {
      operation,
      method,
      path,
      query: shownQuery,
    });
    const result = await apiFetch(ctx.globalArgs, method, path, {
      body,
      query,
      signal: ctx.signal,
      logger: ctx.logger,
      acceptStatuses: gate.goneOk ? [404] : undefined,
    });
    status = result.status;
    if (gate.goneOk && status === 404) {
      data = { alreadyGone: true };
      ctx.logger.info("{operation}: {path} was already gone (404)", {
        operation,
        path,
      });
    } else {
      data = redactBody(
        (result.data as { data?: unknown })?.data ?? result.data,
      );
    }
    ctx.logger.info("{operation}: {method} {path}{query} returned {status}", {
      operation,
      method,
      path,
      query: shownQuery,
      status,
    });
  } else {
    ctx.logger.info(
      "{operation}: dry run, {method} {path}{query} not sent. Set dryRun=false{confirm} to send it",
      {
        operation,
        method,
        path,
        query: shownQuery,
        confirm: gate.destructive ? " and confirm=true" : "",
      },
    );
  }
  return await ctx.writeResource(
    "mutation",
    send ? resourceName : `${resourceName}-dryrun`,
    {
      operation,
      method,
      path,
      query: redactBody(query ?? {}) as Record<string, unknown>,
      dryRun: gate.dryRun,
      executed: send,
      request: body === undefined ? null : redactBody(body),
      status,
      data,
      capturedAt: new Date().toISOString(),
    },
  );
}

/**
 * Log every method at info on entry, before any network call or gate decision,
 * so each run — reads, dry runs, refused writes, and live writes alike — leaves
 * an info-level trace naming the method and model type. Wrapping here keeps the
 * entry line identical across all methods instead of repeating it in each.
 */
for (const [methodName, def] of Object.entries(model.methods)) {
  // deno-lint-ignore no-explicit-any
  const m = def as { execute: (args: any, ctx: CollectContext) => unknown };
  const inner = m.execute;
  m.execute = (args, ctx) => {
    ctx.logger.info("{method}: starting against {apiBaseUrl}", {
      method: methodName,
      apiBaseUrl: ctx.globalArgs.apiBaseUrl,
    });
    if (ctx.globalArgs.allowNonAppleEndpoints) {
      ctx.logger.info(
        "WARNING: allowNonAppleEndpoints is on — the client assertion goes to {tokenUrl} and the bearer token to {apiBaseUrl} without the Apple-host check",
        {
          tokenUrl: ctx.globalArgs.tokenUrl,
          apiBaseUrl: ctx.globalArgs.apiBaseUrl,
        },
      );
    }
    return inner(args, ctx);
  };
}

/**
 * Reduce Apple's presigned result-log URL to what is safe to store: its host
 * and, when the URL carries one, its expiry. The URL itself is a bearer
 * credential for the log, so it is never written to data.
 */
export function describeDownloadUrl(
  raw: unknown,
): { downloadHost: string; downloadExpiresAt: string } {
  if (typeof raw !== "string" || !URL.canParse(raw)) {
    return { downloadHost: "", downloadExpiresAt: "" };
  }
  const url = new URL(raw);
  const p = url.searchParams;
  let expires = "";
  const amzDate = p.get("X-Amz-Date");
  const amzExpires = Number(p.get("X-Amz-Expires"));
  const epoch = Number(p.get("Expires"));
  if (amzDate && p.has("X-Amz-Expires") && Number.isFinite(amzExpires)) {
    const m = amzDate.match(/^(\d{4})(\d{2})(\d{2})T(\d{2})(\d{2})(\d{2})Z$/);
    if (m) {
      const start = Date.UTC(+m[1], +m[2] - 1, +m[3], +m[4], +m[5], +m[6]);
      expires = new Date(start + amzExpires * 1000).toISOString();
    }
  } else if (Number.isFinite(epoch) && epoch > 0) {
    expires = new Date(epoch * 1000).toISOString();
  }
  return { downloadHost: url.host, downloadExpiresAt: expires };
}
