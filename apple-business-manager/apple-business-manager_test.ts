import {
  assert,
  assertEquals,
  assertNotEquals,
  assertRejects,
  assertStringIncludes,
} from "jsr:@std/assert@1.0.13";
import { AppleBusinessGlobalArgsSchema } from "./_client.ts";
import {
  describeDownloadUrl,
  model,
  queryForLog,
  requestRecordName,
  targetKey,
} from "./apple-business-manager.ts";

/** One stored resource, as the stub context captured it. */
interface Written {
  spec: string;
  name: string;
  data: Record<string, unknown>;
}

/**
 * A method context whose network access fails loudly. Dry runs and gate
 * refusals must never reach `fetch`, so any call to it fails the test.
 */
function stubContext() {
  const written: Written[] = [];
  const ctx = {
    globalArgs: AppleBusinessGlobalArgsSchema.parse({
      clientId: "BUSINESSAPI.00000000-0000-0000-0000-000000000000",
      keyId: "00000000-0000-0000-0000-000000000000",
      privateKey: "unused",
      tokenCache: false,
    }),
    logger: {
      debug: () => {},
      info: () => {},
      warning: () => {},
      error: () => {},
    },
    createCelEnvironment: () => ({ parse: () => () => true }),
    writeResource: (
      spec: string,
      name: string,
      data: Record<string, unknown>,
    ) => {
      written.push({ spec, name, data });
      return Promise.resolve({ name });
    },
  };
  return { ctx, written };
}

/** Replace `fetch` for the duration of `fn` with one that always throws. */
async function withNoNetwork(fn: () => Promise<void>): Promise<void> {
  const original = globalThis.fetch;
  globalThis.fetch = () => {
    throw new Error("network access attempted");
  };
  try {
    await fn();
  } finally {
    globalThis.fetch = original;
  }
}

// deno-lint-ignore no-explicit-any
type AnyMethod = { arguments: { parse: (v: unknown) => any }; execute: any };

/** Parse raw input through a method's schema, applying its defaults, and run it. */
async function run(
  method: string,
  input: Record<string, unknown>,
  ctx: ReturnType<typeof stubContext>["ctx"],
): Promise<void> {
  const m = (model.methods as unknown as Record<string, AnyMethod>)[method];
  await m.execute(m.arguments.parse(input), ctx);
}

const WRITE_INPUTS: Record<string, Record<string, unknown>> = {
  createBlueprint: { name: "b" },
  updateBlueprint: { blueprintId: "B", name: "n" },
  deleteBlueprint: { blueprintId: "B" },
  updateBlueprintMembers: {
    blueprintId: "B",
    relationship: "apps",
    action: "remove",
    ids: ["1"],
  },
  createWebhook: {
    name: "w",
    url: "https://example.com/hook",
    eventTypes: ["ORG_DEVICE_ATTRIBUTE_CHANGED"],
    secret: "s3cret",
  },
  updateWebhook: { webhookId: "W", enabled: false },
  deleteWebhook: { webhookId: "W" },
  pingWebhook: { webhookId: "W" },
  redeliverWebhookDelivery: { deliveryId: "D" },
  createMdmCommandExecution: {
    commandType: "ERASE_DEVICE",
    serialNumbers: ["SN-TEST-0001"],
    channel: "DEVICE",
  },
  assignDevices: { mdmServerId: "M1", deviceIds: ["SN-TEST-0001"] },
  unassignDevices: { mdmServerId: "M1", deviceIds: ["SN-TEST-0001"] },
  request: { method: "POST", path: "/v1/mdmCommandExecutions", body: "{}" },
};

Deno.test("every write method is a dry run by default and never calls Apple", async () => {
  await withNoNetwork(async () => {
    for (const [method, input] of Object.entries(WRITE_INPUTS)) {
      const { ctx, written } = stubContext();
      await run(method, input, ctx);
      assertEquals(written.length, 1, method);
      assertEquals(written[0].spec, "mutation", method);
      assertEquals(written[0].data.executed, false, method);
      assertEquals(written[0].data.dryRun, true, method);
      assert(written[0].name.endsWith("-dryrun"), written[0].name);
    }
  });
});

Deno.test("destructive writes refuse dryRun=false without confirm, before any request", async () => {
  await withNoNetwork(async () => {
    for (
      const method of [
        "deleteBlueprint",
        "createWebhook",
        "deleteWebhook",
        "updateBlueprintMembers",
        "createMdmCommandExecution",
        "assignDevices",
        "unassignDevices",
        "request",
      ]
    ) {
      const { ctx, written } = stubContext();
      await assertRejects(
        () => run(method, { ...WRITE_INPUTS[method], dryRun: false }, ctx),
        Error,
        "confirm=true",
      );
      assertEquals(written.length, 0, method);
    }
  });
});

Deno.test("an invalid command fails validation even on a dry run", async () => {
  await withNoNetwork(async () => {
    const { ctx, written } = stubContext();
    await assertRejects(
      () =>
        run("createMdmCommandExecution", {
          commandType: "ENABLE_LOST_MODE",
          serialNumbers: ["SN-TEST-0001"],
          channel: "DEVICE",
        }, ctx),
      Error,
      "requires message",
    );
    assertEquals(written.length, 0);
  });
});

Deno.test("the stored webhook preview masks the signing secret", async () => {
  await withNoNetwork(async () => {
    const { ctx, written } = stubContext();
    await run("createWebhook", WRITE_INPUTS.createWebhook, ctx);
    const req = written[0].data.request as {
      data: { attributes: { secret: string } };
    };
    assertEquals(req.data.attributes.secret, "***");
  });
});

Deno.test("listWebhookDeliveries refuses a window wider than ten days", async () => {
  await withNoNetwork(async () => {
    const { ctx } = stubContext();
    await assertRejects(
      () =>
        run("listWebhookDeliveries", {
          webhookId: "W",
          createdAtOrAfter: "2026-01-01T00:00:00Z",
          createdBefore: "2026-01-20T00:00:00Z",
        }, ctx),
      Error,
      "longer than 10 days",
    );
  });
});

// ---------------------------------------------------------------------------
// Live paths — fetch is stubbed with scripted responses and restored after.
// ---------------------------------------------------------------------------

const API = "https://api-business.apple.com";

/** One API request the fake fetch saw. */
interface SeenRequest {
  url: string;
  method: string;
  body: unknown;
}

function json(status: number, body: unknown): Response {
  return new Response(body === null ? null : JSON.stringify(body), {
    status,
    headers: { "content-type": "application/json", "retry-after": "0.01" },
  });
}

/** A throwaway PKCS#8 P-256 key in PEM form, so the token mint can sign. */
async function throwawayKey(): Promise<string> {
  const pair = await crypto.subtle.generateKey(
    { name: "ECDSA", namedCurve: "P-256" },
    true,
    ["sign", "verify"],
  );
  const der = new Uint8Array(
    await crypto.subtle.exportKey("pkcs8", pair.privateKey),
  );
  let bin = "";
  for (const b of der) bin += String.fromCharCode(b);
  // Label interpolated so the repo's leak scanner doesn't match a test fixture.
  const label = ["PRIVATE", "KEY"].join(" ");
  return `-----BEGIN ${label}-----\n${btoa(bin)}\n-----END ${label}-----\n`;
}

let liveCounter = 0;

/**
 * A context able to reach the (fake) network: real key, unique client ID so the
 * client's in-process token cache never crosses tests, captured info logs, and
 * a readResource backed by what this context has written.
 */
async function liveContext(
  prior: Record<string, Record<string, unknown>> = {},
) {
  liveCounter++;
  const written: Written[] = [];
  const infos: string[] = [];
  const store: Record<string, Record<string, unknown>> = { ...prior };
  const ctx = {
    globalArgs: AppleBusinessGlobalArgsSchema.parse({
      clientId: `BUSINESSAPI.00000000-0000-0000-0000-${
        String(liveCounter).padStart(12, "0")
      }`,
      keyId: "00000000-0000-0000-0000-000000000000",
      privateKey: await throwawayKey(),
      tokenCache: false,
      maxRetries: 2,
    }),
    logger: {
      debug: () => {},
      info: (msg: string, props?: Record<string, unknown>) => {
        let line = msg;
        for (const [k, v] of Object.entries(props ?? {})) {
          line = line.replace(`{${k}}`, String(v));
        }
        infos.push(line);
      },
      warning: () => {},
      error: () => {},
    },
    createCelEnvironment: () => ({
      parse: (expr: string) => (vars: Record<string, unknown>) => {
        const [field, value] = expr.split(" == ");
        return vars[field] === JSON.parse(value);
      },
    }),
    writeResource: (
      spec: string,
      name: string,
      data: Record<string, unknown>,
    ) => {
      written.push({ spec, name, data });
      store[name] = data;
      return Promise.resolve({ name });
    },
    readResource: (name: string) => Promise.resolve(store[name] ?? null),
  };
  return { ctx, written, infos };
}

/** Run `fn` with fetch answering the token endpoint and routing API calls to `api`. */
async function withFakeApi(
  api: (req: SeenRequest, n: number) => Response,
  fn: (seen: SeenRequest[]) => Promise<void>,
): Promise<void> {
  const original = globalThis.fetch;
  const seen: SeenRequest[] = [];
  globalThis.fetch = ((input: string | URL | Request, init?: RequestInit) => {
    const url = String(input instanceof Request ? input.url : input);
    if (url.startsWith("https://account.apple.com/")) {
      return Promise.resolve(
        json(200, { access_token: "tok", expires_in: 3600 }),
      );
    }
    const req = {
      url,
      method: init?.method ?? "GET",
      body: init?.body === undefined
        ? undefined
        : JSON.parse(String(init.body)),
    };
    seen.push(req);
    return Promise.resolve(api(req, seen.length));
  }) as typeof fetch;
  try {
    await fn(seen);
  } finally {
    globalThis.fetch = original;
  }
}

async function runLive(
  method: string,
  input: Record<string, unknown>,
  ctx: Awaited<ReturnType<typeof liveContext>>["ctx"],
): Promise<void> {
  const m = (model.methods as unknown as Record<string, AnyMethod>)[method];
  await m.execute(m.arguments.parse(input), ctx);
}

Deno.test("every method logs an info line on entry", async () => {
  await withNoNetwork(async () => {
    const { ctx, written, infos } = await liveContext();
    await runLive("pingWebhook", { webhookId: "W" }, ctx);
    assertEquals(infos[0], `pingWebhook: starting against ${API}`);
    assertEquals(written.length, 1);
  });
});

Deno.test("credentialsConfigured carries the policy label", () => {
  assertEquals(
    (model.checks.credentialsConfigured as { labels?: string[] }).labels,
    ["policy"],
  );
});

Deno.test("a live delete sends once, records executed=true, and is not a -dryrun record", async () => {
  await withFakeApi(() => new Response(null, { status: 204 }), async (seen) => {
    const { ctx, written } = await liveContext();
    await runLive("deleteBlueprint", {
      blueprintId: "B1",
      dryRun: false,
      confirm: true,
    }, ctx);
    assertEquals(seen.length, 1);
    assertEquals(seen[0].method, "DELETE");
    assertEquals(seen[0].url, `${API}/v1/blueprints/B1`);
    assertEquals(written[0].name, "mutation-blueprint-delete-B1");
    assertEquals(written[0].data.executed, true);
    assertEquals(written[0].data.status, 204);
  });
});

Deno.test("a live delete of something already gone records alreadyGone instead of failing", async () => {
  await withFakeApi(
    () => json(404, { errors: [{ title: "Not Found" }] }),
    async (seen) => {
      const { ctx, written } = await liveContext();
      await runLive("deleteWebhook", {
        webhookId: "W1",
        dryRun: false,
        confirm: true,
      }, ctx);
      assertEquals(seen.length, 1);
      assertEquals(written[0].data.status, 404);
      assertEquals(written[0].data.data, { alreadyGone: true });
    },
  );
});

Deno.test("a non-delete write still fails on 404", async () => {
  await withFakeApi(
    () => json(404, { errors: [{ title: "Not Found" }] }),
    async () => {
      const { ctx, written } = await liveContext();
      await assertRejects(
        () =>
          runLive("updateBlueprint", {
            blueprintId: "B1",
            name: "n",
            dryRun: false,
          }, ctx),
        Error,
        "404 Not Found",
      );
      assertEquals(written.length, 0);
    },
  );
});

Deno.test("a live webhook create masks the secret in the stored request and response", async () => {
  await withFakeApi(
    () =>
      json(201, {
        data: { id: "W9", type: "webhooks", attributes: { secret: "echoed" } },
      }),
    async (seen) => {
      const { ctx, written } = await liveContext();
      await runLive("createWebhook", {
        ...WRITE_INPUTS.createWebhook,
        dryRun: false,
        confirm: true,
      }, ctx);
      const sent = seen[0].body as { data: { attributes: { secret: string } } };
      assertEquals(sent.data.attributes.secret, "s3cret");
      const stored = JSON.stringify(written[0].data);
      assert(!stored.includes("s3cret"));
      assert(!stored.includes("echoed"));
      assertEquals(
        written[0].name,
        `mutation-webhook-create-${targetKey("w")}`,
      );
    },
  );
});

Deno.test("an erase command is sent once and never re-sent after a 5xx", async () => {
  await withFakeApi(
    () => json(502, { errors: [{ title: "Bad Gateway" }] }),
    async (seen) => {
      const { ctx, written } = await liveContext();
      await assertRejects(
        () =>
          runLive("createMdmCommandExecution", {
            ...WRITE_INPUTS.createMdmCommandExecution,
            dryRun: false,
            confirm: true,
          }, ctx),
        Error,
        "502",
      );
      assertEquals(seen.length, 1);
      assertEquals(written.length, 0);
    },
  );
});

Deno.test("MDM command and create records are keyed by target", async () => {
  await withNoNetwork(async () => {
    const { ctx, written } = await liveContext();
    await runLive(
      "createMdmCommandExecution",
      WRITE_INPUTS.createMdmCommandExecution,
      ctx,
    );
    await runLive("createMdmCommandExecution", {
      ...WRITE_INPUTS.createMdmCommandExecution,
      serialNumbers: ["SN-TEST-0002"],
    }, ctx);
    await runLive("createBlueprint", { name: "Alpha" }, ctx);
    await runLive("createBlueprint", { name: "Beta" }, ctx);
    assertNotEquals(written[0].name, written[1].name);
    assertNotEquals(written[2].name, written[3].name);
    assertStringIncludes(
      written[0].name,
      "mutation-mdmcommand-erase_device-sn-test-0001-",
    );
  });
});

Deno.test("targetKey is stable, order-insensitive for ID lists, and distinguishes targets", () => {
  assertEquals(targetKey(["b", "a"]), targetKey(["a", "b"]));
  assertNotEquals(targetKey("Fleet A"), targetKey("fleet-a"));
  assert(/^[a-z0-9-]+$/.test(targetKey("Odd / Name ✓")));
});

Deno.test("assignDevices sends one batched activity and stores it", async () => {
  await withFakeApi(
    () =>
      json(201, {
        data: {
          id: "ACT1",
          type: "orgDeviceActivities",
          attributes: {
            status: "IN_PROGRESS",
            subStatus: "SUBMITTED",
            createdDateTime: "2026-01-01T00:00:00Z",
          },
        },
      }),
    async (seen) => {
      const { ctx, written } = await liveContext();
      await runLive("assignDevices", {
        mdmServerId: "M1",
        deviceIds: ["SN-TEST-0001", "SN-TEST-0002"],
        dryRun: false,
        confirm: true,
      }, ctx);
      assertEquals(seen.length, 1);
      assertEquals(seen[0].method, "POST");
      assertEquals(seen[0].url, `${API}/v1/orgDeviceActivities`);
      const body = seen[0].body as {
        data: {
          attributes: { activityType: string };
          relationships: {
            devices: { data: unknown[] };
            mdmServer: { data: { id: string } };
          };
        };
      };
      assertEquals(body.data.attributes.activityType, "ASSIGN_DEVICES");
      assertEquals(body.data.relationships.devices.data.length, 2);
      assertEquals(body.data.relationships.mdmServer.data.id, "M1");
      assertEquals(written[0].spec, "activity");
      assertEquals(written[0].name, "activity-ACT1");
      assertEquals(written[0].data.status, "IN_PROGRESS");
      assertEquals(written[0].data.deviceIds, ["SN-TEST-0001", "SN-TEST-0002"]);
    },
  );
});

Deno.test("unassignDevices refuses a 2xx with no activity ID rather than storing a blank record", async () => {
  await withFakeApi(() => json(201, { data: {} }), async () => {
    const { ctx, written } = await liveContext();
    await assertRejects(
      () =>
        runLive("unassignDevices", {
          mdmServerId: "M1",
          deviceIds: ["SN-TEST-0001"],
          dryRun: false,
          confirm: true,
        }, ctx),
      Error,
      "no activity ID",
    );
    assertEquals(written.length, 0);
  });
});

Deno.test("getActivity carries the service and device list forward from the stored record", async () => {
  await withFakeApi(
    () =>
      json(200, {
        data: {
          id: "ACT1",
          type: "orgDeviceActivities",
          attributes: {
            status: "COMPLETED",
            subStatus: "COMPLETED_WITH_SUCCESS",
            downloadUrl:
              "https://logs.example.com/log.csv?X-Amz-Date=20260101T000000Z&X-Amz-Expires=3600&X-Amz-Signature=deadbeef",
          },
        },
      }),
    async (seen) => {
      const { ctx, written } = await liveContext({
        "activity-ACT1": {
          activityId: "ACT1",
          activityType: "ASSIGN_DEVICES",
          mdmServerId: "M1",
          deviceIds: ["SN-TEST-0001"],
        },
      });
      await runLive("getActivity", { activityId: "ACT1" }, ctx);
      assertEquals(seen[0].url, `${API}/v1/orgDeviceActivities/ACT1`);
      assertEquals(written[0].data.mdmServerId, "M1");
      assertEquals(written[0].data.deviceIds, ["SN-TEST-0001"]);
      assertEquals(written[0].data.activityType, "ASSIGN_DEVICES");
      assertEquals(written[0].data.status, "COMPLETED");
      assertEquals(written[0].data.downloadHost, "logs.example.com");
      assertEquals(
        written[0].data.downloadExpiresAt,
        "2026-01-01T01:00:00.000Z",
      );
      assertEquals("downloadUrl" in written[0].data, false);
      assert(!JSON.stringify(written[0].data).includes("deadbeef"));
    },
  );
});

Deno.test("getActivity with no stored record falls back to the activity's relationships", async () => {
  await withFakeApi(
    () =>
      json(200, {
        data: {
          id: "ACT2",
          type: "orgDeviceActivities",
          attributes: { status: "IN_PROGRESS" },
          relationships: {
            mdmServer: { data: { type: "mdmServers", id: "M2" } },
          },
        },
      }),
    async () => {
      const { ctx, written } = await liveContext();
      await runLive("getActivity", { activityId: "ACT2" }, ctx);
      assertEquals(written[0].data.mdmServerId, "M2");
      assertEquals(written[0].data.deviceIds, []);
    },
  );
});

Deno.test("request GET runs immediately and masks secret-named fields it stores", async () => {
  await withFakeApi(
    () => json(200, { data: { id: "W", attributes: { secret: "leak" } } }),
    async (seen) => {
      const { ctx, written } = await liveContext();
      await runLive("request", {
        path: "/v1/webhooks/W",
        query: "fields[webhooks]=name",
      }, ctx);
      assertEquals(seen[0].method, "GET");
      assertEquals(
        seen[0].url,
        `${API}/v1/webhooks/W?fields%5Bwebhooks%5D=name`,
      );
      assertEquals(written[0].spec, "response");
      assert(!JSON.stringify(written[0].data).includes("leak"));
    },
  );
});

Deno.test("request refuses foreign and userinfo paths before any network call", async () => {
  await withNoNetwork(async () => {
    const { ctx, written } = await liveContext();
    for (
      const path of [
        "https://evil.example/v1/x",
        "@evil.example/v1/x",
        "/v2/x",
        "/v1/../x",
      ]
    ) {
      await assertRejects(() => runLive("request", { path }, ctx), Error);
    }
    assertEquals(written.length, 0);
  });
});

Deno.test("request DELETE needs confirm; a live PATCH is sent and recorded as a mutation", async () => {
  await withNoNetwork(async () => {
    const { ctx } = await liveContext();
    await assertRejects(
      () =>
        runLive("request", {
          method: "DELETE",
          path: "/v1/blueprints/B",
          dryRun: false,
        }, ctx),
      Error,
      "confirm=true",
    );
  });
  await withFakeApi(() => json(200, { data: { id: "B" } }), async (seen) => {
    const { ctx, written } = await liveContext();
    await runLive("request", {
      method: "PATCH",
      path: "/v1/blueprints/B",
      body: JSON.stringify({ data: { attributes: { password: "pw" } } }),
      dryRun: false,
      confirm: true,
    }, ctx);
    assertEquals(seen.length, 1);
    assertEquals(seen[0].method, "PATCH");
    assertEquals(written[0].spec, "mutation");
    assertEquals(written[0].data.executed, true);
    assert(!JSON.stringify(written[0].data).includes('"pw"'));
    assert(!written[0].name.endsWith("-dryrun"));
  });
});

Deno.test("getDeviceCoverage stores the truncated flag", async () => {
  await withFakeApi(
    (_r, n) =>
      json(200, {
        data: [{
          id: `C${n}`,
          type: "appleCareCoverage",
          attributes: { status: "ACTIVE" },
        }],
        links: {
          next:
            `${API}/v1/orgDevices/SN-TEST-0001/appleCareCoverage?cursor=${n}`,
        },
      }),
    async (seen) => {
      const { ctx, written } = await liveContext();
      await runLive("getDeviceCoverage", { deviceId: "SN-TEST-0001" }, ctx);
      assertEquals(seen.length, 10);
      assertEquals(written[0].data.truncated, true);
      assertEquals((written[0].data.data as unknown[]).length, 10);
    },
  );
});

Deno.test("listDevices applies the selector and records counts", async () => {
  await withFakeApi(
    () =>
      json(200, {
        data: [
          {
            id: "SN-TEST-0001",
            type: "orgDevices",
            attributes: { status: "ASSIGNED" },
          },
          {
            id: "SN-TEST-0002",
            type: "orgDevices",
            attributes: { status: "UNASSIGNED" },
          },
        ],
      }),
    async (seen) => {
      const { ctx, written } = await liveContext();
      await runLive("listDevices", {
        selector: 'status == "UNASSIGNED"',
        fields: "status",
      }, ctx);
      assertEquals(
        seen[0].url,
        `${API}/v1/orgDevices?limit=100&fields%5BorgDevices%5D=status`,
      );
      assertEquals(written[0].name, "collection-orgDevices");
      assertEquals(written[0].data.count, 1);
      assertEquals(written[0].data.matchedFrom, 2);
      assertEquals(written[0].data.truncated, false);
    },
  );
});

Deno.test("sync rolls up devices and services", async () => {
  await withFakeApi(
    (req) =>
      req.url.includes("/v1/mdmServers")
        ? json(200, {
          data: [{
            id: "M1",
            type: "mdmServers",
            attributes: { serverName: "Acme MDM" },
          }],
        })
        : json(200, {
          data: [
            {
              id: "SN-TEST-0001",
              type: "orgDevices",
              attributes: { productFamily: "Mac", status: "UNASSIGNED" },
            },
            {
              id: "SN-TEST-0002",
              type: "orgDevices",
              attributes: { productFamily: "iPad", status: "ASSIGNED" },
            },
          ],
        }),
    async () => {
      const { ctx, written } = await liveContext();
      await runLive("sync", {}, ctx);
      assertEquals(written[0].spec, "org");
      assertEquals(written[0].data.deviceCount, 2);
      assertEquals(written[0].data.mdmServiceCount, 1);
      assertEquals(written[0].data.unassignedDeviceCount, 1);
      assertEquals(written[0].data.devicesByProductFamily, { Mac: 1, iPad: 1 });
    },
  );
});

Deno.test("a single-object read surfaces API failures without storing anything", async () => {
  await withFakeApi(
    () => json(403, { errors: [{ title: "Forbidden" }] }),
    async () => {
      const { ctx, written } = await liveContext();
      await assertRejects(
        () => runLive("getUser", { userId: "U1" }, ctx),
        Error,
        "role problem",
      );
      assertEquals(written.length, 0);
    },
  );
});

/** Paths the URL parser would rewrite into a device-action endpoint. */
const SMUGGLED_PATHS = [
  "/v1/x/%2e%2e/mdmCommandExecutions",
  "/v1/x/%2E%2E/mdmCommandExecutions",
  "/v1/x/.%2e/mdmCommandExecutions",
  "/v1/%2e/mdmCommandExecutions",
  "/v1/x\\..\\mdmCommandExecutions",
  "/v1/mdmCommandExecutions\t",
  "/v1/mdm\nCommandExecutions",
  "/v1/x/%2e%2e/orgDeviceActivities",
  "/v1/x\\..\\orgDeviceActivities",
  "/v1/orgDeviceActivities\n",
  "/v1/x%2fmdmCommandExecutions",
  "/v1/x%5c..%5cmdmCommandExecutions",
];

Deno.test("request: normalization tricks never reach the network, even with dryRun=false", async () => {
  await withNoNetwork(async () => {
    for (const path of SMUGGLED_PATHS) {
      const { ctx, written } = await liveContext();
      await assertRejects(
        () =>
          runLive("request", {
            method: "POST",
            path,
            body: "{}",
            dryRun: false,
            confirm: false,
          }, ctx),
        Error,
        undefined,
        JSON.stringify(path),
      );
      assertEquals(written.length, 0, JSON.stringify(path));
    }
  });
});

Deno.test("request: smuggled paths are refused even with confirm=true", async () => {
  await withNoNetwork(async () => {
    for (const path of SMUGGLED_PATHS) {
      const { ctx, written } = await liveContext();
      await assertRejects(
        () =>
          runLive("request", {
            method: "POST",
            path,
            body: "{}",
            dryRun: false,
            confirm: true,
          }, ctx),
        Error,
      );
      assertEquals(written.length, 0, JSON.stringify(path));
    }
  });
});

Deno.test("request: every non-GET needs confirm, including a relationship PATCH and a harmless-looking POST", async () => {
  await withNoNetwork(async () => {
    for (
      const [method, path] of [
        ["PATCH", "/v1/blueprints/B/relationships/orgDevices"],
        ["POST", "/v1/webhookPings"],
        ["POST", "/v1/mdmCommandExecutions"],
        ["DELETE", "/v1/webhooks/W"],
      ]
    ) {
      const { ctx, written } = await liveContext();
      await assertRejects(
        () =>
          runLive("request", { method, path, body: "{}", dryRun: false }, ctx),
        Error,
        "confirm=true",
      );
      assertEquals(written.length, 0, `${method} ${path}`);
    }
  });
});

Deno.test("request: a GET with a body is refused", async () => {
  await withNoNetwork(async () => {
    const { ctx, written } = await liveContext();
    await assertRejects(
      () => runLive("request", { path: "/v1/orgDevices", body: "{}" }, ctx),
      Error,
      "GET cannot carry a body",
    );
    assertEquals(written.length, 0);
  });
});

Deno.test("webhook URLs must be https", async () => {
  await withNoNetwork(async () => {
    const { ctx, written } = await liveContext();
    await assertRejects(() =>
      runLive("createWebhook", {
        ...WRITE_INPUTS.createWebhook,
        url: "http://example.com/hook",
      }, ctx)
    );
    await assertRejects(
      () =>
        runLive("updateWebhook", {
          webhookId: "W",
          url: "http://example.com/hook",
        }, ctx),
    );
    assertEquals(written.length, 0);
  });
});

Deno.test("describeDownloadUrl keeps only host and expiry", () => {
  assertEquals(
    describeDownloadUrl(
      "https://logs.example.com/x?Expires=1767225600&Signature=s",
    ),
    {
      downloadHost: "logs.example.com",
      downloadExpiresAt: "2026-01-01T00:00:00.000Z",
    },
  );
  assertEquals(describeDownloadUrl("https://logs.example.com/x"), {
    downloadHost: "logs.example.com",
    downloadExpiresAt: "",
  });
  assertEquals(describeDownloadUrl(undefined), {
    downloadHost: "",
    downloadExpiresAt: "",
  });
});

Deno.test("the passthrough masks a presigned downloadUrl in stored responses", async () => {
  await withFakeApi(
    () =>
      json(200, {
        data: {
          id: "A",
          attributes: {
            downloadUrl: "https://logs.example.com/x?sig=secretsig",
          },
        },
      }),
    async () => {
      const { ctx, written } = await liveContext();
      await runLive("request", { path: "/v1/orgDeviceActivities/A" }, ctx);
      assert(!JSON.stringify(written[0].data).includes("secretsig"));
    },
  );
});

Deno.test("updateWebhook needs confirm to change the URL or disable it, not to rename", async () => {
  await withNoNetwork(async () => {
    for (
      const input of [
        { webhookId: "W", url: "https://example.com/new", dryRun: false },
        { webhookId: "W", enabled: false, dryRun: false },
      ]
    ) {
      const { ctx, written } = await liveContext();
      await assertRejects(
        () => runLive("updateWebhook", input, ctx),
        Error,
        "confirm=true",
      );
      assertEquals(written.length, 0);
    }
  });
  await withFakeApi(() => json(200, { data: { id: "W" } }), async (seen) => {
    const { ctx, written } = await liveContext();
    await runLive("updateWebhook", {
      webhookId: "W",
      name: "renamed",
      dryRun: false,
    }, ctx);
    await runLive("updateWebhook", {
      webhookId: "W",
      enabled: false,
      dryRun: false,
      confirm: true,
    }, ctx);
    assertEquals(seen.length, 2);
    assertEquals(written.map((w) => w.data.executed), [true, true]);
  });
});

Deno.test("passthrough writes store and log the query, and key the record by it", async () => {
  await withNoNetwork(async () => {
    const { ctx, written, infos } = await liveContext();
    await runLive("request", {
      method: "POST",
      path: "/v1/webhookPings",
      query: "a=1&b=two",
      body: "{}",
    }, ctx);
    await runLive("request", {
      method: "POST",
      path: "/v1/webhookPings",
      query: "a=2",
      body: "{}",
    }, ctx);
    await runLive("request", {
      method: "POST",
      path: "/v1/webhookPings",
      query: "password=pw",
      body: "{}",
    }, ctx);
    assertEquals(written[0].data.query, { a: "1", b: "two" });
    assertNotEquals(written[0].name, written[1].name);
    assert(
      infos.some((l) =>
        l.includes("POST /v1/webhookPings?a=***&b=*** not sent")
      ),
      infos.join("\n"),
    );
    assertEquals(written[2].data.query, { password: "***" });
    assert(!infos.some((l) => l.includes("pw&") || l.endsWith("=pw")));
  });
  await withFakeApi(() => json(200, {}), async (seen) => {
    const { ctx, written, infos } = await liveContext();
    await runLive("request", {
      method: "POST",
      path: "/v1/webhookPings",
      query: "a=1",
      body: "{}",
      dryRun: false,
      confirm: true,
    }, ctx);
    assertEquals(seen[0].url, `${API}/v1/webhookPings?a=1`);
    assertEquals(written[0].data.query, { a: "1" });
    assert(
      infos.some((l) => l.includes("sending POST /v1/webhookPings?a=***")),
    );
  });
});

Deno.test("a non-Apple endpoint fails the pre-flight check", async () => {
  const check = model.checks.credentialsConfigured;
  const base = {
    clientId: "BUSINESSAPI.00000000-0000-0000-0000-000000000000",
    keyId: "00000000-0000-0000-0000-000000000000",
    privateKey: await throwawayKey(),
  };
  assertEquals((await check.execute({ globalArgs: base })).pass, true);
  const bad = await check.execute({
    globalArgs: { ...base, tokenUrl: "https://evil.example/token" },
  });
  assertEquals(bad.pass, false);
  assert(bad.errors!.some((e) => e.includes("not an Apple endpoint")));
  assertEquals(
    (await check.execute({
      globalArgs: {
        ...base,
        tokenUrl: "https://idp.example.com/token",
        allowNonAppleEndpoints: true,
      },
    })).pass,
    true,
  );
});

Deno.test("updateWebhook needs confirm to change event types or the secret", async () => {
  await withNoNetwork(async () => {
    for (
      const input of [
        {
          webhookId: "W",
          eventTypes: ["ORG_DEVICE_ATTRIBUTE_CHANGED"],
          dryRun: false,
        },
        { webhookId: "W", secret: "new-secret", dryRun: false },
      ]
    ) {
      const { ctx, written } = await liveContext();
      await assertRejects(
        () => runLive("updateWebhook", input, ctx),
        Error,
        "confirm=true",
      );
      assertEquals(written.length, 0);
    }
  });
  await withFakeApi(() => json(200, { data: { id: "W" } }), async (seen) => {
    const { ctx } = await liveContext();
    await runLive("updateWebhook", {
      webhookId: "W",
      enabled: true,
      dryRun: false,
    }, ctx);
    await runLive("updateWebhook", {
      webhookId: "W",
      secret: "new-secret",
      dryRun: false,
      confirm: true,
    }, ctx);
    assertEquals(seen.length, 2);
  });
});

Deno.test("createWebhook sends only with dryRun=false and confirm=true", async () => {
  await withNoNetwork(async () => {
    const { ctx, written } = await liveContext();
    await assertRejects(
      () =>
        runLive("createWebhook", {
          ...WRITE_INPUTS.createWebhook,
          dryRun: false,
        }, ctx),
      Error,
      "confirm=true",
    );
    assertEquals(written.length, 0);
  });
});

Deno.test("allowNonAppleEndpoints logs a WARNING line on every method", async () => {
  await withNoNetwork(async () => {
    const { ctx, infos } = await liveContext();
    await runLive("pingWebhook", { webhookId: "W" }, ctx);
    assert(!infos.some((l) => l.startsWith("WARNING")));
    const override = await liveContext();
    override.ctx.globalArgs = {
      ...override.ctx.globalArgs,
      allowNonAppleEndpoints: true,
    };
    await runLive("pingWebhook", { webhookId: "W" }, override.ctx);
    assert(
      override.infos.some((l) =>
        l.startsWith("WARNING: allowNonAppleEndpoints is on")
      ),
    );
  });
});

Deno.test("empty query values are neither stored, logged, nor part of the record name", async () => {
  await withNoNetwork(async () => {
    const { ctx, written, infos } = await liveContext();
    await runLive("request", {
      method: "POST",
      path: "/v1/webhookPings",
      query: "a=&b=1",
      body: "{}",
    }, ctx);
    await runLive("request", {
      method: "POST",
      path: "/v1/webhookPings",
      query: "b=1",
      body: "{}",
    }, ctx);
    await runLive("request", {
      method: "POST",
      path: "/v1/webhookPings",
      query: "a=",
      body: "{}",
    }, ctx);
    assertEquals(written[0].data.query, { b: "1" });
    assertEquals(written[0].name, written[1].name);
    assertEquals(written[2].data.query, {});
    assert(infos.some((l) => l.includes("/v1/webhookPings?b=*** not sent")));
    assert(infos.some((l) => l.includes("/v1/webhookPings not sent")));
    assert(!infos.some((l) => l.includes("a=")));
  });
});

Deno.test("secret-looking keys are masked in stored passthrough requests and responses", async () => {
  await withFakeApi(
    () =>
      json(200, {
        data: { attributes: { accessToken: "resp-tok", keyType: "PERSONAL" } },
      }),
    async () => {
      const { ctx, written } = await liveContext();
      await runLive("request", {
        method: "PATCH",
        path: "/v1/webhooks/W",
        query: "apiKey=qk",
        body: JSON.stringify({
          clientSecret: "cs",
          credentials: "cr",
          name: "ok",
        }),
        dryRun: false,
        confirm: true,
      }, ctx);
      const stored = JSON.stringify(written[0].data);
      for (const leaked of ["resp-tok", "qk", '"cs"', '"cr"']) {
        assert(!stored.includes(leaked), leaked);
      }
      assert(stored.includes("PERSONAL"));
      assert(stored.includes('"ok"'));
    },
  );
});

Deno.test("no query value ever appears in a record name or log line, even under keys the mask misses", async () => {
  // xyzzy and plugh are keys no masking rule recognises: the guarantee for
  // names and logs must not depend on the matcher.
  const query = "xyzzy=SENTINEL1&plugh=SENTINEL2&apiKey=SENTINEL3&limit=5";
  const check = (written: Written[], infos: string[]) => {
    for (const w of written) {
      assert(!/sentinel/i.test(w.name), `${w.name} leaks a query value`);
    }
    for (const line of infos) {
      assert(!/sentinel/i.test(line), `log leaks a query value: ${line}`);
    }
  };
  await withNoNetwork(async () => {
    const { ctx, written, infos } = await liveContext();
    for (const method of ["POST", "PATCH", "DELETE"]) {
      await runLive("request", {
        method,
        path: "/v1/webhooks/W",
        query,
        body: "{}",
      }, ctx);
    }
    assertEquals(written.length, 3);
    check(written, infos);
    // A key the mask misses is still stored as sent (the documented rule),
    // while a recognised one is masked.
    assertEquals(
      (written[0].data.query as Record<string, string>).xyzzy,
      "SENTINEL1",
    );
    assertEquals(
      (written[0].data.query as Record<string, string>).apiKey,
      "***",
    );
  });
  await withFakeApi(() => json(200, {}), async (seen) => {
    const { ctx, written, infos } = await liveContext();
    await runLive("request", {
      method: "POST",
      path: "/v1/webhookPings",
      query,
      body: "{}",
      dryRun: false,
      confirm: true,
    }, ctx);
    assertStringIncludes(seen[0].url, "SENTINEL1");
    check(written, infos);
  });
});

Deno.test("requestRecordName uses method, path, and sorted keys only — nothing derived from values", () => {
  const a = requestRecordName("POST", "/v1/x", { b: "1", a: "2" });
  assertEquals(a, requestRecordName("POST", "/v1/x", { a: "2", b: "1" }));
  // Different values, same keys: same name (latest version wins), so no hash
  // of a value can be brute-forced back out of it.
  assertEquals(a, requestRecordName("POST", "/v1/x", { a: "482913", b: "1" }));
  assertNotEquals(a, requestRecordName("POST", "/v1/x", { a: "2" }));
  assertEquals(a, `mutation-request-post-${targetKey("/v1/x?a&b")}`);
  assertEquals(
    requestRecordName("DELETE", "/v1/x", {}),
    `mutation-request-delete-${targetKey("/v1/x")}`,
  );
  assertEquals(queryForLog({ token: "t", plain: "p" }), "?token=***&plain=***");
  assertEquals(queryForLog({}), "");
});

Deno.test("the webhook create name carries no part of the URL", async () => {
  await withNoNetwork(async () => {
    const { ctx, written } = await liveContext();
    await runLive("createWebhook", {
      ...WRITE_INPUTS.createWebhook,
      url: "https://example.com/hook/TOKENSENTINEL?k=QSENTINEL",
    }, ctx);
    assert(!/sentinel/i.test(written[0].name), written[0].name);
  });
});

Deno.test("createBlueprint needs confirm only when it seeds devices, users, or groups", async () => {
  await withNoNetwork(async () => {
    for (
      const extra of [
        { orgDeviceIds: ["SN-TEST-0001"] },
        { userIds: ["U1"] },
        { userGroupIds: ["G1"] },
      ]
    ) {
      const { ctx, written } = await liveContext();
      await assertRejects(
        () =>
          runLive(
            "createBlueprint",
            { name: "Acme", ...extra, dryRun: false },
            ctx,
          ),
        Error,
        "confirm=true",
      );
      assertEquals(written.length, 0);
    }
  });
  await withFakeApi(() => json(201, { data: { id: "B1" } }), async (seen) => {
    const { ctx } = await liveContext();
    await runLive("createBlueprint", {
      name: "Acme",
      appIds: ["A1"],
      dryRun: false,
    }, ctx);
    await runLive("createBlueprint", {
      name: "Acme 2",
      orgDeviceIds: ["SN-TEST-0001"],
      dryRun: false,
      confirm: true,
    }, ctx);
    assertEquals(seen.length, 2);
  });
});

Deno.test("updateBlueprintMembers add needs confirm like remove", async () => {
  await withNoNetwork(async () => {
    const { ctx, written } = await liveContext();
    await assertRejects(
      () =>
        runLive("updateBlueprintMembers", {
          blueprintId: "B",
          relationship: "configurations",
          action: "add",
          ids: ["C1"],
          dryRun: false,
        }, ctx),
      Error,
      "confirm=true",
    );
    assertEquals(written.length, 0);
  });
  await withFakeApi(() => new Response(null, { status: 204 }), async (seen) => {
    const { ctx } = await liveContext();
    await runLive("updateBlueprintMembers", {
      blueprintId: "B",
      relationship: "configurations",
      action: "add",
      ids: ["C1"],
      dryRun: false,
      confirm: true,
    }, ctx);
    assertEquals(seen[0].method, "POST");
    assertEquals(
      seen[0].url,
      `${API}/v1/blueprints/B/relationships/configurations`,
    );
  });
});

Deno.test("updateWebhook errors never echo the URL", async () => {
  await withNoNetwork(async () => {
    const { ctx } = await liveContext();
    for (
      const url of [
        "http://hook.example/x?token=UPDURL_SENTINEL",
        "notaurl UPDBAD_SENTINEL",
      ]
    ) {
      const err = await assertRejects(() =>
        runLive("updateWebhook", { webhookId: "W1", url }, ctx)
      );
      assert(
        !String((err as Error).message).includes("SENTINEL"),
        String((err as Error).message),
      );
    }
  });
});

Deno.test("passthrough query keys must be plain names, and the refusal echoes nothing", async () => {
  await withNoNetwork(async () => {
    const { ctx, written } = await liveContext();
    const err = await assertRejects(
      () =>
        runLive("request", {
          method: "POST",
          path: "/v1/blueprints",
          query: "token%3DKEYENC_SENTINEL=1",
        }, ctx),
      Error,
      "invalid name",
    );
    assert(!err.message.includes("SENTINEL"));
    assertEquals(written.length, 0);
  });
});

Deno.test("a refused path is not echoed in the error", async () => {
  await withNoNetwork(async () => {
    const { ctx } = await liveContext();
    const err = await assertRejects(() =>
      runLive("request", {
        method: "POST",
        path: "/v1/x/%2e%2e/PATH_SENTINEL",
        dryRun: true,
      }, ctx)
    );
    assert(!(err as Error).message.includes("SENTINEL"));
  });
});

Deno.test("Apple errors that echo a sent query or body value are scrubbed", async () => {
  // JSON:API detail echoing the query value.
  await withFakeApi(
    (req) =>
      json(400, {
        errors: [{
          title: "bad",
          detail: `The value '${
            new URL(req.url).searchParams.get("filter")
          }' is not valid`,
        }],
      }),
    async () => {
      const { ctx } = await liveContext();
      const err = await assertRejects(
        () =>
          runLive("request", {
            path: "/v1/orgDevices",
            query: "filter=ECHO_SENTINEL",
          }, ctx),
        Error,
        "is not valid",
      );
      assert(!err.message.includes("ECHO_SENTINEL"), err.message);
    },
  );
  // Non-JSON body echoing the whole URL.
  await withFakeApi(
    (req) => new Response(`bad request for ${req.url}`, { status: 400 }),
    async () => {
      const { ctx } = await liveContext();
      const err = await assertRejects(
        () =>
          runLive("request", {
            path: "/v1/orgDevices",
            query: "xyzzy=RAW_SENTINEL",
          }, ctx),
      );
      assert(
        !(err as Error).message.includes("RAW_SENTINEL"),
        (err as Error).message,
      );
    },
  );
  // A body value (an MDM password) echoed back in a conflict.
  await withFakeApi(
    (req) =>
      json(409, {
        errors: [{ detail: `conflict on ${JSON.stringify(req.body)}` }],
      }),
    async () => {
      const { ctx } = await liveContext();
      const err = await assertRejects(() =>
        runLive("createMdmCommandExecution", {
          commandType: "SET_FIRMWARE_PASSWORD",
          serialNumbers: ["SN-TEST-0001"],
          channel: "DEVICE",
          newPassword: ["FWPW", "SENTINEL"].join("_"),
          dryRun: false,
          confirm: true,
        }, ctx)
      );
      assert(
        !(err as Error).message.includes("FWPW_SENTINEL"),
        (err as Error).message,
      );
      // The method and path prefix is ours and stays readable.
      assertStringIncludes(
        (err as Error).message,
        "POST /v1/mdmCommandExecutions — 409",
      );
    },
  );
});

Deno.test("record names and log lines collapse a query key that is not a plain name", () => {
  const name = requestRecordName("POST", "/v1/x", {
    "token=KEYENC_SENTINEL": "1",
  });
  assert(!/sentinel/i.test(name), name);
  assertEquals(
    queryForLog({ "token=KEYENC_SENTINEL": "1" }),
    "?invalid-key=***",
  );
});

Deno.test("reads mask secret-looking keys in stored records", async () => {
  await withFakeApi(
    (req) =>
      req.url.includes("/v1/webhooks/W1")
        ? json(200, {
          data: {
            id: "W1",
            type: "webhooks",
            attributes: {
              name: "w",
              url: "https://example.com/x",
              secret: "RAWSECRET1",
              apiKey: "RAWKEY1",
            },
          },
        })
        : json(200, {
          data: [{
            id: "W1",
            type: "webhooks",
            attributes: { name: "w", secret: "RAWSECRET2", apiKey: "RAWKEY2" },
          }],
        }),
    async () => {
      const { ctx, written } = await liveContext();
      await runLive("getWebhook", { webhookId: "W1" }, ctx);
      await runLive("listWebhooks", {}, ctx);
      const stored = JSON.stringify(written.map((w) => w.data));
      for (const v of ["RAWSECRET1", "RAWKEY1", "RAWSECRET2", "RAWKEY2"]) {
        assert(!stored.includes(v), v);
      }
      assertStringIncludes(stored, '"name":"w"');
    },
  );
});
