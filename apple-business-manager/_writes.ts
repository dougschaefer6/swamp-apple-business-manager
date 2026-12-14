/**
 * Pure request builders and safety gates for the write methods of the Apple
 * Business Manager model — blueprints, webhooks, and device management
 * commands. Nothing here touches the network, so every payload shape and every
 * refusal can be unit-tested without a tenant.
 *
 * @module
 */

/** Blueprint relationships Apple exposes, each with its own linkage endpoint. */
export const BLUEPRINT_RELATIONSHIPS = [
  "apps",
  "configurations",
  "packages",
  "orgDevices",
  "users",
  "userGroups",
] as const;

/** One of the six blueprint relationship names. */
export type BlueprintRelationship = typeof BLUEPRINT_RELATIONSHIPS[number];

/** Webhook event types documented in the `WebhookEventType` type alias. */
export const WEBHOOK_EVENT_TYPES = [
  "ORG_DEVICE_ATTRIBUTE_CHANGED",
  "ORG_DEVICE_ATTRIBUTE_MIGRATION_DETAILS_CHANGED",
  "ORG_DEVICE_RELATIONSHIP_ASSIGNED_SERVER_CHANGED",
  "ORG_DEVICE_RELATIONSHIP_WARRANTY_CHANGED",
] as const;

/** Command types documented in the `MdmCommandType` type alias. */
export const MDM_COMMAND_TYPES = [
  "DEVICE_LOCK",
  "ERASE_DEVICE",
  "CLEAR_PASSCODE",
  "SET_RECOVERY_LOCK",
  "ROTATE_FILE_VAULT_KEY",
  "SET_FIRMWARE_PASSWORD",
  "ENABLE_LOST_MODE",
  "DISABLE_LOST_MODE",
  "PLAY_LOST_MODE_SOUND",
] as const;

/** One documented device management command type. */
export type MdmCommandType = typeof MDM_COMMAND_TYPES[number];

/**
 * Command types that lock a user out, destroy data, or replace a secret the
 * organization may depend on. Sending one needs `confirm=true` on top of
 * `dryRun=false`. Only the two Lost Mode follow-ups are left out: disabling
 * Lost Mode and playing its sound neither lock nor erase anything.
 */
export const DESTRUCTIVE_MDM_COMMANDS: ReadonlySet<MdmCommandType> = new Set([
  "DEVICE_LOCK",
  "ERASE_DEVICE",
  "CLEAR_PASSCODE",
  "SET_RECOVERY_LOCK",
  "ROTATE_FILE_VAULT_KEY",
  "SET_FIRMWARE_PASSWORD",
  "ENABLE_LOST_MODE",
]);

/** Apple caps one command execution at 100 target serial numbers. */
export const MDM_MAX_TARGETS = 100;

/** Placeholder written wherever a secret would otherwise be stored. */
export const REDACTED = "***";

/**
 * Decide whether a write may go out. Returns `false` for a dry run (the caller
 * records the planned request and stops); returns `true` when the request may
 * be sent; throws when a live destructive write lacks `confirm=true`.
 */
export function shouldSend(
  operation: string,
  opts: { dryRun: boolean; confirm: boolean; destructive: boolean },
): boolean {
  if (opts.dryRun) return false;
  if (opts.destructive && !opts.confirm) {
    throw new Error(
      `${operation} is destructive: set confirm=true as well as dryRun=false to send it. ` +
        "Run it once with dryRun=true (the default) to review the exact request first.",
    );
  }
  return true;
}

/** JSON:API linkage list for one relationship, e.g. `[{type:"apps",id}]`. */
export function linkages(
  type: string,
  ids: string[],
): Array<{ type: string; id: string }> {
  return ids.map((id) => ({ type, id }));
}

/** Body for `POST /v1/blueprints`. Empty relationship lists are omitted. */
export function buildBlueprintCreate(input: {
  name: string;
  description: string;
  members: Partial<Record<BlueprintRelationship, string[]>>;
}): Record<string, unknown> {
  const attributes: Record<string, string> = { name: input.name };
  if (input.description) attributes.description = input.description;
  const relationships: Record<string, unknown> = {};
  for (const rel of BLUEPRINT_RELATIONSHIPS) {
    const ids = input.members[rel] ?? [];
    if (ids.length > 0) relationships[rel] = { data: linkages(rel, ids) };
  }
  const data: Record<string, unknown> = { type: "blueprints", attributes };
  if (Object.keys(relationships).length > 0) data.relationships = relationships;
  return { data };
}

/**
 * Body for `PATCH /v1/blueprints/{id}`. Only name and description are sent;
 * membership changes go through the add/remove linkage endpoints, whose
 * semantics are explicit, rather than through a relationship replace here.
 */
export function buildBlueprintUpdate(input: {
  blueprintId: string;
  name: string;
  description: string;
}): Record<string, unknown> {
  const attributes: Record<string, string> = {};
  if (input.name) attributes.name = input.name;
  if (input.description) attributes.description = input.description;
  if (Object.keys(attributes).length === 0) {
    throw new Error("updateBlueprint needs a new name, description, or both");
  }
  return { data: { type: "blueprints", id: input.blueprintId, attributes } };
}

/** Body for adding to or removing from one blueprint relationship. */
export function buildBlueprintLinkage(
  relationship: BlueprintRelationship,
  ids: string[],
): Record<string, unknown> {
  return { data: linkages(relationship, ids) };
}

/** Body for `POST /v1/webhooks`. */
export function buildWebhookCreate(input: {
  name: string;
  url: string;
  eventTypes: string[];
  enabled: boolean;
  secret: string;
}): Record<string, unknown> {
  return {
    data: {
      type: "webhooks",
      attributes: {
        name: input.name,
        enabled: input.enabled,
        eventTypes: input.eventTypes,
        secret: input.secret,
        url: input.url,
      },
    },
  };
}

/** Body for `PATCH /v1/webhooks/{id}`; only the supplied attributes are sent. */
export function buildWebhookUpdate(input: {
  webhookId: string;
  name: string;
  url: string;
  eventTypes: string[];
  enabled?: boolean;
  secret: string;
}): Record<string, unknown> {
  const attributes: Record<string, unknown> = {};
  if (input.name) attributes.name = input.name;
  if (input.url) attributes.url = input.url;
  if (input.eventTypes.length > 0) attributes.eventTypes = input.eventTypes;
  if (input.enabled !== undefined) attributes.enabled = input.enabled;
  if (input.secret) attributes.secret = input.secret;
  if (Object.keys(attributes).length === 0) {
    throw new Error(
      "updateWebhook needs at least one of name, url, eventTypes, enabled, secret",
    );
  }
  return { data: { type: "webhooks", id: input.webhookId, attributes } };
}

/** Body for `POST /v1/webhookPings`. */
export function buildWebhookPing(webhookId: string): Record<string, unknown> {
  return {
    data: {
      type: "webhookPings",
      relationships: { webhook: { data: { type: "webhooks", id: webhookId } } },
    },
  };
}

/** Body for `POST /v1/webhookDeliveries` — a redelivery of an existing one. */
export function buildWebhookRedelivery(
  deliveryId: string,
): Record<string, unknown> {
  return {
    data: {
      type: "webhookDeliveries",
      relationships: {
        template: { data: { type: "webhookDeliveries", id: deliveryId } },
      },
    },
  };
}

/** The `MdmCommandParams` fields, all optional and command-specific. */
export interface MdmCommandParamsInput {
  message?: string;
  phoneNumber?: string;
  footnote?: string;
  newPassword?: string;
  currentPassword?: string;
  password?: string;
  keyType?: string;
  preserveDataPlan?: boolean;
  disallowProximitySetup?: boolean;
}

/** Which command types each `MdmCommandParams` field applies to, per Apple. */
const PARAM_APPLIES_TO: Record<keyof MdmCommandParamsInput, MdmCommandType[]> =
  {
    message: ["DEVICE_LOCK", "ENABLE_LOST_MODE"],
    phoneNumber: ["DEVICE_LOCK", "ENABLE_LOST_MODE"],
    footnote: ["ENABLE_LOST_MODE"],
    newPassword: ["SET_RECOVERY_LOCK", "SET_FIRMWARE_PASSWORD"],
    currentPassword: ["SET_RECOVERY_LOCK", "SET_FIRMWARE_PASSWORD"],
    password: ["SET_FIRMWARE_PASSWORD"],
    keyType: ["ROTATE_FILE_VAULT_KEY"],
    preserveDataPlan: ["ERASE_DEVICE"],
    disallowProximitySetup: ["ERASE_DEVICE"],
  };

/**
 * Build and validate the body for `POST /v1/mdmCommandExecutions`. Rejects a
 * parameter that doesn't apply to the command type, Lost Mode without a message
 * or phone number, duplicate serials, and more than 100 targets.
 */
export function buildMdmCommand(input: {
  commandType: MdmCommandType;
  channel: string;
  serialNumbers: string[];
  params: MdmCommandParamsInput;
}): Record<string, unknown> {
  const serials = input.serialNumbers.map((s) => s.trim()).filter(Boolean);
  if (serials.length === 0) {
    throw new Error("serialNumbers needs at least one device serial number");
  }
  if (serials.length > MDM_MAX_TARGETS) {
    throw new Error(
      `Apple accepts at most ${MDM_MAX_TARGETS} serial numbers per command execution; got ${serials.length}`,
    );
  }
  if (new Set(serials).size !== serials.length) {
    throw new Error("serialNumbers contains duplicates");
  }

  const commandParam: Record<string, unknown> = {};
  for (const [key, value] of Object.entries(input.params)) {
    if (value === undefined || value === "") continue;
    const allowed = PARAM_APPLIES_TO[key as keyof MdmCommandParamsInput];
    if (!allowed) throw new Error(`Unknown command parameter ${key}`);
    if (!allowed.includes(input.commandType)) {
      throw new Error(
        `${key} does not apply to ${input.commandType}; Apple documents it for ${
          allowed.join(", ")
        }`,
      );
    }
    commandParam[key] = value;
  }
  if (
    input.commandType === "ENABLE_LOST_MODE" &&
    !commandParam.message && !commandParam.phoneNumber
  ) {
    throw new Error("ENABLE_LOST_MODE requires message, phoneNumber, or both");
  }

  const attributes: Record<string, unknown> = {
    channel: input.channel,
    commandType: input.commandType,
    targets: serials.map((serialNumber) => ({ serialNumber })),
  };
  if (Object.keys(commandParam).length > 0) {
    attributes.commandParam = commandParam;
  }
  return { data: { type: "mdmCommandExecutions", attributes } };
}

/** Words that mark a key as secret wherever they appear as a whole word. */
const SECRET_WORD =
  /^(secrets?|passwords?|passwd|passphrase|pwd|tokens?|credentials?|assertion|authorization|auth|cookies?|bearer|jwt|session|otp|totp|mfa|hmac|prk|pass|sig|signature|pin|pincode|passcode)$/;

/**
 * Endings that mark a compound key as secret even with no word boundary, e.g.
 * `apitoken`, `clientsecret`, `unlocktoken`, `activationLockBypassCode`.
 */
const SECRET_SUFFIX =
  /(secrets?|password|passwd|passphrase|pwd|tokens?|credentials?|assertion|bypasscode)$/;

/**
 * Substrings that mark a key as secret anywhere in its compacted lowercase
 * form, e.g. `clientsecretvalue`, `userpasswords`, `apikeyvalue`, `escrowedKey`.
 * `token` counts unless it is part of `tokeniz…` (tokenizer, tokenized).
 */
const SECRET_INFIX =
  /secret|passw|passphrase|credential|token(?!iz)|apikey|privatekey|privkey|accesskey|sharedkey|authkey|keydata|keymaterial|escrowedkey|passcode|sessionid|authorization|connectionstring|otpcode|mfacode|verificationcode|pinhash/;

/** `<prefix>key` compounds that hold key material, e.g. `apikey`, `privateKey`. */
const SECRET_KEY_SUFFIX =
  /^(.*(api|private|secret|access|signing|encryption|escrow|recovery|client))?keys?$/;

/**
 * Keys (compared after normalisation) that contain a secret-looking word but
 * name an identifier or a type rather than holding a secret.
 */
const NON_SECRET_KEYS: ReadonlySet<string> = new Set(["keyid", "keytype"]);

/** Keys masked whole: Apple's presigned result-log link. */
const ALWAYS_SECRET_KEYS: ReadonlySet<string> = new Set(["downloadurl"]);

/** NFKC-fold (full-width letters become ASCII) and drop zero-width characters. */
function normaliseKey(k: string): string {
  return k.normalize("NFKC").replace(
    /[\u00AD\u180E\u200B-\u200F\u2060-\u2064\uFEFF]/g,
    "",
  );
}

/**
 * Split a key into lowercase words at camelCase humps, acronym boundaries,
 * letter/digit boundaries, and any non-alphanumeric separator:
 * `clientSecret` → client, secret; `X-Amz-Signature` → x, amz, signature;
 * `devicePIN` → device, pin; `token1` → token, 1; `monkey` stays one word.
 */
function keyWords(k: string): string[] {
  return k
    .replace(/([a-z0-9])([A-Z])/g, "$1 $2")
    .replace(/([A-Z]+)([A-Z][a-z])/g, "$1 $2")
    .replace(/([A-Za-z])([0-9])/g, "$1 $2")
    .replace(/([0-9])([A-Za-z])/g, "$1 $2")
    .split(/[^A-Za-z0-9]+/)
    .filter((w) => w !== "")
    .map((w) => w.toLowerCase());
}

/**
 * Whether a key's value is masked by {@link redactBody}. After NFKC folding and
 * stripping zero-width characters, a key is secret when:
 *
 * - any whole word is secret(s), password(s), passwd, passphrase, pwd,
 *   token(s), credential(s), assertion, authorization, auth, cookie(s),
 *   bearer, jwt, session, otp, totp, mfa, hmac, prk, pass, sig, signature,
 *   pin, pincode, or passcode; or
 * - the key with separators and trailing digits removed ends with secret(s),
 *   password, passwd, passphrase, pwd, token(s), credential(s), assertion, or
 *   bypasscode; or
 * - it is `key`/`keys`, or ends with key(s) after api, private, secret, access,
 *   signing, encryption, escrow, recovery, or client; or
 * - the compacted key contains secret, passw, passphrase, credential, token
 *   (not tokeniz…), apikey, privatekey, privkey, accesskey, sharedkey, authkey,
 *   keydata, keymaterial, escrowedkey, passcode, sessionid, authorization,
 *   connectionstring, otpcode, mfacode, verificationcode, or pinhash; or
 * - it is `downloadUrl`.
 *
 * All comparisons are case-insensitive. `keyId` and `keyType` are exempt, and
 * so is a boolean value, which says whether a secret exists rather than what
 * it is. `monkey`, `hockey`, and `tokenizer` are not masked.
 */
export function isSecretKey(k: string, value?: unknown): boolean {
  if (typeof value === "boolean") return false;
  const key = normaliseKey(k);
  const compact = key.toLowerCase().replace(/[^a-z0-9]+/g, "");
  if (NON_SECRET_KEYS.has(compact)) return false;
  if (ALWAYS_SECRET_KEYS.has(compact)) return true;
  if (keyWords(key).some((w) => SECRET_WORD.test(w))) return true;
  if (SECRET_INFIX.test(compact)) return true;
  const stem = compact.replace(/[0-9]+$/, "");
  return SECRET_SUFFIX.test(stem) || SECRET_KEY_SUFFIX.test(stem);
}

/**
 * Deep-copy a request body with every secret replaced by `***` — every key
 * {@link isSecretKey} flags — so stored previews, results, and queries never
 * carry them. Record names and log lines do not rely on this: they never
 * contain query values at all.
 */
export function redactBody(body: unknown): unknown {
  if (Array.isArray(body)) return body.map(redactBody);
  if (body && typeof body === "object") {
    const out: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(body as Record<string, unknown>)) {
      const secret = isSecretKey(k, v);
      out[k] = secret && v !== undefined && v !== "" ? REDACTED : redactBody(v);
    }
    return out;
  }
  return body;
}
