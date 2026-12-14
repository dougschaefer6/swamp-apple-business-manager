import { assertEquals, assertThrows } from "jsr:@std/assert@1.0.13";
import {
  buildBlueprintCreate,
  buildBlueprintLinkage,
  buildBlueprintUpdate,
  buildMdmCommand,
  buildWebhookCreate,
  buildWebhookPing,
  buildWebhookRedelivery,
  buildWebhookUpdate,
  DESTRUCTIVE_MDM_COMMANDS,
  isSecretKey,
  MDM_COMMAND_TYPES,
  redactBody,
  REDACTED,
  shouldSend,
} from "./_writes.ts";

Deno.test("shouldSend: a dry run never sends, even with confirm", () => {
  assertEquals(
    shouldSend("x", { dryRun: true, confirm: true, destructive: true }),
    false,
  );
  assertEquals(
    shouldSend("x", { dryRun: true, confirm: false, destructive: false }),
    false,
  );
});

Deno.test("shouldSend: a live destructive write without confirm throws", () => {
  assertThrows(
    () =>
      shouldSend("deleteBlueprint", {
        dryRun: false,
        confirm: false,
        destructive: true,
      }),
    Error,
    "confirm=true",
  );
});

Deno.test("shouldSend: live writes go out when the gate is satisfied", () => {
  assertEquals(
    shouldSend("x", { dryRun: false, confirm: false, destructive: false }),
    true,
  );
  assertEquals(
    shouldSend("x", { dryRun: false, confirm: true, destructive: true }),
    true,
  );
});

Deno.test("only the two Lost Mode follow-ups are non-destructive", () => {
  const safe = MDM_COMMAND_TYPES.filter((t) =>
    !DESTRUCTIVE_MDM_COMMANDS.has(t)
  );
  assertEquals(safe.sort(), ["DISABLE_LOST_MODE", "PLAY_LOST_MODE_SOUND"]);
});

Deno.test("buildBlueprintCreate omits empty relationships", () => {
  assertEquals(
    buildBlueprintCreate({ name: "Kiosks", description: "", members: {} }),
    { data: { type: "blueprints", attributes: { name: "Kiosks" } } },
  );
  const body = buildBlueprintCreate({
    name: "Kiosks",
    description: "Lobby iPads",
    members: { apps: ["a1"], orgDevices: ["SER1", "SER2"], users: [] },
  }) as { data: { relationships: Record<string, unknown> } };
  assertEquals(Object.keys(body.data.relationships).sort(), [
    "apps",
    "orgDevices",
  ]);
  assertEquals(body.data.relationships.orgDevices, {
    data: [{ type: "orgDevices", id: "SER1" }, {
      type: "orgDevices",
      id: "SER2",
    }],
  });
});

Deno.test("buildBlueprintUpdate refuses an empty patch", () => {
  assertThrows(
    () => buildBlueprintUpdate({ blueprintId: "B", name: "", description: "" }),
    Error,
    "needs a new name",
  );
  assertEquals(
    buildBlueprintUpdate({ blueprintId: "B", name: "New", description: "" }),
    { data: { type: "blueprints", id: "B", attributes: { name: "New" } } },
  );
});

Deno.test("buildBlueprintLinkage types each ID with the relationship", () => {
  assertEquals(buildBlueprintLinkage("userGroups", ["g1"]), {
    data: [{ type: "userGroups", id: "g1" }],
  });
});

Deno.test("webhook bodies match the documented request shapes", () => {
  assertEquals(
    buildWebhookCreate({
      name: "n",
      url: "https://example.com/hook",
      eventTypes: ["ORG_DEVICE_ATTRIBUTE_CHANGED"],
      enabled: true,
      secret: "s",
    }),
    {
      data: {
        type: "webhooks",
        attributes: {
          name: "n",
          enabled: true,
          eventTypes: ["ORG_DEVICE_ATTRIBUTE_CHANGED"],
          secret: "s",
          url: "https://example.com/hook",
        },
      },
    },
  );
  assertEquals(buildWebhookPing("W"), {
    data: {
      type: "webhookPings",
      relationships: { webhook: { data: { type: "webhooks", id: "W" } } },
    },
  });
  assertEquals(buildWebhookRedelivery("D"), {
    data: {
      type: "webhookDeliveries",
      relationships: {
        template: { data: { type: "webhookDeliveries", id: "D" } },
      },
    },
  });
});

Deno.test("buildWebhookUpdate sends only what was set and refuses an empty patch", () => {
  assertEquals(
    buildWebhookUpdate({
      webhookId: "W",
      name: "",
      url: "",
      eventTypes: [],
      enabled: false,
      secret: "",
    }),
    { data: { type: "webhooks", id: "W", attributes: { enabled: false } } },
  );
  assertThrows(
    () =>
      buildWebhookUpdate({
        webhookId: "W",
        name: "",
        url: "",
        eventTypes: [],
        secret: "",
      }),
    Error,
    "at least one",
  );
});

Deno.test("buildMdmCommand builds targets and keeps applicable params", () => {
  assertEquals(
    buildMdmCommand({
      commandType: "DEVICE_LOCK",
      channel: "DEVICE",
      serialNumbers: ["SER1", " SER2 "],
      params: { message: "Return to IT", phoneNumber: "" },
    }),
    {
      data: {
        type: "mdmCommandExecutions",
        attributes: {
          channel: "DEVICE",
          commandType: "DEVICE_LOCK",
          targets: [{ serialNumber: "SER1" }, { serialNumber: "SER2" }],
          commandParam: { message: "Return to IT" },
        },
      },
    },
  );
});

Deno.test("buildMdmCommand rejects params that don't apply to the command", () => {
  assertThrows(
    () =>
      buildMdmCommand({
        commandType: "PLAY_LOST_MODE_SOUND",
        channel: "DEVICE",
        serialNumbers: ["SER1"],
        params: { preserveDataPlan: true },
      }),
    Error,
    "does not apply",
  );
});

Deno.test("buildMdmCommand enforces Lost Mode, target count, and duplicates", () => {
  assertThrows(
    () =>
      buildMdmCommand({
        commandType: "ENABLE_LOST_MODE",
        channel: "DEVICE",
        serialNumbers: ["SER1"],
        params: {},
      }),
    Error,
    "requires message",
  );
  assertThrows(
    () =>
      buildMdmCommand({
        commandType: "DISABLE_LOST_MODE",
        channel: "DEVICE",
        serialNumbers: Array.from({ length: 101 }, (_, i) => `S${i}`),
        params: {},
      }),
    Error,
    "at most 100",
  );
  assertThrows(
    () =>
      buildMdmCommand({
        commandType: "DISABLE_LOST_MODE",
        channel: "DEVICE",
        serialNumbers: ["S1", "S1"],
        params: {},
      }),
    Error,
    "duplicates",
  );
});

Deno.test("redactBody masks the webhook secret and MDM passwords", () => {
  const body = buildMdmCommand({
    commandType: "SET_FIRMWARE_PASSWORD",
    channel: "DEVICE",
    serialNumbers: ["SER1"],
    params: { newPassword: "n3w", currentPassword: "old", password: "p" },
  });
  const red = redactBody(body) as {
    data: { attributes: { commandParam: Record<string, string> } };
  };
  assertEquals(red.data.attributes.commandParam, {
    newPassword: REDACTED,
    currentPassword: REDACTED,
    password: REDACTED,
  });
  const hook = redactBody(buildWebhookCreate({
    name: "n",
    url: "https://example.com",
    eventTypes: [],
    enabled: true,
    secret: "topsecret",
  })) as { data: { attributes: { secret: string; name: string } } };
  assertEquals(hook.data.attributes.secret, REDACTED);
  assertEquals(hook.data.attributes.name, "n");
});

Deno.test("isSecretKey masks any secret-looking key but not keyType", () => {
  for (
    const k of [
      "secret",
      "clientSecret",
      "password",
      "newPassword",
      "currentPassword",
      "accessToken",
      "token",
      "apiKey",
      "privateKey",
      "credentials",
      "downloadUrl",
    ]
  ) {
    assertEquals(isSecretKey(k), true, k);
  }
  for (const k of ["keyType", "name", "url", "eventTypes", "message"]) {
    assertEquals(isSecretKey(k), false, k);
  }
});

Deno.test("redactBody keeps keyType but masks a nested token", () => {
  assertEquals(
    redactBody({
      a: { keyType: "PERSONAL", refreshToken: "t" },
      list: [{ apiKey: "k" }],
    }),
    {
      a: { keyType: "PERSONAL", refreshToken: REDACTED },
      list: [{ apiKey: REDACTED }],
    },
  );
});

Deno.test("isSecretKey matches whole words, case-insensitively, with the new words", () => {
  for (
    const k of [
      "Authorization",
      "authorization",
      "Cookie",
      "set-cookie",
      "sig",
      "X-Amz-Signature",
      "X-Amz-Credential",
      "devicePIN",
      "pin",
      "passcode",
      "unlockPasscode",
      "DownloadURL",
      "DOWNLOADURL",
      "API_KEY",
      "ClientSecret",
      "SESSION_TOKEN",
    ]
  ) {
    assertEquals(isSecretKey(k), true, k);
  }
  for (
    const k of [
      "monkey",
      "keyId",
      "KeyID",
      "KEYTYPE",
      "keyType",
      "turkey",
      "pinned",
      "signed",
      "design",
      "tokenizer",
    ]
  ) {
    assertEquals(isSecretKey(k), false, k);
  }
});

Deno.test("boolean values are never masked, even under a secret-looking key", () => {
  assertEquals(isSecretKey("hasPassword", true), false);
  assertEquals(isSecretKey("passcodePresent", false), false);
  assertEquals(
    redactBody({
      passcodeSet: true,
      passcode: "1234",
      keyId: "K1",
      monkey: "m",
    }),
    { passcodeSet: true, passcode: REDACTED, keyId: "K1", monkey: "m" },
  );
});

Deno.test("isSecretKey catches compound keys the word rule alone misses", () => {
  for (
    const k of [
      "apikey",
      "accesstoken",
      "token1",
      "secret2",
      "password1",
      "APITOKEN",
      "SECRETKEY",
      "client_assertion",
      "pwd",
      "passphrase",
      "pincode",
      "privatekey",
      "unlockToken",
      "activationLockBypassCode",
      "bearer",
      "jwt",
      "otp",
      "sessionId",
      "key",
      "escrowKey",
      "recovery_key2",
    ]
  ) {
    assertEquals(isSecretKey(k), true, k);
  }
  for (
    const k of [
      "keyId",
      "keyType",
      "monkey",
      "hockey",
      "tokenizer",
      "turkey",
      "statusCode",
      "name",
    ]
  ) {
    assertEquals(isSecretKey(k), false, k);
  }
});

Deno.test("isSecretKey folds full-width characters and strips zero-width ones", () => {
  assertEquals(isSecretKey("ａｐｉｋｅｙ"), true); // full-width apikey
  assertEquals(isSecretKey("pass​word"), true);
  assertEquals(isSecretKey("api﻿Key"), true);
  assertEquals(isSecretKey("ｋｅｙＩｄ"), false); // full-width keyId
});

Deno.test("isSecretKey masks infix compounds the re-gate listed", () => {
  for (
    const k of [
      "secretvalue",
      "tokenvalue",
      "passwordvalue",
      "clientsecretvalue",
      "apiKeyValue",
      "apikeyvalue",
      "userpasswords",
      "sharedKey",
      "authkey",
      "privkey",
      "keyData",
      "keyMaterial",
      "escrowedKey",
      "passCode",
      "sessionid",
      "bearertoken",
      "refreshtoken",
      "xauthtoken",
      "sasToken",
      "recoveryLockPassword",
      "accessKeyId2",
      "tokenType",
      "pass",
      "totp",
      "mfaCode",
      "otpcode",
      "hmac",
      "fileVaultPRK",
      "authorizationheader",
      "connectionString",
      "verificationCode",
      "pinhash",
    ]
  ) {
    assertEquals(isSecretKey(k, "v"), true, k);
  }
  for (
    const k of [
      "keyId",
      "keyType",
      "monkey",
      "hockey",
      "turkey",
      "tokenizer",
      "tokenized",
      "name",
    ]
  ) {
    assertEquals(isSecretKey(k, "v"), false, k);
  }
});
