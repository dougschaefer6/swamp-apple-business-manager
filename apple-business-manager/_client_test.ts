import {
  assert,
  assertEquals,
  assertNotEquals,
  assertRejects,
  assertStringIncludes,
  assertThrows,
} from "jsr:@std/assert@1.0.13";
import {
  apiFetch,
  AppleBusinessGlobalArgsSchema,
  createClientAssertion,
  describeNetworkError,
  endpointProblems,
  fetchAllPages,
  flatten,
  getAccessToken,
  importSigningKey,
  isTrustedCacheFile,
  normaliseEcho,
  resolveApiUrl,
  scrubSentValues,
  tally,
  tokenCacheKey,
  tokenCachePath,
} from "./_client.ts";

/** PEM label SEC1 keys carry — and, misleadingly, the one Apple puts on PKCS#8. */
const SEC1_LABEL = "EC PRIVATE KEY";
/** PEM label a correctly-armoured PKCS#8 key carries. */
const PKCS8_LABEL = "PRIVATE KEY";

/**
 * Wrap an already-encoded body in PEM armour. The label is interpolated rather
 * than written inline so the repo's leak scanner doesn't match its own fixtures.
 */
function armourRaw(body: string, label: string): string {
  return `-----BEGIN ${label}-----\n${body}\n-----END ${label}-----\n`;
}

/** Base64 with 64-column line breaks, matching PEM armour. */
function armour(der: Uint8Array, label: string): string {
  let bin = "";
  for (const b of der) bin += String.fromCharCode(b);
  const b64 = btoa(bin).replace(/(.{64})/g, "$1\n").replace(/\n$/, "");
  return armourRaw(b64, label);
}

/** Generate a throwaway P-256 key and return its PKCS#8 DER. */
async function freshPkcs8(): Promise<Uint8Array> {
  const pair = await crypto.subtle.generateKey(
    { name: "ECDSA", namedCurve: "P-256" },
    true,
    ["sign", "verify"],
  );
  return new Uint8Array(
    await crypto.subtle.exportKey("pkcs8", pair.privateKey),
  );
}

/**
 * Pull the inner SEC1 `ECPrivateKey` out of a PKCS#8 envelope, so the SEC1
 * import path can be exercised without shipping a fixture key.
 */
function extractSec1(pkcs8: Uint8Array): Uint8Array {
  let i = 1;
  i += (pkcs8[i] & 0x80) ? 1 + (pkcs8[i] & 0x7f) : 1; // outer SEQUENCE length
  i += 2 + pkcs8[i + 1]; // skip version INTEGER
  i += 2 + pkcs8[i + 1]; // skip AlgorithmIdentifier SEQUENCE
  assertEquals(pkcs8[i], 0x04, "expected the privateKey OCTET STRING");
  let len = pkcs8[i + 1];
  let start = i + 2;
  if (len & 0x80) {
    const n = len & 0x7f;
    len = 0;
    for (let k = 0; k < n; k++) len = (len << 8) | pkcs8[i + 2 + k];
    start = i + 2 + n;
  }
  return pkcs8.slice(start, start + len);
}

Deno.test("importSigningKey accepts a correctly labelled PKCS#8 key", async () => {
  const pem = armour(await freshPkcs8(), PKCS8_LABEL);
  const key = await importSigningKey(pem);
  assertEquals((key.algorithm as EcKeyAlgorithm).namedCurve, "P-256");
  assertEquals(key.usages, ["sign"]);
});

Deno.test("importSigningKey accepts a genuine SEC1 key", async () => {
  const pem = armour(extractSec1(await freshPkcs8()), SEC1_LABEL);
  const key = await importSigningKey(pem);
  assertEquals((key.algorithm as EcKeyAlgorithm).namedCurve, "P-256");
});

Deno.test("importSigningKey accepts PKCS#8 mislabelled as SEC1 — the shape Apple Business Manager issues", async () => {
  // Apple armours a PKCS#8 body with a SEC1 header. Anything that
  // branches on the label mis-parses it, so detection must read the DER.
  const pem = armour(await freshPkcs8(), SEC1_LABEL);
  const key = await importSigningKey(pem);
  assertEquals((key.algorithm as EcKeyAlgorithm).namedCurve, "P-256");
});

Deno.test("importSigningKey reports an empty key clearly", async () => {
  await assertRejects(
    () => importSigningKey(""),
    Error,
    "privateKey is empty",
  );
});

Deno.test("importSigningKey reports unparseable armour clearly", async () => {
  await assertRejects(
    () => importSigningKey(armourRaw("!!!!", SEC1_LABEL)),
    Error,
    "not valid base64",
  );
});

Deno.test("createClientAssertion signs a verifiable ES256 JWT with Apple's claims", async () => {
  const pair = await crypto.subtle.generateKey(
    { name: "ECDSA", namedCurve: "P-256" },
    true,
    ["sign", "verify"],
  );
  const pkcs8 = new Uint8Array(
    await crypto.subtle.exportKey("pkcs8", pair.privateKey),
  );
  const g = AppleBusinessGlobalArgsSchema.parse({
    clientId: "BUSINESSAPI.00000000-0000-0000-0000-000000000000",
    keyId: "00000000-0000-0000-0000-000000000001",
    privateKey: armour(pkcs8, PKCS8_LABEL),
  });

  const jwt = await createClientAssertion(g);
  const [h, p, s] = jwt.split(".");
  const decode = (part: string) =>
    JSON.parse(atob(part.replace(/-/g, "+").replace(/_/g, "/")));

  const header = decode(h);
  assertEquals(header.alg, "ES256");
  assertEquals(header.kid, g.keyId);

  const payload = decode(p);
  assertEquals(payload.sub, g.clientId);
  assertEquals(payload.iss, g.clientId);
  // The audience carries /v2 even though the token POST does not — a mismatch
  // here is the usual cause of invalid_client.
  assertEquals(payload.aud, "https://account.apple.com/auth/oauth2/v2/token");
  assertEquals(payload.exp - payload.iat, 3600);
  assert(typeof payload.jti === "string" && payload.jti.length > 0);

  const sig = Uint8Array.from(
    atob(s.replace(/-/g, "+").replace(/_/g, "/")),
    (c) => c.charCodeAt(0),
  );
  // JWS wants the raw r||s pair, not a DER SEQUENCE.
  assertEquals(sig.length, 64);
  assert(
    await crypto.subtle.verify(
      { name: "ECDSA", hash: "SHA-256" },
      pair.publicKey,
      sig,
      new TextEncoder().encode(`${h}.${p}`),
    ),
    "assertion signature must verify against the matching public key",
  );
});

Deno.test("createClientAssertion refuses to sign without a clientId or keyId", async () => {
  const pem = armour(await freshPkcs8(), PKCS8_LABEL);
  await assertRejects(
    () =>
      createClientAssertion(
        AppleBusinessGlobalArgsSchema.parse({ keyId: "k", privateKey: pem }),
      ),
    Error,
    "clientId is not set",
  );
  await assertRejects(
    () =>
      createClientAssertion(
        AppleBusinessGlobalArgsSchema.parse({
          clientId: "BUSINESSAPI.x",
          privateKey: pem,
        }),
      ),
    Error,
    "keyId is not set",
  );
});

Deno.test("global argument defaults match Apple's documented endpoints", () => {
  const g = AppleBusinessGlobalArgsSchema.parse({});
  assertEquals(g.apiBaseUrl, "https://api-business.apple.com");
  assertEquals(g.tokenUrl, "https://account.apple.com/auth/oauth2/token");
  assertEquals(g.audience, "https://account.apple.com/auth/oauth2/v2/token");
  assertEquals(g.scope, "business.api");
  assertStringIncludes(g.tokenUrl, "account.apple.com");
});

Deno.test("assertionTtlSeconds is bounded by Apple's 180-day ceiling", () => {
  assertEquals(
    AppleBusinessGlobalArgsSchema.parse({ assertionTtlSeconds: 15552000 })
      .assertionTtlSeconds,
    15552000,
  );
  assert(
    !AppleBusinessGlobalArgsSchema.safeParse({ assertionTtlSeconds: 15552001 })
      .success,
  );
  assert(
    !AppleBusinessGlobalArgsSchema.safeParse({ assertionTtlSeconds: 30 })
      .success,
  );
});

Deno.test("flatten lifts JSON:API attributes to the top level", () => {
  assertEquals(
    flatten({
      id: "C02XY",
      type: "orgDevices",
      attributes: {
        serialNumber: "C02XY",
        productFamily: "Mac",
        status: "ASSIGNED",
      },
      relationships: { assignedServer: {} },
    }),
    {
      id: "C02XY",
      type: "orgDevices",
      serialNumber: "C02XY",
      productFamily: "Mac",
      status: "ASSIGNED",
    },
  );
});

Deno.test("flatten tolerates a resource with no attributes", () => {
  assertEquals(flatten({ id: "x", type: "orgDevices" }), {
    id: "x",
    type: "orgDevices",
  });
});

Deno.test("tally counts field values and buckets missing ones as UNKNOWN", () => {
  const devices = [
    { productFamily: "Mac" },
    { productFamily: "Mac" },
    { productFamily: "iPhone" },
    { productFamily: null },
    {},
  ];
  assertEquals(tally(devices, "productFamily"), {
    Mac: 2,
    iPhone: 1,
    UNKNOWN: 2,
  });
});

// ---------------------------------------------------------------------------
// Network path — every test below stubs globalThis.fetch and restores it.
// ---------------------------------------------------------------------------

const API = "https://api-business.apple.com";

/** One request the fake fetch saw. */
interface SeenRequest {
  url: string;
  method: string;
  auth: string | null;
  body: string | undefined;
}

/** A JSON response with optional extra headers. */
function json(
  status: number,
  body: unknown,
  headers: Record<string, string> = {},
): Response {
  return new Response(body === null ? null : JSON.stringify(body), {
    status,
    headers: { "content-type": "application/json", ...headers },
  });
}

let clientCounter = 0;

/**
 * Globals with a fresh throwaway key and a client ID no other test has used, so
 * the module's in-process token cache never leaks between tests.
 */
async function freshGlobals(extra: Record<string, unknown> = {}) {
  clientCounter++;
  return AppleBusinessGlobalArgsSchema.parse({
    clientId: `BUSINESSAPI.00000000-0000-0000-0000-${
      String(clientCounter).padStart(12, "0")
    }`,
    keyId: "00000000-0000-0000-0000-000000000000",
    privateKey: armour(await freshPkcs8(), PKCS8_LABEL),
    tokenCache: false,
    maxRetries: 2,
    ...extra,
  });
}

/**
 * Replace fetch for the duration of `fn`. The token endpoint always answers
 * with a numbered token; every API request goes to `api`.
 */
async function withFakeFetch(
  api: (req: SeenRequest, n: number) => Response | Promise<Response>,
  fn: (seen: { api: SeenRequest[]; tokens: number }) => Promise<void>,
): Promise<void> {
  const original = globalThis.fetch;
  const seen = { api: [] as SeenRequest[], tokens: 0 };
  globalThis.fetch =
    (async (input: string | URL | Request, init?: RequestInit) => {
      const url = String(input instanceof Request ? input.url : input);
      if (url.startsWith("https://account.apple.com/")) {
        seen.tokens++;
        return json(200, {
          access_token: `tok-${seen.tokens}`,
          expires_in: 3600,
        });
      }
      const headers = new Headers(init?.headers);
      const req: SeenRequest = {
        url,
        method: init?.method ?? "GET",
        auth: headers.get("authorization"),
        body: init?.body === undefined ? undefined : String(init.body),
      };
      seen.api.push(req);
      return await api(req, seen.api.length);
    }) as typeof fetch;
  try {
    await fn(seen);
  } finally {
    globalThis.fetch = original;
  }
}

Deno.test("resolveApiUrl keeps relative /v1/ paths and same-origin absolute URLs", () => {
  assertEquals(
    resolveApiUrl(API, "/v1/orgDevices").href,
    `${API}/v1/orgDevices`,
  );
  assertEquals(
    resolveApiUrl(`${API}/`, `${API}/v1/orgDevices?cursor=abc`).href,
    `${API}/v1/orgDevices?cursor=abc`,
  );
});

Deno.test("resolveApiUrl refuses a foreign absolute URL", () => {
  assertThrows(
    () => resolveApiUrl(API, "https://evil.example/v1/orgDevices"),
    Error,
    "Refusing to send credentials",
  );
  assertThrows(
    () => resolveApiUrl(API, "http://api-business.apple.com/v1/orgDevices"),
    Error,
    "Refusing to send credentials",
  );
});

Deno.test("resolveApiUrl refuses the userinfo trick and paths outside /v1/", () => {
  // Concatenated naively this becomes https://api-business.apple.com@evil.example/x
  assertThrows(() => resolveApiUrl(API, "@evil.example/x"), Error, "/v1/");
  assertThrows(
    () =>
      resolveApiUrl(API, `https://api-business.apple.com@evil.example/v1/x`),
    Error,
    "Refusing to send credentials",
  );
  assertThrows(() => resolveApiUrl(API, "/v2/orgDevices"), Error, "/v1/");
  assertThrows(() => resolveApiUrl(API, "//evil.example/v1/x"), Error, "/v1/");
  assertThrows(() => resolveApiUrl(API, "/v1/../oauth"), Error, "dot segments");
});

Deno.test("apiFetch refuses a foreign path before minting or sending anything", async () => {
  const g = await freshGlobals();
  await withFakeFetch(() => json(200, {}), async (seen) => {
    await assertRejects(
      () => apiFetch(g, "GET", "@evil.example/v1/x"),
      Error,
      "/v1/",
    );
    await assertRejects(
      () => apiFetch(g, "GET", "https://evil.example/v1/x"),
      Error,
      "Refusing to send credentials",
    );
    assertEquals(seen.api.length, 0);
    assertEquals(seen.tokens, 0);
  });
});

Deno.test("apiFetch sends the bearer token, query, and JSON body", async () => {
  const g = await freshGlobals();
  await withFakeFetch(() => json(201, { data: { id: "X" } }), async (seen) => {
    const res = await apiFetch(g, "POST", "/v1/blueprints", {
      query: { limit: 5, empty: "" },
      body: { data: { type: "blueprints" } },
    });
    assertEquals(res.status, 201);
    assertEquals((res.data as { data: { id: string } }).data.id, "X");
    assertEquals(seen.api[0].method, "POST");
    assertEquals(seen.api[0].url, `${API}/v1/blueprints?limit=5`);
    assertEquals(seen.api[0].auth, "Bearer tok-1");
    assertEquals(JSON.parse(seen.api[0].body!), {
      data: { type: "blueprints" },
    });
  });
});

Deno.test("apiFetch retries 429 honouring Retry-After, for POST too", async () => {
  const g = await freshGlobals();
  await withFakeFetch(
    (_r, n) =>
      n === 1
        ? json(429, null, { "retry-after": "0.01" })
        : json(200, { ok: 1 }),
    async (seen) => {
      const res = await apiFetch(g, "POST", "/v1/webhookPings", { body: {} });
      assertEquals(res.status, 200);
      assertEquals(seen.api.length, 2);
    },
  );
});

Deno.test("apiFetch retries 5xx for GET and DELETE", async () => {
  const g = await freshGlobals();
  for (const method of ["GET", "DELETE"]) {
    await withFakeFetch(
      (_r, n) =>
        n === 1 ? json(503, null, { "retry-after": "0.01" }) : json(200, {}),
      async (seen) => {
        await apiFetch(g, method, "/v1/blueprints/B");
        assertEquals(seen.api.length, 2, method);
      },
    );
  }
});

Deno.test("apiFetch never re-sends a POST or PATCH after a 5xx", async () => {
  const g = await freshGlobals();
  for (const method of ["POST", "PATCH"]) {
    await withFakeFetch(
      () =>
        json(502, { errors: [{ title: "Bad Gateway" }] }, {
          "retry-after": "0.01",
        }),
      async (seen) => {
        await assertRejects(
          () => apiFetch(g, method, "/v1/mdmCommandExecutions", { body: {} }),
          Error,
          "502 Bad Gateway",
        );
        assertEquals(seen.api.length, 1, method);
      },
    );
  }
});

Deno.test("apiFetch gives up after maxRetries", async () => {
  const g = await freshGlobals({ maxRetries: 1 });
  await withFakeFetch(
    () => json(429, null, { "retry-after": "0.01" }),
    async (seen) => {
      await assertRejects(
        () => apiFetch(g, "GET", "/v1/orgDevices"),
        Error,
        "429",
      );
      assertEquals(seen.api.length, 2);
    },
  );
});

Deno.test("apiFetch re-mints the token once on a 401", async () => {
  const g = await freshGlobals();
  await withFakeFetch(
    (_r, n) => n === 1 ? json(401, {}) : json(200, { data: [] }),
    async (seen) => {
      await apiFetch(g, "GET", "/v1/orgDevices");
      assertEquals(seen.tokens, 2);
      assertEquals(seen.api[0].auth, "Bearer tok-1");
      assertEquals(seen.api[1].auth, "Bearer tok-2");
    },
  );
  const g2 = await freshGlobals();
  await withFakeFetch(() => json(401, {}), async (seen) => {
    await assertRejects(
      () => apiFetch(g2, "GET", "/v1/orgDevices"),
      Error,
      "401",
    );
    assertEquals(seen.api.length, 2);
  });
});

Deno.test("apiFetch explains a 403 as a role problem and decodes JSON:API errors", async () => {
  const g = await freshGlobals();
  await withFakeFetch(
    () => json(403, { errors: [{ title: "Forbidden", detail: "no role" }] }),
    async () => {
      const err = await assertRejects(
        () => apiFetch(g, "GET", "/v1/users"),
        Error,
      );
      assertStringIncludes(err.message, "403 Forbidden: no role");
      assertStringIncludes(err.message, "role problem");
    },
  );
});

Deno.test("apiFetch returns an accepted non-2xx status instead of throwing", async () => {
  const g = await freshGlobals();
  await withFakeFetch(() => json(404, { errors: [] }), async () => {
    const res = await apiFetch(g, "DELETE", "/v1/webhooks/W", {
      acceptStatuses: [404],
    });
    assertEquals(res.status, 404);
  });
});

Deno.test("fetchAllPages follows same-origin links.next without re-appending the query", async () => {
  const g = await freshGlobals();
  await withFakeFetch(
    (_r, n) =>
      n === 1
        ? json(200, {
          data: [{ id: "A", type: "orgDevices" }],
          links: { next: `${API}/v1/orgDevices?cursor=2&limit=1` },
        })
        : json(200, { data: [{ id: "B", type: "orgDevices" }] }),
    async (seen) => {
      const out = await fetchAllPages(g, "/v1/orgDevices", {
        query: { limit: 1 },
      });
      assertEquals(out.resources.map((r) => r.id), ["A", "B"]);
      assertEquals(out.pages, 2);
      assertEquals(out.truncated, false);
      assertEquals(seen.api[0].url, `${API}/v1/orgDevices?limit=1`);
      assertEquals(seen.api[1].url, `${API}/v1/orgDevices?cursor=2&limit=1`);
    },
  );
});

Deno.test("fetchAllPages flags truncation at the page ceiling", async () => {
  const g = await freshGlobals();
  await withFakeFetch(
    (_r, n) =>
      json(200, {
        data: [{ id: `D${n}`, type: "orgDevices" }],
        links: { next: `${API}/v1/orgDevices?cursor=${n + 1}` },
      }),
    async (seen) => {
      const out = await fetchAllPages(g, "/v1/orgDevices", { maxPages: 2 });
      assertEquals(out.truncated, true);
      assertEquals(out.resources.length, 2);
      assertEquals(seen.api.length, 2);
    },
  );
});

Deno.test("fetchAllPages refuses a links.next on another origin", async () => {
  const g = await freshGlobals();
  await withFakeFetch(
    () =>
      json(200, {
        data: [{ id: "A", type: "orgDevices" }],
        links: { next: "https://evil.example/v1/orgDevices?cursor=2" },
      }),
    async (seen) => {
      await assertRejects(
        () => fetchAllPages(g, "/v1/orgDevices"),
        Error,
        "Refusing to send credentials to https://evil.example",
      );
      assertEquals(seen.api.length, 1);
      assert(seen.api.every((r) => r.url.startsWith(API)));
    },
  );
});

Deno.test("isTrustedCacheFile requires a private regular file owned by the caller", () => {
  const ok = { isFile: true, isSymlink: false, uid: 501, mode: 0o100600 };
  assertEquals(isTrustedCacheFile(ok, 501, "darwin"), true);
  assertEquals(isTrustedCacheFile({ ...ok, uid: 0 }, 501, "linux"), false);
  assertEquals(
    isTrustedCacheFile({ ...ok, mode: 0o100644 }, 501, "linux"),
    false,
  );
  assertEquals(
    isTrustedCacheFile({ ...ok, mode: 0o100660 }, 501, "linux"),
    false,
  );
  assertEquals(
    isTrustedCacheFile({ ...ok, isSymlink: true }, 501, "linux"),
    false,
  );
  assertEquals(
    isTrustedCacheFile({ ...ok, isFile: false }, 501, "linux"),
    false,
  );
  assertEquals(isTrustedCacheFile(ok, null, "linux"), false);
  assertEquals(
    isTrustedCacheFile({ ...ok, uid: null, mode: null }, null, "windows"),
    true,
  );
});

/** Point the token cache at a private temp dir for the duration of `fn`. */
async function withTempCacheDir(
  fn: (dir: string) => Promise<void>,
): Promise<void> {
  const dir = await Deno.makeTempDir();
  const saved = Deno.env.get("TMPDIR");
  Deno.env.set("TMPDIR", dir);
  try {
    await fn(dir);
  } finally {
    if (saved === undefined) Deno.env.delete("TMPDIR");
    else Deno.env.set("TMPDIR", saved);
    await Deno.remove(dir, { recursive: true });
  }
}

/** The cache key getAccessToken derives from a set of globals. */
function cacheKeyOf(g: Parameters<typeof tokenCacheKey>[0]) {
  return tokenCacheKey(g);
}

Deno.test({
  name: "the disk token cache is created 0600 and a trusted file is reused",
  ignore: Deno.build.os === "windows",
  fn: async () => {
    await withTempCacheDir(async () => {
      const g = await freshGlobals({ tokenCache: true });
      await withFakeFetch(() => json(200, {}), async (seen) => {
        assertEquals(await getAccessToken(g), "tok-1");
        assertEquals(seen.tokens, 1);
      });
      const path = (await tokenCachePath(cacheKeyOf(g)))!;
      const info = await Deno.stat(path);
      assertEquals(info.mode! & 0o777, 0o600);

      // A different credential set, whose cache file we plant ourselves.
      const g2 = await freshGlobals({ tokenCache: true });
      const path2 = (await tokenCachePath(cacheKeyOf(g2)))!;
      const expiresAt = Math.floor(Date.now() / 1000) + 3000;
      await Deno.writeTextFile(
        path2,
        JSON.stringify({ token: "planted", expiresAt }),
        {
          mode: 0o600,
        },
      );
      await withFakeFetch(() => json(200, {}), async (seen) => {
        assertEquals(await getAccessToken(g2), "planted");
        assertEquals(seen.tokens, 0);
      });
    });
  },
});

Deno.test({
  name:
    "a cache file readable by group or others is ignored and a fresh token minted",
  ignore: Deno.build.os === "windows",
  fn: async () => {
    await withTempCacheDir(async () => {
      const g = await freshGlobals({ tokenCache: true });
      const path = (await tokenCachePath(cacheKeyOf(g)))!;
      const expiresAt = Math.floor(Date.now() / 1000) + 3000;
      await Deno.writeTextFile(
        path,
        JSON.stringify({ token: "planted", expiresAt }),
      );
      await Deno.chmod(path, 0o644);
      await withFakeFetch(() => json(200, {}), async (seen) => {
        assertEquals(await getAccessToken(g), "tok-1");
        assertEquals(seen.tokens, 1);
      });
    });
  },
});

Deno.test({
  name: "a symlinked cache file is neither trusted nor written through",
  ignore: Deno.build.os === "windows",
  fn: async () => {
    await withTempCacheDir(async (dir) => {
      const g = await freshGlobals({ tokenCache: true });
      const path = (await tokenCachePath(cacheKeyOf(g)))!;
      const target = `${dir}/elsewhere.json`;
      const expiresAt = Math.floor(Date.now() / 1000) + 3000;
      await Deno.writeTextFile(
        target,
        JSON.stringify({ token: "planted", expiresAt }),
        {
          mode: 0o600,
        },
      );
      await Deno.symlink(target, path);
      await withFakeFetch(() => json(200, {}), async (seen) => {
        assertEquals(await getAccessToken(g), "tok-1");
        assertEquals(seen.tokens, 1);
      });
      assertStringIncludes(await Deno.readTextFile(target), "planted");
    });
  },
});

Deno.test("resolveApiUrl refuses anything the URL parser would rewrite", () => {
  for (
    const path of [
      "/v1/x/%2e%2e/mdmCommandExecutions",
      "/v1/x/%2E%2E/mdmCommandExecutions",
      "/v1/x/.%2e/mdmCommandExecutions",
      "/v1/%2e/mdmCommandExecutions",
      "/v1/x\\..\\mdmCommandExecutions",
      "/v1/mdmCommandExecutions\t",
      "/v1/mdm\nCommandExecutions",
      "/v1/a%2Fb",
      "/v1/a%5Cb",
      "/v1/a/./b",
      `${API}/v1/x/%2e%2e/orgDeviceActivities`,
      `${API}/v1/x/../orgDeviceActivities`,
    ]
  ) {
    assertThrows(
      () => resolveApiUrl(API, path),
      Error,
      undefined,
      JSON.stringify(path),
    );
  }
  // Ordinary encoded IDs still resolve to themselves.
  assertEquals(
    resolveApiUrl(API, "/v1/orgDevices/SN%20TEST").pathname,
    "/v1/orgDevices/SN%20TEST",
  );
});

Deno.test("apiBaseUrl must be https", () => {
  assertThrows(() =>
    AppleBusinessGlobalArgsSchema.parse({
      apiBaseUrl: "http://api-business.apple.com",
    })
  );
  assertThrows(
    () => resolveApiUrl("http://api-business.apple.com", "/v1/orgDevices"),
    Error,
    "https",
  );
});

Deno.test({
  name:
    "writing the cache replaces a planted symlink rather than writing through it",
  ignore: Deno.build.os === "windows",
  fn: async () => {
    await withTempCacheDir(async (dir) => {
      const g = await freshGlobals({ tokenCache: true });
      const path = (await tokenCachePath(cacheKeyOf(g)))!;
      const target = `${dir}/victim.json`;
      await Deno.writeTextFile(target, "original");
      await Deno.symlink(target, path);
      await withFakeFetch(() => json(200, {}), async () => {
        assertEquals(await getAccessToken(g), "tok-1");
      });
      assertEquals(await Deno.readTextFile(target), "original");
      const info = await Deno.lstat(path);
      assertEquals(info.isSymlink, false);
      assertEquals(info.mode! & 0o777, 0o600);
      const leftovers = [...Deno.readDirSync(dir)].filter((e) =>
        e.name.endsWith(".tmp")
      );
      assertEquals(leftovers.length, 0);
    });
  },
});

Deno.test("tokenUrl must be https and on account.apple.com unless explicitly overridden", async () => {
  assertThrows(() =>
    AppleBusinessGlobalArgsSchema.parse({
      tokenUrl: "http://account.apple.com/auth/oauth2/token",
    })
  );
  const defaults = AppleBusinessGlobalArgsSchema.parse({});
  assertEquals(endpointProblems(defaults), []);
  assertEquals(
    endpointProblems({
      ...defaults,
      apiBaseUrl: "https://api-school.apple.com",
    }),
    [],
  );
  assertEquals(
    endpointProblems({ ...defaults, tokenUrl: "https://evil.example/token" })
      .length,
    1,
  );
  assertEquals(
    endpointProblems({ ...defaults, apiBaseUrl: "https://api.evil.example" })
      .length,
    1,
  );
  assertEquals(
    endpointProblems({
      ...defaults,
      tokenUrl: "https://account.apple.com.evil.example/token",
    }).length,
    1,
  );
  assertEquals(
    endpointProblems({
      ...defaults,
      tokenUrl: "https://idp.example.com/token",
      allowNonAppleEndpoints: true,
    }),
    [],
  );
  // The override never relaxes https.
  assertEquals(
    endpointProblems({
      ...defaults,
      tokenUrl: "http://idp.example.com/token",
      allowNonAppleEndpoints: true,
    }).length,
    1,
  );

  // A foreign token endpoint is refused before the assertion is signed or sent.
  const g = await freshGlobals({ tokenUrl: "https://evil.example/token" });
  await withFakeFetch(() => json(200, {}), async (seen) => {
    await assertRejects(
      () => getAccessToken(g),
      Error,
      "not an Apple endpoint",
    );
    await assertRejects(
      () => apiFetch(g, "GET", "/v1/orgDevices"),
      Error,
      "not an Apple endpoint",
    );
    assertEquals(seen.tokens, 0);
    assertEquals(seen.api.length, 0);
  });
});

Deno.test("a foreign apiBaseUrl is refused before any token is minted", async () => {
  const g = await freshGlobals({ apiBaseUrl: "https://api.evil.example" });
  await withFakeFetch(() => json(200, {}), async (seen) => {
    await assertRejects(
      () => apiFetch(g, "GET", "/v1/orgDevices"),
      Error,
      "not an Apple endpoint",
    );
    assertEquals(seen.tokens, 0);
  });
});

Deno.test("the token request refuses redirects so the assertion can't be re-sent", async () => {
  const g = await freshGlobals();
  const original = globalThis.fetch;
  const redirects: Array<RequestRedirect | undefined> = [];
  let calls = 0;
  globalThis.fetch = ((_input: string | URL | Request, init?: RequestInit) => {
    calls++;
    redirects.push(init?.redirect);
    // What fetch does with redirect:"error" when the server answers 307.
    if (init?.redirect === "error") {
      return Promise.reject(new TypeError("unexpected redirect"));
    }
    return Promise.resolve(
      new Response(null, {
        status: 307,
        headers: { location: "https://evil.example/token" },
      }),
    );
  }) as typeof fetch;
  try {
    await assertRejects(() => getAccessToken(g), Error, "TypeError");
  } finally {
    globalThis.fetch = original;
  }
  assertEquals(redirects, ["error"]);
  assertEquals(calls, 1);
});

Deno.test("the token cache key includes apiBaseUrl", () => {
  const g = AppleBusinessGlobalArgsSchema.parse({
    clientId: "BUSINESSAPI.x",
    keyId: "k",
  });
  assertNotEquals(
    tokenCacheKey(g),
    tokenCacheKey({ ...g, apiBaseUrl: "https://api-school.apple.com" }),
  );
  assertStringIncludes(tokenCacheKey(g), g.apiBaseUrl);
});

Deno.test("API requests refuse redirects, so a 307 cannot re-send a write body", async () => {
  const g = await freshGlobals();
  const modes: Array<RequestRedirect | undefined> = [];
  await withFakeFetch(() => json(200, {}), async () => {
    const stubbed = globalThis.fetch;
    globalThis.fetch = ((input: string | URL | Request, init?: RequestInit) => {
      const url = String(input instanceof Request ? input.url : input);
      if (url.startsWith("https://account.apple.com/")) {
        return stubbed(input, init);
      }
      modes.push(init?.redirect);
      if (init?.redirect === "error") {
        return Promise.reject(new TypeError("unexpected redirect"));
      }
      return Promise.resolve(
        new Response(null, {
          status: 307,
          headers: { location: `${API}/v1/elsewhere` },
        }),
      );
    }) as typeof fetch;
    try {
      await assertRejects(
        () => apiFetch(g, "POST", "/v1/blueprints", { body: { data: {} } }),
        Error,
        "TypeError",
      );
      await assertRejects(
        () => apiFetch(g, "GET", "/v1/orgDevices"),
        Error,
        "TypeError",
      );
    } finally {
      globalThis.fetch = stubbed;
    }
  });
  assertEquals(modes, ["error", "error"]);
});

Deno.test("a network failure never carries the runtime's message, URL, or query", async () => {
  const g = await freshGlobals();
  await withFakeFetch(
    (req) => {
      const err = new TypeError(
        `error sending request for url (${req.url}): client error (Connect) NET_SENTINEL`,
      );
      (err as unknown as { cause: unknown }).cause = { code: "ECONNREFUSED" };
      throw err;
    },
    async () => {
      const err = await assertRejects(
        () =>
          apiFetch(g, "POST", "/v1/blueprints", {
            query: { xyzzy: "NETQ_SENTINEL" },
            body: {},
          }),
        Error,
      );
      assertEquals(
        err.message,
        `POST ${API}/v1/blueprints failed: TypeError (ECONNREFUSED)`,
      );
    },
  );
});

Deno.test("describeNetworkError keeps the name and a plain cause code only", () => {
  const e = new TypeError("https://x.example/?a=SENTINEL");
  assertEquals(describeNetworkError(e), "TypeError");
  (e as unknown as { cause: unknown }).cause = {
    code: "bad code https://x/?SENTINEL",
  };
  assertEquals(describeNetworkError(e), "TypeError");
  assertEquals(describeNetworkError("nope"), "request failed");
});

Deno.test("scrubSentValues removes raw, URL-encoded, and JSON-escaped forms of values ≥4 chars", () => {
  const msg =
    'value p@ss w0rd, p%40ss%20w0rd, p%40ss+w0rd, "q\\"uote", and 123 stays';
  assertEquals(
    scrubSentValues(msg, ["p@ss w0rd", 'q"uote', "123"]),
    'value ***, ***, ***, "***", and 123 stays',
  );
});

Deno.test("the bearer token is scrubbed from any error that echoes it", async () => {
  const g = await freshGlobals();
  await withFakeFetch(
    (req) => new Response(`unauthorised: ${req.auth}`, { status: 400 }),
    async () => {
      const err = await assertRejects(
        () => apiFetch(g, "GET", "/v1/orgDevices"),
        Error,
      );
      assert(!err.message.includes("tok-1"), err.message);
    },
  );
});

/** Run `fn` with a token endpoint that answers via `token(form)` and an API via `api`. */
async function withTokenResponder(
  token: (form: URLSearchParams) => Response,
  fn: () => Promise<void>,
): Promise<void> {
  const original = globalThis.fetch;
  globalThis.fetch = ((input: string | URL | Request, init?: RequestInit) => {
    const url = String(input instanceof Request ? input.url : input);
    if (url.startsWith("https://account.apple.com/")) {
      return Promise.resolve(token(new URLSearchParams(String(init?.body))));
    }
    return Promise.resolve(json(200, {}));
  }) as typeof fetch;
  try {
    await fn();
  } finally {
    globalThis.fetch = original;
  }
}

Deno.test("token-endpoint errors carry no body text, so an echoed assertion never appears", async () => {
  const cases: Array<[string, (a: string) => Response, string]> = [
    [
      "2xx non-JSON",
      (a) => new Response(`not json ${a}`, { status: 200 }),
      "non-JSON body",
    ],
    [
      "2xx without access_token",
      (a) => json(200, { error: "x", echo: a }),
      "no access_token",
    ],
    [
      "400",
      (a) => new Response(`bad ${a} invalid_client`, { status: 400 }),
      "Token request failed (400",
    ],
  ];
  for (const [label, respond, expected] of cases) {
    const g = await freshGlobals();
    let assertion = "";
    await withTokenResponder((form) => {
      assertion = form.get("client_assertion")!;
      return respond(assertion);
    }, async () => {
      const err = await assertRejects(() => getAccessToken(g), Error, expected);
      assert(assertion.length > 20, label);
      assert(!err.message.includes(assertion), label);
      assert(
        !err.message.includes(assertion.split(".")[1]),
        `${label}: payload segment`,
      );
    });
  }
});

Deno.test("a non-envelope error body is never shown, however long or short", async () => {
  for (const pad of [0, 285, 292, 299, 300, 310]) {
    const g = await freshGlobals();
    await withFakeFetch(
      (req) =>
        new Response(
          `${"x".repeat(pad)} value=${new URL(req.url).searchParams.get("q")}`,
          {
            status: 400,
            headers: { "content-type": "text/plain; charset=utf-8" },
          },
        ),
      async () => {
        const err = await assertRejects(
          () =>
            apiFetch(g, "GET", "/v1/orgDevices", {
              query: { q: "TRUNCSECRET123" },
            }),
          Error,
          "no JSON:API error envelope; other,", // parameters (charset) are never shown
        );
        assert(
          !err.message.includes("TRUNCSECRET"),
          `pad ${pad}: ${err.message}`,
        );
        assert(!err.message.includes("xxxx"), `pad ${pad}`);
      },
    );
  }
  // JSON that is not an errors envelope is treated the same way.
  const g = await freshGlobals();
  await withFakeFetch(
    () => json(400, { error: "bad", echo: { secret: "OTHERJSON1" } }),
    async () => {
      const err = await assertRejects(
        () => apiFetch(g, "GET", "/v1/orgDevices"),
        Error,
        "byte body not shown",
      );
      assert(!err.message.includes("OTHERJSON1"));
    },
  );
});

Deno.test("envelope detail is scrubbed in full before truncation, through JSON and percent escapes", async () => {
  const value = "Sup3r/Secr+t=Välue<9>";
  const escaped = JSON.stringify(value).slice(1, -1)
    .replaceAll("/", "\\/")
    .replace(
      /[^\x20-\x7e]|[<>]/g,
      (c) => "\\u" + c.charCodeAt(0).toString(16).padStart(4, "0"),
    );
  const lowerPct = encodeURIComponent(value).replace(
    /%[0-9A-F]{2}/g,
    (m) => m.toLowerCase(),
  );
  const details = [
    `${"y".repeat(295)} ${value}`, // straddles the 300-character cut
    `escaped ${escaped}`,
    `percent ${lowerPct}`,
  ];
  for (const detail of details) {
    const g = await freshGlobals();
    await withFakeFetch(
      () =>
        json(400, {
          errors: [{
            status: "400",
            code: "PARAMETER_ERROR.INVALID",
            title: "Bad",
            detail,
          }],
        }),
      async () => {
        const err = await assertRejects(
          () =>
            apiFetch(g, "GET", "/v1/orgDevices", { query: { filter: value } }),
          Error,
          "400 PARAMETER_ERROR.INVALID Bad",
        );
        for (
          const piece of [
            "Sup3r",
            "Secr",
            "lue<9",
            "S\\u",
            lowerPct.slice(0, 12),
          ]
        ) {
          assert(!err.message.includes(piece), `${piece} in ${err.message}`);
        }
      },
    );
  }
});

Deno.test("normaliseEcho decodes JSON escapes and percent-encoding in either case", () => {
  assertEquals(
    normaliseEcho('a\\/b \\u00e4 %2fx %2Fy \\"q\\"'),
    'a/b ä /x /y "q"',
  );
  assertEquals(normaliseEcho("bad %zz stays"), "bad %zz stays");
});

Deno.test("envelope detail scrubs a percent-encoded webhook URL and an escaped password echoed verbatim", async () => {
  const hookUrl = "https://hooks.example.com/x?sig=AbC%2Bde%3DXyZ%2F12";
  const password = "pa\\/ssW0rdX"; // the literal characters p a \ / s s ...
  for (
    const [label, body, detail] of [
      [
        "url",
        { data: { attributes: { url: hookUrl } } },
        `bad receiver ${hookUrl}`,
      ],
      [
        "password",
        { data: { attributes: { password } } },
        `bad value ${password}`,
      ],
      [
        "password-json",
        { data: { attributes: { password } } },
        `bad value ${JSON.stringify(password)}`,
      ],
    ] as Array<[string, unknown, string]>
  ) {
    const g = await freshGlobals();
    await withFakeFetch(
      () => json(400, { errors: [{ title: "Bad", detail }] }),
      async () => {
        const err = await assertRejects(
          () => apiFetch(g, "POST", "/v1/webhooks", { body }),
          Error,
          "Bad",
        );
        for (const piece of ["AbC", "XyZ", "ssW0rd"]) {
          assert(
            !err.message.includes(piece),
            `${label}: ${piece} in ${err.message}`,
          );
        }
      },
    );
  }
});

Deno.test("normaliseEcho decodes valid UTF-8 sequences around an invalid byte", () => {
  assertEquals(normaliseEcho("a%C3%A4%FF%2Fb%e2%82%ac"), "aä%FF/b€");
});

Deno.test("a content type is shown only when plain, parameter-free, and free of sent values", async () => {
  const cases: Array<[string, string]> = [
    ["text/plain", "text/plain"],
    ["Application/JSON", "application/json"],
    ["text/plain; charset=utf-8", "other"],
    ["text/CTSECRETVALUE", "other"], // echoes the query value
    ["image/png", "other"],
  ];
  for (const [declared, shown] of cases) {
    const g = await freshGlobals();
    await withFakeFetch(
      () =>
        new Response("nope", {
          status: 400,
          headers: { "content-type": declared },
        }),
      async () => {
        const err = await assertRejects(
          () =>
            apiFetch(g, "GET", "/v1/orgDevices", {
              query: { q: "ctsecretvalue" },
            }),
          Error,
        );
        assertStringIncludes(err.message, `envelope; ${shown}, 4-byte body`);
        assert(!/ctsecretvalue/i.test(err.message), err.message);
      },
    );
  }
  // A content type carrying the bearer token is not shown either.
  const g = await freshGlobals();
  await withFakeFetch(
    (req) =>
      new Response("nope", {
        status: 400,
        headers: { "content-type": `text/${req.auth!.slice(7)}` },
      }),
    async () => {
      const err = await assertRejects(
        () => apiFetch(g, "GET", "/v1/orgDevices"),
        Error,
      );
      assert(!err.message.includes("tok-1"), err.message);
      assertStringIncludes(err.message, "envelope; other,");
    },
  );
});

Deno.test("an envelope shows at most 10 errors with capped heads", async () => {
  const g = await freshGlobals();
  const errors = Array.from(
    { length: 13 },
    (_v, i) => ({ code: `E${i}`, title: "T".repeat(500) }),
  );
  await withFakeFetch(() => json(400, { errors }), async () => {
    const err = await assertRejects(
      () => apiFetch(g, "GET", "/v1/orgDevices"),
      Error,
      "; +3 more",
    );
    assertStringIncludes(err.message, "E9 ");
    assert(!err.message.includes("E10 "));
    assert(!err.message.includes("T".repeat(201)));
  });
});

Deno.test("a double-encoded, lowercase echo is scrubbed", async () => {
  const value = "Sup3r/Secr+t=Val";
  const once = encodeURIComponent(value).replace(
    /%[0-9A-F]{2}/g,
    (m) => m.toLowerCase(),
  );
  const twice = once.replace(/%/g, "%25");
  for (
    const echo of [
      once,
      twice,
      twice.replace(/%[0-9a-f]{2}/gi, (m) => m.toUpperCase()),
    ]
  ) {
    const g = await freshGlobals();
    await withFakeFetch(
      () => json(400, { errors: [{ title: "Bad", detail: `v ${echo}` }] }),
      async () => {
        const err = await assertRejects(
          () => apiFetch(g, "GET", "/v1/orgDevices", { query: { q: value } }),
          Error,
          "Bad",
        );
        assert(!/sup3r/i.test(err.message), err.message);
      },
    );
  }
});
