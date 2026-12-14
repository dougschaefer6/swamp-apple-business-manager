import { z } from "npm:zod@4.3.6";

/**
 * Shared client, schema, and context types for the `@dougschaefer/apple-business-manager`
 * model.
 *
 * Apple Business Manager (rebranded "Apple Business") exposes a REST API rooted
 * at `https://api-business.apple.com/v1`. Apple School Manager exposes the same
 * shapes at `https://api-school.apple.com/v1` under the `school.api` scope, so
 * both are reachable by overriding `apiBaseUrl` and `scope`.
 *
 * The resource graph is JSON:API-shaped — every response is
 * `{ data, links, meta }`, every resource is `{ id, type, attributes,
 * relationships }`, and collections page through `links.next`:
 *
 *   /v1/orgDevices              devices owned by the organization
 *   /v1/orgDevices/{id}/appleCareCoverage   AppleCare status for one device
 *   /v1/orgDevices/{id}/assignedServer      the device's current MDM service
 *   /v1/orgDeviceActivities     assign / unassign devices (async job)
 *   /v1/mdmServers              device management services (MDM, Configurator)
 *   /v1/mdmDevices              devices enrolled in Apple's own MDM service
 *   /v1/blueprints              declarative device configuration bundles
 *   /v1/configurations          settings payloads referenced by blueprints
 *   /v1/users, /userGroups, /organizationalUnits   directory objects
 *   /v1/apps, /packages         content available to the organization
 *   /v1/auditEvents             organization audit log (cursor-paged)
 *
 * Authentication is OAuth 2 client credentials with a signed JWT client
 * assertion, and the two Apple URLs involved differ by one path segment — a
 * mismatch is the most common cause of `invalid_client`:
 *
 *   - the assertion's `aud` claim is `https://account.apple.com/auth/oauth2/v2/token`
 *   - the POST that redeems it goes to `https://account.apple.com/auth/oauth2/token`
 *
 * The assertion is signed ES256 (ECDSA P-256 + SHA-256) with the private key
 * downloaded when the API account's key was generated in Apple Business
 * Manager, and carries the Key ID in its `kid` header. Access tokens live one
 * hour and are cached twice over — in-process for the run, and in an owner-only
 * temp file for the gap between runs, because Apple's token endpoint rate-limits
 * far more tightly than the API and each CLI invocation is its own process. The
 * file is created 0600 and is only trusted while it is a regular file owned by
 * the current user with no group or other permission bits.
 *
 * Every request stays on the origin of `apiBaseUrl`: relative paths must start
 * with `/v1/`, and absolute URLs (Apple's `links.next`) are refused unless they
 * share that origin, so the bearer token can never be sent to another host.
 *
 * Credentials belong in vault:
 *
 *   privateKey: ${{ vault.get(<vault>, abm-private-key) }}
 *
 * Plain `fetch` plus WebCrypto is used, so the bundle has no native deps and no
 * JWT library.
 */

/** Connection + credentials for one Apple Business Manager organization. */
export const AppleBusinessGlobalArgsSchema = z.object({
  clientId: z.string().default("").describe(
    "API account Client ID from Apple Business Manager, e.g. BUSINESSAPI.00000000-0000-0000-0000-000000000000",
  ),
  keyId: z.string().default("").describe(
    "Key ID shown when the API account's private key was generated — becomes the JWT `kid` header",
  ),
  privateKey: z.string().default("").meta({ sensitive: true }).describe(
    "EC P-256 private key in PEM form. Use: ${{ vault.get(<vault>, abm-private-key) }}",
  ),
  apiBaseUrl: z.string().regex(/^https:\/\/[^/?#@\\]+\/?$/i, {
    message: "apiBaseUrl must be an https:// origin with no path",
  }).default("https://api-business.apple.com").describe(
    "API root (https only). Apple School Manager is https://api-school.apple.com. Any other host needs allowNonAppleEndpoints: true",
  ),
  allowNonAppleEndpoints: z.boolean().default(false).describe(
    "Default false: tokenUrl must be on https://account.apple.com and apiBaseUrl must be https://api-business.apple.com or https://api-school.apple.com, because the signed client assertion (reusable for up to assertionTtlSeconds) and the bearer token are sent there. Set true only for a test double or proxy you control",
  ),
  tokenUrl: z.string().regex(/^https:\/\//i, {
    message: "tokenUrl must be https://",
  }).default("https://account.apple.com/auth/oauth2/token")
    .describe(
      "OAuth token endpoint that redeems the client assertion (https only; must be on https://account.apple.com unless allowNonAppleEndpoints is true)",
    ),
  audience: z.string().default(
    "https://account.apple.com/auth/oauth2/v2/token",
  ).describe(
    "The assertion's `aud` claim. Note the extra /v2 versus tokenUrl — this is correct, not a typo",
  ),
  scope: z.string().default("business.api").describe(
    "OAuth scope. `business.api` for Apple Business Manager, `school.api` for Apple School Manager",
  ),
  assertionTtlSeconds: z.number().int().min(60).max(15552000).default(3600)
    .describe(
      "Lifetime of each generated client assertion. Apple caps this at 180 days (15552000s)",
    ),
  timeoutMs: z.number().int().default(60000).describe(
    "Per-request timeout in milliseconds",
  ),
  maxRetries: z.number().int().min(0).max(10).default(3).describe(
    "Retries for 429 (any method) and 5xx (GET and DELETE only — a POST or PATCH is never re-sent after a server error), using Retry-After when Apple supplies it",
  ),
  tokenCache: z.boolean().default(true).describe(
    "Cache the hour-long access token in the temp directory (created 0600, and only reused while it is owned by the current user with no group/other permissions) so separate CLI runs reuse it. Apple rate-limits token minting much harder than the API, so disabling this makes back-to-back runs trip 429 on the token endpoint",
  ),
});

/** The only token endpoint origin the signed client assertion may go to. */
export const APPLE_TOKEN_ORIGIN = "https://account.apple.com";

/** The only API origins the bearer token may go to. */
export const APPLE_API_ORIGINS: readonly string[] = [
  "https://api-business.apple.com",
  "https://api-school.apple.com",
];

/**
 * Refuse to send the client assertion or the bearer token anywhere but Apple.
 * Both URLs must be https; unless `allowNonAppleEndpoints` is set, the token
 * endpoint must be on account.apple.com and the API on api-business or
 * api-school.apple.com. Returns the list of problems (empty when trusted).
 */
export function endpointProblems(
  g: Pick<
    AppleBusinessGlobalArgs,
    "tokenUrl" | "apiBaseUrl" | "allowNonAppleEndpoints"
  >,
): string[] {
  const problems: string[] = [];
  const check = (label: string, value: string, allowed: readonly string[]) => {
    let url: URL;
    try {
      url = new URL(value);
    } catch {
      problems.push(`${label} "${value}" is not a valid URL`);
      return;
    }
    if (url.protocol !== "https:") {
      problems.push(`${label} must use https, got ${url.protocol}`);
      return;
    }
    if (url.username || url.password) {
      problems.push(`${label} must not carry userinfo`);
      return;
    }
    if (!g.allowNonAppleEndpoints && !allowed.includes(url.origin)) {
      problems.push(
        `${label} ${url.origin} is not an Apple endpoint (${
          allowed.join(" or ")
        }); set allowNonAppleEndpoints: true only for an endpoint you control`,
      );
    }
  };
  check("tokenUrl", g.tokenUrl, [APPLE_TOKEN_ORIGIN]);
  check("apiBaseUrl", g.apiBaseUrl, APPLE_API_ORIGINS);
  return problems;
}

/** Throw when {@link endpointProblems} finds anything. */
export function assertTrustedEndpoints(
  g: Pick<
    AppleBusinessGlobalArgs,
    "tokenUrl" | "apiBaseUrl" | "allowNonAppleEndpoints"
  >,
): void {
  const problems = endpointProblems(g);
  if (problems.length > 0) {
    throw new Error(`Refusing to send credentials: ${problems.join("; ")}`);
  }
}

/** Resolved connection + credentials for one Apple Business Manager organization. */
export type AppleBusinessGlobalArgs = z.infer<
  typeof AppleBusinessGlobalArgsSchema
>;

/** One JSON:API resource object as returned by the Apple Business API. */
export interface AppleResource {
  id: string;
  type: string;
  attributes?: Record<string, unknown>;
  relationships?: Record<string, unknown>;
  links?: Record<string, unknown>;
}

/** Minimal LogTape-shaped logger; only the levels this client emits. */
export interface ClientLogger {
  debug: (msg: string, props?: Record<string, unknown>) => void;
  info: (msg: string, props?: Record<string, unknown>) => void;
  warning: (msg: string, props?: Record<string, unknown>) => void;
}

/** Base64url encode bytes or a UTF-8 string, without padding. */
function b64url(input: Uint8Array | string): string {
  const bytes = typeof input === "string"
    ? new TextEncoder().encode(input)
    : input;
  let bin = "";
  for (const b of bytes) bin += String.fromCharCode(b);
  return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

/** Strip PEM armour and decode the base64 body to DER bytes. */
function pemToDer(pem: string): Uint8Array {
  const body = pem
    .replace(/-----BEGIN [^-]+-----/g, "")
    .replace(/-----END [^-]+-----/g, "")
    .replace(/\s+/g, "");
  if (!body) {
    throw new Error(
      "privateKey is empty — set it from vault, e.g. ${{ vault.get(apple-business, abm-private-key) }}",
    );
  }
  let bin: string;
  try {
    bin = atob(body);
  } catch {
    throw new Error(
      "privateKey is not valid base64 — expected a PEM-encoded EC private key",
    );
  }
  const der = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) der[i] = bin.charCodeAt(i);
  return der;
}

/** Encode an ASN.1 DER length prefix. */
function derLength(n: number): number[] {
  if (n < 0x80) return [n];
  const out: number[] = [];
  let v = n;
  while (v > 0) {
    out.unshift(v & 0xff);
    v >>= 8;
  }
  return [0x80 | out.length, ...out];
}

/** Wrap a DER payload in a tag + length header. */
function derTagged(tag: number, payload: number[] | Uint8Array): number[] {
  const body = Array.from(payload);
  return [tag, ...derLength(body.length), ...body];
}

/**
 * Wrap a SEC1 `ECPrivateKey` (RFC 5915) in a PKCS#8 `PrivateKeyInfo` envelope
 * for the P-256 curve, which is the only shape WebCrypto's `importKey` accepts.
 */
function sec1ToPkcs8(sec1: Uint8Array): Uint8Array {
  // AlgorithmIdentifier { id-ecPublicKey (1.2.840.10045.2.1), prime256v1 (1.2.840.10045.3.1.7) }
  const algorithm = derTagged(0x30, [
    ...derTagged(0x06, [0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01]),
    ...derTagged(0x06, [0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07]),
  ]);
  const pkcs8 = derTagged(0x30, [
    ...derTagged(0x02, [0x00]), // version 0
    ...algorithm,
    ...derTagged(0x04, sec1), // privateKey OCTET STRING wrapping the SEC1 body
  ]);
  return new Uint8Array(pkcs8);
}

/**
 * Decide whether DER bytes are PKCS#8 or SEC1 by inspecting the structure
 * rather than trusting the PEM label.
 *
 * This matters: the key Apple Business Manager hands out is armoured
 * with an `EC PRIVATE KEY` header, which by convention announces SEC1, but the
 * DER inside is really PKCS#8. Python's `cryptography` sniffs the content and so
 * PyJWT never notices, but anything that branches on the label mis-parses the
 * key. Both encodings open with a SEQUENCE whose first element is an INTEGER —
 * PKCS#8 has version 0 followed by an AlgorithmIdentifier SEQUENCE, SEC1 has
 * version 1 followed by the private scalar as an OCTET STRING.
 */
function isPkcs8(der: Uint8Array): boolean {
  if (der[0] !== 0x30) return false;
  let i = 1;
  if (der[i] & 0x80) i += 1 + (der[i] & 0x7f);
  else i += 1;
  if (der[i] !== 0x02) return false; // expect INTEGER version
  const versionLength = der[i + 1];
  const version = der[i + 2];
  // PKCS#8 version 0, then a SEQUENCE (AlgorithmIdentifier).
  return versionLength === 1 && version === 0x00 &&
    der[i + 3] === 0x30;
}

/** Cached `CryptoKey` per private key, so repeated calls skip the import. */
const keyCache = new Map<string, CryptoKey>();

/**
 * Import a PEM-encoded EC P-256 private key as a WebCrypto signing key,
 * accepting either PKCS#8 or SEC1 DER regardless of how the PEM is labelled.
 */
export async function importSigningKey(pem: string): Promise<CryptoKey> {
  const cached = keyCache.get(pem);
  if (cached) return cached;

  const der = pemToDer(pem);
  const pkcs8 = isPkcs8(der) ? der : sec1ToPkcs8(der);
  let key: CryptoKey;
  try {
    key = await crypto.subtle.importKey(
      "pkcs8",
      pkcs8 as unknown as ArrayBuffer,
      { name: "ECDSA", namedCurve: "P-256" },
      false,
      ["sign"],
    );
  } catch (err) {
    const detail = err instanceof Error ? err.message : String(err);
    throw new Error(
      `Could not import the private key as ECDSA P-256: ${detail}. ` +
        "Apple Business Manager issues an EC P-256 key; confirm the vault holds " +
        "the whole PEM including its BEGIN/END lines.",
    );
  }
  keyCache.set(pem, key);
  return key;
}

/**
 * Build and sign the OAuth client assertion — a JWT with an ES256 signature
 * over the API account's Client ID, valid for `assertionTtlSeconds`.
 */
export async function createClientAssertion(
  g: AppleBusinessGlobalArgs,
): Promise<string> {
  if (!g.clientId) {
    throw new Error(
      "clientId is not set — copy it from Apple Business Manager under Preferences > API",
    );
  }
  if (!g.keyId) {
    throw new Error(
      "keyId is not set — it is shown alongside the private key when the API account key is generated",
    );
  }
  const now = Math.floor(Date.now() / 1000);
  const header = { alg: "ES256", kid: g.keyId, typ: "JWT" };
  const payload = {
    sub: g.clientId,
    iss: g.clientId,
    aud: g.audience,
    iat: now,
    exp: now + g.assertionTtlSeconds,
    jti: crypto.randomUUID(),
  };
  const signingInput = `${b64url(JSON.stringify(header))}.${
    b64url(JSON.stringify(payload))
  }`;
  const key = await importSigningKey(g.privateKey);
  // WebCrypto emits the raw r||s pair ECDSA JWS wants, not a DER SEQUENCE.
  const signature = await crypto.subtle.sign(
    { name: "ECDSA", hash: "SHA-256" },
    key,
    new TextEncoder().encode(signingInput) as unknown as ArrayBuffer,
  );
  return `${signingInput}.${b64url(new Uint8Array(signature))}`;
}

/** An access token plus the epoch second it stops being usable. */
interface CachedToken {
  token: string;
  expiresAt: number;
}

const tokenCache = new Map<string, CachedToken>();

/**
 * The key one cached token is stored under: the token endpoint, the API it is
 * used against, and the credential set. A token minted for one API base is
 * never replayed against another.
 */
export function tokenCacheKey(
  g: Pick<
    AppleBusinessGlobalArgs,
    "tokenUrl" | "apiBaseUrl" | "clientId" | "keyId" | "scope"
  >,
): string {
  return `${g.tokenUrl}|${g.apiBaseUrl}|${g.clientId}|${g.keyId}|${g.scope}`;
}

/** Identify a credential set without embedding it in a filename. */
async function cacheFingerprint(cacheKey: string): Promise<string> {
  const digest = await crypto.subtle.digest(
    "SHA-256",
    new TextEncoder().encode(cacheKey) as unknown as ArrayBuffer,
  );
  return Array.from(new Uint8Array(digest).slice(0, 8))
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
}

/**
 * Path of the on-disk token cache for one credential set, or `null` when the
 * runtime denies the environment lookup.
 */
export async function tokenCachePath(cacheKey: string): Promise<string | null> {
  try {
    const dir = Deno.env.get("TMPDIR") ?? Deno.env.get("TMP") ?? "/tmp";
    const stem = dir.replace(/\/+$/, "");
    return `${stem}/swamp-apple-business-token-${await cacheFingerprint(
      cacheKey,
    )}.json`;
  } catch {
    return null;
  }
}

/**
 * Whether a cache file can be trusted: a regular file (not a symlink), owned by
 * the current user, with no group or other permission bits. The temp directory
 * is shared on most Unix hosts and the file name is predictable, so anything
 * another account could have planted or read is refused. On Windows, where
 * neither uid nor mode is reported, the per-user temp directory is the guard.
 * A runtime that will not reveal the current uid gets no disk cache at all.
 */
export function isTrustedCacheFile(
  info: {
    isFile: boolean;
    isSymlink: boolean;
    uid: number | null;
    mode: number | null;
  },
  currentUid: number | null,
  os: string = Deno.build.os,
): boolean {
  if (!info.isFile || info.isSymlink) return false;
  if (os === "windows") return true;
  if (currentUid === null || info.uid === null || info.mode === null) {
    return false;
  }
  return info.uid === currentUid && (info.mode & 0o077) === 0;
}

/** The current uid, or `null` when the runtime denies or lacks it. */
function currentUid(): number | null {
  try {
    return Deno.uid();
  } catch {
    return null;
  }
}

/**
 * Read a still-valid token from the on-disk cache. Every failure — no file,
 * denied permission, an untrusted owner or mode, corrupt JSON — is answered the
 * same way, by minting fresh.
 */
async function readDiskToken(
  cacheKey: string,
  now: number,
): Promise<CachedToken | null> {
  try {
    const path = await tokenCachePath(cacheKey);
    if (!path) return null;
    if (!isTrustedCacheFile(await Deno.lstat(path), currentUid())) return null;
    const parsed = JSON.parse(await Deno.readTextFile(path)) as CachedToken;
    if (
      typeof parsed.token !== "string" || typeof parsed.expiresAt !== "number"
    ) {
      return null;
    }
    return parsed.expiresAt - 60 > now ? parsed : null;
  } catch {
    return null;
  }
}

/**
 * Persist a freshly minted token, owner-readable only. Best effort. The token
 * is written to a fresh temp file created exclusively (`createNew`) at 0600,
 * then renamed over the cache path. Rename replaces a symlink rather than
 * following it, and in a sticky temp directory it fails on a file another
 * account owns, so nothing is ever written through a planted file.
 */
async function writeDiskToken(
  cacheKey: string,
  entry: CachedToken,
): Promise<void> {
  try {
    const path = await tokenCachePath(cacheKey);
    if (!path) return;
    if (currentUid() === null && Deno.build.os !== "windows") return;
    const staging = `${path}.${crypto.randomUUID()}.tmp`;
    try {
      await Deno.writeTextFile(staging, JSON.stringify(entry), {
        createNew: true,
        mode: 0o600,
      });
      if (Deno.build.os !== "windows") await Deno.chmod(staging, 0o600);
      await Deno.rename(staging, path);
    } catch (err) {
      await Deno.remove(staging).catch(() => {});
      throw err;
    }
  } catch {
    // A read-only or permission-denied runtime just means no cross-run reuse.
  }
}

/** POST the client assertion, retrying 429/5xx; returns the raw 2xx body. */
async function redeemAssertion(
  g: AppleBusinessGlobalArgs,
  form: URLSearchParams,
  logger?: ClientLogger,
): Promise<string> {
  let raw = "";
  for (let attempt = 0;; attempt++) {
    const ctrl = new AbortController();
    const timer = setTimeout(() => ctrl.abort(), g.timeoutMs);
    let res: Response;
    try {
      res = await fetch(g.tokenUrl, {
        method: "POST",
        // A redirect would re-send the signed client assertion to wherever the
        // Location header points, so any 3xx is an error, never followed.
        redirect: "error",
        headers: {
          "content-type": "application/x-www-form-urlencoded",
          accept: "application/json",
        },
        body: form.toString(),
        signal: ctrl.signal,
      });
    } catch (err) {
      throw new Error(
        `Token request to ${new URL(g.tokenUrl).origin}${
          new URL(g.tokenUrl).pathname
        } failed: ${describeNetworkError(err)}`,
      );
    } finally {
      clearTimeout(timer);
    }

    raw = await res.text();
    if (res.ok) break;

    // Apple rate-limits token minting far more tightly than the API, so back
    // off here rather than surfacing a 429 as a credential failure.
    if ((res.status === 429 || res.status >= 500) && attempt < g.maxRetries) {
      const retryAfter = Number(res.headers.get("retry-after"));
      const waitMs = Number.isFinite(retryAfter) && retryAfter > 0
        ? retryAfter * 1000
        : Math.min(2 ** attempt * 2000, 30000);
      logger?.warning(
        "Token endpoint returned {status}; retrying in {waitMs}ms",
        { status: res.status, waitMs },
      );
      await new Promise((r) => setTimeout(r, waitMs));
      continue;
    }

    throw new Error(
      // No body text: the token endpoint could echo the signed assertion.
      `Token request failed (${res.status}, ${raw.length}-byte body)${
        raw.includes("invalid_client")
          ? "\nHint: invalid_client usually means the Client ID, the Key ID, or the assertion's `aud` claim is wrong. " +
            `The aud must be ${g.audience} even though the POST goes to ${g.tokenUrl}.`
          : ""
      }${
        res.status === 429
          ? "\nHint: this is the token endpoint, not the API. Leave tokenCache enabled so " +
            "separate runs reuse one token for its full hour instead of minting per run."
          : ""
      }`,
    );
  }

  return raw;
}

/**
 * Return a bearer token for the organization, minting a new one when neither
 * cache holds one more than a minute from expiry.
 *
 * The token is cached twice over. The in-process map covers a single run; the
 * on-disk copy (owner-only, verified before use) covers the gap between runs, because each `swamp model method
 * run` is its own process and Apple's token endpoint rate-limits far more
 * tightly than the API itself. Without the disk cache, a short sequence of CLI
 * invocations trips `429 Too many requests` on the token endpoint while the API
 * is nowhere near its own limit. Set `tokenCache: false` to keep the token in
 * memory only, at the cost of one mint per process.
 */
export async function getAccessToken(
  g: AppleBusinessGlobalArgs,
  logger?: ClientLogger,
): Promise<string> {
  const cacheKey = tokenCacheKey(g);
  const now = Math.floor(Date.now() / 1000);
  const cached = tokenCache.get(cacheKey);
  if (cached && cached.expiresAt - 60 > now) return cached.token;

  if (g.tokenCache) {
    const fromDisk = await readDiskToken(cacheKey, now);
    if (fromDisk) {
      tokenCache.set(cacheKey, fromDisk);
      logger?.debug("Reused a cached Apple Business access token");
      return fromDisk.token;
    }
  }

  assertTrustedEndpoints(g);
  const assertion = await createClientAssertion(g);
  const form = new URLSearchParams({
    grant_type: "client_credentials",
    client_id: g.clientId,
    client_assertion_type:
      "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
    client_assertion: assertion,
    scope: g.scope,
  });

  let raw = "";
  try {
    raw = await redeemAssertion(g, form, logger);
  } catch (err) {
    // The token endpoint's reply could echo the signed assertion back.
    if (!(err instanceof Error)) throw err;
    throw new Error(scrubSentValues(err.message, [assertion]));
  }

  let body: { access_token?: string; expires_in?: number; scope?: string };
  try {
    body = JSON.parse(raw);
  } catch {
    throw new Error(
      `Token endpoint returned a non-JSON body (${raw.length} bytes)`,
    );
  }
  if (!body.access_token) {
    throw new Error(
      `Token response contained no access_token (${raw.length}-byte body)`,
    );
  }
  const ttl = body.expires_in ?? 3600;
  const entry: CachedToken = {
    token: body.access_token,
    expiresAt: Math.floor(Date.now() / 1000) + ttl,
  };
  tokenCache.set(cacheKey, entry);
  if (g.tokenCache) await writeDiskToken(cacheKey, entry);
  logger?.debug("Minted Apple Business access token valid {ttl}s", { ttl });
  return body.access_token;
}

/** Result of one API call: the decoded body plus the HTTP status. */
export interface ApiResult {
  status: number;
  data: unknown;
}

/**
 * Describe a fetch failure without its message, which embeds the request URL
 * and query: the error's name plus, when the runtime supplies one, a short
 * alphanumeric cause code (e.g. `TypeError (ECONNREFUSED)`).
 */
export function describeNetworkError(err: unknown): string {
  if (!(err instanceof Error)) return "request failed";
  const raw = (err as { cause?: { code?: unknown }; code?: unknown }).cause
    ?.code ?? (err as { code?: unknown }).code;
  const code = typeof raw === "string" && /^[A-Za-z0-9_]{1,40}$/.test(raw)
    ? ` (${raw})`
    : "";
  return `${err.name}${code}`;
}

/** Collect every leaf value of a query or body, as strings. */
function leafValues(value: unknown, out: string[]): void {
  if (value === null || value === undefined) return;
  if (typeof value === "string") out.push(value);
  else if (typeof value === "number" || typeof value === "bigint") {
    out.push(String(value));
  } else if (Array.isArray(value)) value.forEach((v) => leafValues(v, out));
  else if (typeof value === "object") {
    Object.values(value as Record<string, unknown>).forEach((v) =>
      leafValues(v, out)
    );
  }
}

/** The query, body, and header values one request sends. */
export function collectSentValues(
  ...sources: unknown[]
): string[] {
  const out: string[] = [];
  for (const s of sources) leafValues(s, out);
  return out;
}

/**
 * Remove every value this request sent (query, body, and header values of at
 * least 4 characters) from a message, in raw and URL-encoded form, so an error
 * that echoes a parameter — Apple's `errors[].detail`, a non-JSON body, or a
 * runtime message — never carries it into logs or reports.
 */
export function scrubSentValues(message: string, sentValues: string[]): string {
  const forms = new Set<string>();
  for (const sentValue of sentValues) {
    const normalised = normaliseEcho(sentValue);
    for (
      const v of new Set([
        sentValue,
        sentValue.trim(),
        normalised,
        normalised.trim(),
      ])
    ) {
      if (v.length < 4) continue;
      forms.add(v);
      for (
        const enc of [
          encodeURIComponent(v),
          new URLSearchParams({ x: v }).toString().slice(2),
        ]
      ) {
        forms.add(enc);
        forms.add(enc.replace(/%[0-9A-F]{2}/g, (m) => m.toLowerCase()));
      }
      forms.add(JSON.stringify(v).slice(1, -1));
    }
  }
  let out = message;
  // Longest first, so a value containing another is removed whole.
  for (
    const f of [...forms].filter((f) => f.length >= 4).sort((a, b) =>
      b.length - a.length
    )
  ) {
    out = out.split(f).join("***");
  }
  return out;
}

/**
 * Undo the encodings an echo is likely to arrive in, so a sent value matches
 * however it was echoed: JSON escapes (`\/`, `\"`, `\\`, `\uXXXX`) and
 * percent-encoding in either case.
 */
export function normaliseEcho(text: string): string {
  const unescaped = text
    .replace(
      /\\u([0-9a-fA-F]{4})/g,
      (_m, h) => String.fromCharCode(parseInt(h, 16)),
    )
    .replace(/\\(["\\/])/g, "$1");
  return unescaped.replace(/(?:%[0-9a-fA-F]{2})+/g, decodePercentRun);
}

/**
 * Decode a run of `%XX` escapes one UTF-8 sequence at a time: each valid 1–4
 * byte sequence is decoded, and an invalid byte is left as its literal `%XX`
 * so one bad byte never stops the rest of the run from being decoded.
 */
function decodePercentRun(run: string): string {
  const escapes = run.match(/%[0-9a-fA-F]{2}/g) ?? [];
  let out = "";
  for (let i = 0; i < escapes.length;) {
    let decoded: string | null = null;
    let used = 0;
    for (let n = Math.min(4, escapes.length - i); n >= 1; n--) {
      try {
        decoded = decodeURIComponent(escapes.slice(i, i + n).join(""));
        used = n;
        break;
      } catch {
        // Not a complete UTF-8 sequence of this length; try a shorter one.
      }
    }
    if (decoded === null) {
      out += escapes[i];
      i++;
    } else {
      out += decoded;
      i += used;
    }
  }
  return out;
}

/** Longest error-detail text kept, after scrubbing. */
const MAX_DETAIL = 300;

/** Longest status/code/title head kept per error. */
const MAX_HEAD = 200;

/** Most errors from one envelope shown; the rest are counted. */
const MAX_ERRORS = 10;

/**
 * Turn an error response into a single line that never carries body text
 * except Apple's own JSON:API envelope fields.
 *
 * - From an `errors` envelope: each error's `status`, `code`, and `title`, and
 *   its `detail` after the FULL text is normalised ({@link normaliseEcho}) and
 *   scrubbed of every sent value, and only then truncated.
 * - Anything else (non-JSON, or JSON without an `errors` array): no body text
 *   at all, only the status, content type, and body length.
 */
function describeErrors(
  status: number,
  body: unknown,
  raw: string,
  headers: Headers,
  sent: string[],
): string {
  const errors = (body as { errors?: unknown })?.errors;
  if (Array.isArray(errors) && errors.length > 0) {
    // Scrub the raw text, then normalise it, then scrub again, so a value is
    // caught whether it was echoed verbatim or in an escaped form.
    const clean = (v: unknown) => {
      // Scrub, normalise, and scrub again, repeating while normalising still
      // changes the text (a double-encoded echo needs two passes).
      let text = scrubSentValues(String(v), sent);
      for (let pass = 0; pass < 4; pass++) {
        const next = normaliseEcho(text);
        if (next === text) break;
        text = scrubSentValues(next, sent);
      }
      return text;
    };
    const shown = errors.slice(0, MAX_ERRORS);
    const parts = shown.map((raw) => {
      const e = (raw ?? {}) as Record<string, unknown>;
      const head = [e.status, e.code, e.title]
        .filter((v) => v !== undefined && v !== null && v !== "")
        .map(clean)
        .join(" ").slice(0, MAX_HEAD) || "error";
      let detail = e.detail === undefined || e.detail === null
        ? ""
        : clean(e.detail);
      if (detail.length > MAX_DETAIL) {
        detail = `${detail.slice(0, MAX_DETAIL)}…`;
      }
      return detail ? `${head}: ${detail}` : head;
    });
    const more = errors.length > MAX_ERRORS
      ? `; +${errors.length - MAX_ERRORS} more`
      : "";
    return `${status} ${parts.join("; ")}${more}`;
  }
  // The content type is server-supplied text too: shown only when it is a
  // plain application/* or text/* type with no parameters, and only if no sent
  // value appears in it.
  const declared = (headers.get("content-type") ?? "").trim().toLowerCase();
  const type = /^(application|text)\/[a-z0-9.+-]{1,40}$/.test(declared) &&
      scrubSentValues(declared, sent) === declared &&
      scrubSentValues(declared, sent.map((v) => v.toLowerCase())) === declared
    ? declared
    : "other";
  return `${status} (no JSON:API error envelope; ${type}, ${raw.length}-byte body not shown)`;
}

/** Sleep for `ms`, or reject early if the caller aborts. */
function delay(ms: number, signal?: AbortSignal): Promise<void> {
  return new Promise((resolve, reject) => {
    const onAbort = () => {
      clearTimeout(timer);
      reject(new Error("aborted"));
    };
    const timer = setTimeout(() => {
      signal?.removeEventListener("abort", onAbort);
      resolve();
    }, ms);
    signal?.addEventListener("abort", onAbort, { once: true });
  });
}

/** Methods safe to re-send after a server error. */
const IDEMPOTENT_METHODS = new Set(["GET", "HEAD", "PUT", "DELETE"]);

/**
 * Resolve `path` against `apiBaseUrl` and refuse anything that would leave its
 * origin. A relative path must start with `/v1/` and carry no `..` segment; an
 * absolute URL (Apple's `links.next`) must share the base origin and carry no
 * userinfo. This is the one guard between the bearer token and another host.
 */
export function resolveApiUrl(apiBaseUrl: string, path: string): URL {
  const base = new URL(apiBaseUrl);
  if (base.protocol !== "https:") {
    throw new Error(
      `Refusing apiBaseUrl ${base.origin}: only https is allowed`,
    );
  }
  // Control characters, backslashes, and encoded dots/slashes are what URL
  // parsing silently rewrites, so the path sent could differ from the path
  // reviewed. Refuse them outright, on the whole input, before parsing.
  if (/[\p{Cc}\\]/u.test(path) || /%(2e|2f|5c)/i.test(path)) {
    throw new Error(
      "Refusing path: control characters, backslashes, and %2e/%2f/%5c are not allowed",
    );
  }
  let url: URL;
  let rawPath: string;
  if (/^[a-z][a-z0-9+.-]*:/i.test(path)) {
    url = new URL(path);
    if (url.origin !== base.origin || url.username || url.password) {
      throw new Error(
        `Refusing to send credentials to ${url.origin}: only ${base.origin} is allowed`,
      );
    }
    rawPath = path.startsWith(`${base.origin}/`)
      ? path.slice(base.origin.length).split(/[?#]/)[0]
      : "";
  } else {
    if (!path.startsWith("/v1/")) {
      throw new Error("Refusing path: API paths must start with /v1/");
    }
    rawPath = path.split(/[?#]/)[0];
    url = new URL(`${base.origin}${path}`);
  }
  if (url.origin !== base.origin || url.username || url.password) {
    throw new Error(
      `Refusing to send credentials to ${url.origin}: only ${base.origin} is allowed`,
    );
  }
  if (/(^|\/)\.\.?(\/|$)/.test(rawPath)) {
    throw new Error("Refusing path: dot segments are not allowed");
  }
  // The request must go exactly where the caller said: any normalization by
  // the URL parser means the reviewed path and the sent path differ.
  if (url.pathname !== rawPath) {
    throw new Error(
      "Refusing path: the URL parser would rewrite it, so it is not sent",
    );
  }
  if (!url.pathname.startsWith("/v1/")) {
    throw new Error("Refusing URL: API paths must start with /v1/");
  }
  return url;
}

/**
 * Perform one authenticated request against the Apple Business API.
 *
 * `path` is API-relative and begins with `/v1/`, or may be an absolute URL on
 * the same origin as `apiBaseUrl` — the `links.next` values Apple returns are
 * absolute, so paging can feed them straight back in; any other origin is
 * refused before a token is attached. Retries 429 up to `maxRetries` for any
 * method (Apple rejected the request without acting on it), retries 5xx only
 * for idempotent methods — a POST or PATCH that may already have been applied
 * is never re-sent — honouring `Retry-After`, and re-mints the access token
 * once on a 401. Statuses listed in `acceptStatuses` (e.g. 404 on a delete)
 * return normally instead of throwing.
 */
export async function apiFetch(
  g: AppleBusinessGlobalArgs,
  method: string,
  path: string,
  opts: ApiFetchOptions = {},
): Promise<ApiResult> {
  // Every value this request sends, the bearer token included once minted,
  // is scrubbed from the response-derived part of any error it throws (the
  // method and path prefix are ours and stay readable). Network failures
  // carry only an error name and code, never the runtime's message.
  const sent = collectSentValues(opts.query, opts.body);
  return await apiFetchOnce(g, method, path, opts, sent);
}

/** Options for {@link apiFetch}. */
export interface ApiFetchOptions {
  query?: Record<string, string | number | boolean | undefined>;
  body?: unknown;
  signal?: AbortSignal;
  logger?: ClientLogger;
  acceptStatuses?: number[];
}

/** The body of {@link apiFetch}; `sent` collects the bearer token too. */
async function apiFetchOnce(
  g: AppleBusinessGlobalArgs,
  method: string,
  path: string,
  opts: ApiFetchOptions,
  sent: string[],
): Promise<ApiResult> {
  assertTrustedEndpoints(g);
  const url = resolveApiUrl(g.apiBaseUrl, path);
  if (opts.query) {
    for (const [k, v] of Object.entries(opts.query)) {
      if (v !== undefined && v !== "") url.searchParams.set(k, String(v));
    }
  }

  let refreshedOn401 = false;
  for (let attempt = 0;; attempt++) {
    const token = await getAccessToken(g, opts.logger);
    sent.push(token, `Bearer ${token}`);
    const headers: Record<string, string> = {
      accept: "application/json",
      authorization: `Bearer ${token}`,
    };
    let payload: string | undefined;
    if (opts.body !== undefined) {
      headers["content-type"] = "application/json";
      payload = JSON.stringify(opts.body);
    }

    const ctrl = new AbortController();
    const timer = setTimeout(() => ctrl.abort(), g.timeoutMs);
    const onAbort = () => ctrl.abort();
    opts.signal?.addEventListener("abort", onAbort, { once: true });
    let res: Response;
    try {
      res = await fetch(url, {
        method,
        headers,
        body: payload,
        signal: ctrl.signal,
        // A redirect, even same-origin, could hand the bearer token or a write
        // body to a Location outside the origin check, so 3xx is an error.
        redirect: "error",
      });
    } catch (err) {
      // The runtime's message embeds the full URL, query included, so only
      // the error's name and a cause code are kept.
      throw new Error(
        `${method} ${url.origin}${url.pathname} failed: ${
          describeNetworkError(err)
        }`,
      );
    } finally {
      clearTimeout(timer);
      opts.signal?.removeEventListener("abort", onAbort);
    }

    const raw = await res.text();
    let data: unknown = null;
    if (raw) {
      try {
        data = JSON.parse(raw);
      } catch {
        data = raw;
      }
    }

    if (res.ok || opts.acceptStatuses?.includes(res.status)) {
      return { status: res.status, data };
    }

    // A 401 mid-flight means the cached token aged out; drop both copies of it
    // so the retry mints fresh rather than replaying the dead one from disk.
    if (res.status === 401 && !refreshedOn401) {
      refreshedOn401 = true;
      const cacheKey = tokenCacheKey(g);
      tokenCache.delete(cacheKey);
      const path = await tokenCachePath(cacheKey);
      if (path) await Deno.remove(path).catch(() => {});
      continue;
    }

    const retryable = res.status === 429 ||
      (res.status >= 500 && IDEMPOTENT_METHODS.has(method.toUpperCase()));
    if (retryable && attempt < g.maxRetries) {
      const retryAfter = Number(res.headers.get("retry-after"));
      const waitMs = Number.isFinite(retryAfter) && retryAfter > 0
        ? retryAfter * 1000
        : Math.min(2 ** attempt * 1000, 30000);
      opts.logger?.warning(
        "Apple Business API returned {status}; retrying in {waitMs}ms",
        { status: res.status, waitMs },
      );
      await delay(waitMs, opts.signal);
      continue;
    }

    if (res.status === 403) {
      throw new Error(
        `${method} ${url.pathname} — ${
          describeErrors(res.status, data, raw, res.headers, sent)
        }\n` +
          "Hint: 403 here is a role problem, not a bad token. The API account's role in " +
          "Apple Business Manager decides which collections it may read; user, group, and " +
          "audit endpoints in particular need more than device management alone.",
      );
    }
    throw new Error(
      `${method} ${url.pathname} — ${
        describeErrors(res.status, data, raw, res.headers, sent)
      }`,
    );
  }
}

/** A collection page: the resources plus the absolute URL of the next page. */
interface Page {
  resources: AppleResource[];
  next?: string;
  included?: AppleResource[];
}

/** Pull one page out of Apple's JSON:API envelope. */
function readPage(data: unknown): Page {
  const body = data as {
    data?: AppleResource[] | AppleResource;
    included?: AppleResource[];
    links?: { next?: string };
  };
  const raw = body?.data;
  const resources = Array.isArray(raw) ? raw : raw ? [raw] : [];
  return { resources, next: body?.links?.next, included: body?.included };
}

/**
 * Read every page of a collection, following `links.next` until it runs out or
 * `maxPages` is reached. Apple caps `limit` at 1000 for most collections and
 * defaults to 100.
 */
export async function fetchAllPages(
  g: AppleBusinessGlobalArgs,
  path: string,
  opts: {
    query?: Record<string, string | number | boolean | undefined>;
    maxPages?: number;
    signal?: AbortSignal;
    logger?: ClientLogger;
  } = {},
): Promise<
  {
    resources: AppleResource[];
    included: AppleResource[];
    pages: number;
    truncated: boolean;
  }
> {
  const maxPages = opts.maxPages ?? 50;
  const resources: AppleResource[] = [];
  const included: AppleResource[] = [];
  let target = path;
  let query = opts.query;
  let pages = 0;

  while (pages < maxPages) {
    const { data } = await apiFetch(g, "GET", target, {
      query,
      signal: opts.signal,
      logger: opts.logger,
    });
    const page = readPage(data);
    resources.push(...page.resources);
    if (page.included) included.push(...page.included);
    pages++;
    if (!page.next) {
      return { resources, included, pages, truncated: false };
    }
    // links.next already carries every query parameter, so don't re-append.
    target = page.next;
    query = undefined;
  }
  opts.logger?.warning(
    "Stopped paging {path} at the {maxPages}-page ceiling; results are partial",
    { path, maxPages },
  );
  return { resources, included, pages, truncated: true };
}

/**
 * Flatten a JSON:API resource into `{ id, type, ...attributes }` so CEL
 * selectors and report pipelines can reach fields without walking `attributes`.
 */
export function flatten(r: AppleResource): Record<string, unknown> {
  return { id: r.id, type: r.type, ...(r.attributes ?? {}) };
}

/** Count occurrences of each value a field takes across a set of records. */
export function tally(
  records: Array<Record<string, unknown>>,
  field: string,
): Record<string, number> {
  const out: Record<string, number> = {};
  for (const r of records) {
    const key = r[field] === undefined || r[field] === null
      ? "UNKNOWN"
      : String(r[field]);
    out[key] = (out[key] ?? 0) + 1;
  }
  return out;
}
