# @dougschaefer/apple-business-manager

A swamp model for Apple Business Manager. It reads the organization's device
inventory, Activation Lock status, device management services, blueprints and
their membership, directory objects, content, webhooks, and audit log over the
Apple Business API. It assigns and unassigns devices to a device management
service, and it can manage blueprints and webhooks and send device management
commands, with every one of those writes (assignment and the passthrough's
POST/PATCH/DELETE included) held at a dry run until you opt out.

The same model drives Apple School Manager: point `apiBaseUrl` at
`https://api-school.apple.com` and set `scope` to `school.api`.

## Getting credentials

In Apple Business Manager, an account with the Administrator role creates an API
account under **Preferences → API**, then generates a key for it. That gives you
three things:

| Value       | Where it appears                                    | Sensitive |
| ----------- | --------------------------------------------------- | --------- |
| Client ID   | on the API account, `BUSINESSAPI.<uuid>`            | no        |
| Key ID      | shown when the key is generated                     | no        |
| Private key | downloaded once, as a `.pem`; it is not shown again | yes       |

The private key is an EC P-256 key, and it belongs in a vault rather than inline
in the model definition:

```bash
swamp vault put <vault> abm-private-key --json < AuthKey.pem
```

### The PEM is mislabelled, and that matters

Apple armours the key with an `EC PRIVATE KEY` header, which by convention
announces SEC1 (RFC 5915). The DER inside is actually PKCS#8. Python's
`cryptography` sniffs the content, so Apple's own PyJWT sample never trips over
it, but any implementation that branches on the PEM label will mis-parse the key
and fail with a confusing decode error.

This model reads the DER structure instead of the label, and accepts either
encoding.

## Configuration

Only three global arguments are required, and they map directly onto the three
values above, with the private key wired from the vault entry you just created.

```yaml
globalArgs:
  clientId: BUSINESSAPI.00000000-0000-0000-0000-000000000000
  keyId: 00000000-0000-0000-0000-000000000001
  privateKey: ${{ vault.get(apple-business, abm-private-key) }}
```

Everything else has a working default: `apiBaseUrl`, `tokenUrl`, `audience`,
`scope`, `assertionTtlSeconds` (1 hour), `timeoutMs`, and `maxRetries`.

### Credentials only ever go to Apple

The signed client assertion is POSTed to `tokenUrl` and can be replayed for up
to `assertionTtlSeconds` (as long as 180 days), and the bearer token goes to
`apiBaseUrl`. So both must be `https://`, `tokenUrl` must be on
`https://account.apple.com`, and `apiBaseUrl` must be
`https://api-business.apple.com` or `https://api-school.apple.com`. Anything
else is refused before a key is used, and `credentialsConfigured` reports it.
Set `allowNonAppleEndpoints: true` only to point at a test double or a proxy you
control; https is still required, and every method logs a `WARNING` line while
it is on. Neither the token request nor any API request follows a redirect, so a
3xx cannot re-send the assertion, the bearer token, or a write body elsewhere,
and the on-disk token cache is keyed by `apiBaseUrl` as well as `tokenUrl` and
the credentials.

### Two Apple URLs that differ by one segment

Authentication is OAuth 2 client credentials carrying a JWT client assertion
signed ES256. The assertion's `aud` claim and the endpoint that redeems it are
not the same URL:

- `aud` is `https://account.apple.com/auth/oauth2/v2/token`
- the POST goes to `https://account.apple.com/auth/oauth2/token`

Getting these the wrong way round produces `invalid_client`, which reads like a
bad Client ID and is not. Both are defaults here, so you only need to care if
you override them.

Access tokens last an hour. The model caches one per credential set, re-mints it
a minute before expiry, and re-mints once more if a request comes back 401
anyway.

### The token endpoint rate-limits harder than the API

The API allows 100 requests a second. The _token_ endpoint does not, and it is
easy to trip: every `swamp model method run` is its own process, so an
in-memory-only cache mints a fresh token per invocation, and a short run of CLI
calls will come back from `account.apple.com` with this while the API itself is
idle:

```text
429 {"error":"invalid_request","error_description":"Too many requests"}
```

Because that 429 arrives during authentication, it surfaces looking like a
credential failure rather than a rate limit.

So the token is cached twice over: in-process for the run, and in the temp
directory for the gap between runs, keyed by a hash of the credential set rather
than by the credentials themselves. The file is created at mode `0600`, and it
is only read back while it is a regular file (not a symlink) owned by the
current user with no group or other permission bits. The name is predictable and
the temp directory is usually shared, so a file another account planted is
ignored and never written through. Both token-endpoint and API 429s back off and
retry, honouring `Retry-After`; API 5xx responses are retried only for GET and
DELETE, never for a POST or PATCH that Apple may already have applied. Set
`tokenCache: false` to keep the token in memory only, accepting one mint per
process.

Treat mints as scarce. The window is long, measured in tens of minutes rather
than seconds, so once you trip it, backoff won't rescue the current run and you
simply wait. A burst of exploratory calls with caching off can lock you out of
new tokens for the better part of an hour while any already-cached token keeps
working fine. This is also why connectivity testing is a method here rather than
a pre-flight check.

## Methods

I have grouped the methods by the part of Apple Business Manager they touch.
Reads run immediately, while every method that changes something in the
organization defaults to a dry run, as described under
[Writes are dry runs until you say otherwise](#writes-are-dry-runs-until-you-say-otherwise).

### Organization

The organization-level method is the one to schedule, since it gives a single
rollup of the whole tenant in one run.

| Method | What it does                                                                                                                                                                                      |
| ------ | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `sync` | Sweeps every device and device management service, then writes a rollup: device counts by product family, status, and purchase source, the service inventory, and how many devices sit unassigned |

### Devices

The device methods read the organization's hardware inventory, AppleCare
coverage, assignment and Activation Lock state, one device or the full sweep.

| Method                    | What it does                                                                                                                                                  |
| ------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `listDevices`             | Every device the organization owns: serial, model, product family, purchase source, MAC addresses, assignment status                                          |
| `getDevice`               | One device by ID (for organization devices, the ID is the serial number)                                                                                      |
| `getDeviceCoverage`       | AppleCare coverage for one device: plan, status, payment type, dates                                                                                          |
| `getAssignedService`      | The device management service a device is assigned to, as a full record                                                                                       |
| `listEnrolledDevices`     | Devices enrolled in Apple's own device management service                                                                                                     |
| `getEnrolledDeviceDetail` | OS version, storage, last check-in, FileVault, firewall, lock and erase state                                                                                 |
| `getActivationLockStatus` | Whether a device is Activation Locked, and by its management service (`MDM`) or a personal Apple Account (`USER`); check it before reassigning or offboarding |

### Device management services

These methods cover the MDM servers registered in the organization and the
assignment of devices to them, which is the one write in this group that most
deployments will use routinely.

| Method                  | What it does                                                                                                                      |
| ----------------------- | --------------------------------------------------------------------------------------------------------------------------------- |
| `listMdmServices`       | MDM servers, Apple Configurator instances, and Apple MDM, with name, type, and created/updated times; no device counts, see below |
| `getMdmService`         | One service by ID                                                                                                                 |
| `listMdmServiceDevices` | Device IDs currently assigned to one service, and the only way to get a per-service device count, see below                       |
| `assignDevices`         | Assign a batch of devices to a service (dry run by default; needs `confirm=true`)                                                 |
| `unassignDevices`       | Return a batch of devices to the unassigned pool (dry run by default; needs `confirm=true`)                                       |
| `getActivity`           | Poll an assign or unassign activity to completion                                                                                 |

### Configuration, directory, and content

This group reads blueprints, configurations, Managed Apple Accounts,
organizational units and Apps and Books content, and it includes drill methods
that return the members of one group, unit or blueprint.

| Method                                                                                                         | What it does                                                                                                                             |
| -------------------------------------------------------------------------------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------- |
| `listBlueprints`                                                                                               | Declarative configuration blueprints, with app-licence shortfall flags                                                                   |
| `listConfigurations`                                                                                           | Settings payloads that blueprints reference                                                                                              |
| `listUsers`                                                                                                    | Managed Apple Accounts, with role and organizational-unit mappings                                                                       |
| `listUserGroups`                                                                                               | User groups                                                                                                                              |
| `listOrganizationalUnits`                                                                                      | Locations and sites that scope roles and assignment                                                                                      |
| `listApps` / `listPackages`                                                                                    | Content available through Apps and Books                                                                                                 |
| `getUser`, `getUserGroup`, `getOrganizationalUnit`, `getApp`, `getPackage`, `getBlueprint`, `getConfiguration` | One object by ID, with an optional `fields` list, cheaper than sweeping the collection and filtering                                     |
| `listUserGroupMembers` / `listOrganizationalUnitUsers`                                                         | The user IDs inside one group or organizational unit                                                                                     |
| `listBlueprintMembers`                                                                                         | The IDs one blueprint targets, for a chosen `relationship`: `apps`, `configurations`, `packages`, `orgDevices`, `users`, or `userGroups` |

The drills return `{ id, type }` linkage records, the same shape as
`listMdmServiceDevices`; pair them with the matching get or list method when you
need attributes.

### Blueprint changes (writes, dry run by default)

The blueprint write methods create, edit, re-member and delete blueprints, and
each one stores the request it would send until you set `dryRun=false`.

| Method                   | What it does                                                                                                                                                  |
| ------------------------ | ------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `createBlueprint`        | Create a blueprint, optionally seeded with apps, configurations, packages, devices, users, and user groups. Apple silently drops invalid member IDs on create |
| `updateBlueprint`        | Rename it or change its description                                                                                                                           |
| `updateBlueprintMembers` | `add` or `remove` IDs on one relationship in a single request                                                                                                 |
| `deleteBlueprint`        | Delete it                                                                                                                                                     |

### Webhooks

The webhook methods manage Apple's device-event webhooks and let you inspect or
replay their deliveries, which is the practical way to debug a receiver.

| Method                                              | What it does                                                                                               |
| --------------------------------------------------- | ---------------------------------------------------------------------------------------------------------- |
| `listWebhooks` / `getWebhook`                       | Webhooks with their URL, event types, and enabled flag. Apple never returns the signing secret             |
| `listWebhookDeliveries`                             | Deliveries for one webhook over a creation window, optionally filtered by state and joined to their events |
| `createWebhook` / `updateWebhook` / `deleteWebhook` | Manage a webhook (writes, dry run by default)                                                              |
| `pingWebhook`                                       | Send a test ping to the receiver (dry run by default)                                                      |
| `redeliverWebhookDelivery`                          | Re-send an earlier delivery the receiver missed (dry run by default)                                       |

The documented event types are `ORG_DEVICE_ATTRIBUTE_CHANGED`,
`ORG_DEVICE_ATTRIBUTE_MIGRATION_DETAILS_CHANGED`,
`ORG_DEVICE_RELATIONSHIP_ASSIGNED_SERVER_CHANGED`, and
`ORG_DEVICE_RELATIONSHIP_WARRANTY_CHANGED`.

### Device management commands

Commands go out as a single execution against a batch of serial numbers, and the
second method polls that execution for its per-device outcome.

| Method                      | What it does                                                                                                                     |
| --------------------------- | -------------------------------------------------------------------------------------------------------------------------------- |
| `createMdmCommandExecution` | Send one command to up to 100 devices by serial number (dry run by default)                                                      |
| `getMdmCommandExecution`    | Poll an execution: accepted and rejected counts, the pending/acknowledged/error summary, and per-device status with error chains |

### Audit and escape hatch

The last two methods read the organization audit log and give authenticated
access to any API path the model does not wrap yet.

| Method        | What it does                                                                                                                                                                                                                                                 |
| ------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| `auditEvents` | Organization audit log over a time window, tallied by event type                                                                                                                                                                                             |
| `request`     | Authenticated passthrough to any `/v1/` path this model does not wrap. GET runs immediately and takes no body; POST, PATCH, and DELETE are dry runs by default and always need `confirm=true` as well, since a passthrough cannot know what an endpoint does |

## Filtering

The Apple collections take `fields[...]` and `limit`, and nothing else, as there
is no server-side filtering. Every list method therefore accepts a `selector`, a
CEL predicate evaluated client-side against each flattened record:

```bash
swamp model @apple-business-manager method run listDevices abm \
  --input 'selector=productFamily == "Mac" && status == "UNASSIGNED"'
```

Records are flattened to `{ id, type, ...attributes }` before the predicate
runs, so fields are reachable directly rather than through `attributes`.

Paging follows `links.next` until the collection is exhausted or `maxPages` is
hit; when the ceiling stops it early, the stored resource carries
`truncated: true` rather than quietly returning a short list.

## Assignment is asynchronous

`assignDevices` and `unassignDevices` submit the whole batch as a single
activity (one request, not one per device), and Apple processes it in the
background. Both are dry runs by default; once sent, both return an activity ID
immediately:

```bash
swamp model @apple-business-manager method run assignDevices abm \
  --input mdmServerId=<service-id> \
  --input 'deviceIds=["C02XY1234567","C02XY7654321"]' \
  --input dryRun=false --input confirm=true

swamp model @apple-business-manager method run getActivity abm \
  --input activityId=<id>
```

Once Apple finishes, Apple offers a presigned URL for a CSV of per-device
results, which is where you find out whether an individual serial was rejected.
That URL grants access by itself, so it is never stored: the activity record
keeps only `downloadHost` and `downloadExpiresAt`, and the passthrough masks any
`downloadUrl` it sees. Download the log from Apple Business Manager. Apple's
activity record does not echo the batch, so `getActivity` carries the service
and device list forward from the record `assignDevices` stored.

## Writes are dry runs until you say otherwise

Every write (blueprints, webhooks, device management commands, device
assignment, and the passthrough's POST/PATCH/DELETE) takes `dryRun`, and it
defaults to `true`. A dry run validates the arguments, builds the exact request,
and stores it as a `mutation` resource with `executed: false`, and nothing goes
to Apple. Set `dryRun=false` to send it.

Each mutation record carries the method, path, query, and body that was (or
would be) sent, masked by the key rule below. The dry-run and send log lines
show the method, the path, and the query _keys_, with every query value as
`***`.

Dry runs are stored under the live record's name with `-dryrun` appended, and
create, command, and assignment records are keyed by their target: blueprint
name, webhook name, serial numbers, or service and devices. A passthrough write
is keyed by method, path, and its sorted query keys, so two passthrough writes
that differ only in query values share a name; the latest version wins, and
every earlier version keeps its own full request. A later dry run, or a write
against a different target, never becomes the latest version of a live record
that holds Apple's response.

Destructive writes need a second key. `createWebhook` (it starts exporting the
organization's device events), `createBlueprint` when it seeds org devices,
users, or user groups, `deleteBlueprint`, `deleteWebhook`,
`updateBlueprintMembers` with either `action=add` or `action=remove` (both
change what live devices receive), `assignDevices`, `unassignDevices`,
`updateWebhook` when it changes the URL, the event types, or the signing secret,
or sets `enabled=false`, every passthrough POST, PATCH, and DELETE, and every
device management command except `DISABLE_LOST_MODE` and `PLAY_LOST_MODE_SOUND`
refuse to send unless `confirm=true` is set alongside `dryRun=false`. A live
delete that finds the object already gone (404) is recorded as `alreadyGone`
rather than failing:

```bash
# Review first: validates and records the request, sends nothing
swamp model @apple-business-manager method run createMdmCommandExecution abm \
  --input commandType=DEVICE_LOCK \
  --input 'serialNumbers=["C02XY1234567"]' \
  --input channel=<channel> \
  --input 'message=Return this device to IT'

# Then send it
swamp model @apple-business-manager method run createMdmCommandExecution abm \
  ... --input dryRun=false --input confirm=true
```

The command builder also checks each parameter against the command types Apple
documents it for, so `preserveDataPlan` on a lock, or Lost Mode with neither a
message nor a phone number, fails before anything is sent. Apple documents
`channel` as a required string but does not list its values, so I don't guess
one for you.

The webhook signing secret and the `newPassword`, `currentPassword`, and
`password` command parameters are `sensitive` arguments; wire them from a vault.
Beyond that, what this model keeps out of names, logs, errors, and stored data
comes in three guarantees of different strength.

**Record names and log lines never contain query values.** This is structural,
not a matching rule. A passthrough record is named from the method, the path,
and the sorted query _keys_ only. Nothing derived from a value goes into the
name, not even a hash, because a short value such as a PIN could be brute-forced
back out of one. Query keys must be plain names (letters, digits, `_ . - [ ]`);
anything else is refused, and in a name or log line it appears as `invalid-key`.
Log lines show query keys with every value as `***`. The `createWebhook` record
name is the webhook name alone. Note that the receiver URL is still stored as
sent in the record body, under `url`, so a receiver URL that embeds a token is
readable there.

**Error bodies stay out of error messages.** This guarantee is structural for
everything outside Apple's error envelope, and best-effort inside it.

- A network failure reports only the method, origin, path, the error's name, and
  a short cause code. It never includes the runtime's message, which embeds the
  full URL and query.
- An error response that is not a JSON:API `errors` envelope (a non-JSON body,
  or JSON without an `errors` array) contributes no text at all. The message
  gives only the status, the body length, and the content type. The content type
  is shown only when it is a plain `application/*` or `text/*` type with no
  parameters and no sent value in it; otherwise it reads `other`.
- The token endpoint's errors (a non-2xx response, a non-JSON 2xx, or a 2xx
  without `access_token`) likewise give only the status and body length. The
  signed client assertion therefore cannot be echoed into an error.
- From an `errors` envelope, at most 10 errors are shown (the rest are counted
  as `+N more`). Each error's `status`, `code`, and `title` are kept, capped at
  200 characters, and so is its `detail`, cut to 300 characters. Before any cut,
  every field is scrubbed of every query, body, and header value of at least
  four characters that this request sent, the bearer token included. The text is
  scrubbed as received, then normalised (JSON escapes such as `\/` and `\uXXXX`
  decoded, and percent-encoding decoded one UTF-8 sequence at a time in either
  case) and scrubbed again, repeating while normalising still changes it, so a
  double-encoded echo is caught. Each sent value is matched as sent, trimmed,
  normalised, and URL-encoded in either hex case.
- What is **not** guaranteed: a value that Apple echoes inside envelope text in
  a transformed form (uppercased, base64-encoded, or only partly) is not
  recognised, and values shorter than four characters are not scrubbed.
- Refused paths and webhook URLs are never echoed in an error.

**Stored bodies are masked by a key rule.** This is the weakest of the three,
because it depends on the key name. In every stored request, response, and
query, and in every record a read stores (single objects, collections,
deliveries, audit events, coverage, and the service list in `sync`), a value is
stored as `***` when its key, after NFKC folding (so full-width letters count)
and with zero-width characters removed, matches any of these:

- A whole word is one of secret(s), password(s), passwd, passphrase, pwd,
  token(s), credential(s), assertion, authorization, auth, cookie(s), bearer,
  jwt, session, otp, totp, mfa, hmac, prk, pass, sig, signature, pin, pincode,
  or passcode. Keys split into words at camelCase humps, separators, and
  letter/digit boundaries, so `clientSecret`, `X-Amz-Signature`, `devicePIN`,
  and `token1` all match.
- With separators and trailing digits removed, the key ends with secret(s),
  password, passwd, passphrase, pwd, token(s), credential(s), assertion, or
  bypasscode. This catches `apitoken`, `accesstoken`, and
  `activationLockBypassCode`.
- The key is `key` or `keys`, or ends with key(s) after api, private, secret,
  access, signing, encryption, escrow, recovery, or client. This catches
  `apikey`, `SECRETKEY`, and `privateKey`.
- With separators removed, the key contains secret, passw, passphrase,
  credential, token (but not tokeniz…), apikey, privatekey, privkey, accesskey,
  sharedkey, authkey, keydata, keymaterial, escrowedkey, passcode, sessionid,
  authorization, connectionstring, otpcode, mfacode, verificationcode, or
  pinhash. This catches `clientsecretvalue`, `userpasswords`, `apiKeyValue`, and
  `escrowedKey`, and it also masks metadata such as `tokenType` or
  `passwordPolicy`; that over-masking is accepted.
- The key is `downloadUrl`, in any case.

All comparisons are case-insensitive. `keyId` and `keyType` are exempt because
they are identifiers, not secrets. Boolean values are exempt too, since they say
whether a secret exists rather than what it is. `monkey`, `hockey`, `turkey`,
and `tokenizer` are not masked. A value under a key this rule does not recognise
is stored as sent, so keep secrets out of unrecognised passthrough fields.

## The bearer token never leaves Apple's origin

Every request is resolved against `apiBaseUrl` and refused before a token is
attached unless it stays on that origin: relative paths must start with `/v1/`
and carry no dot segments, and absolute URLs (which only ever come from Apple's
own `links.next`) must share the origin and carry no userinfo. A passthrough
`path` of `https://other.example/x` or `@other.example/x` is rejected rather
than sent. `apiBaseUrl` must be `https://`.

The path is also refused if the URL parser would rewrite it: backslashes,
control characters (tab, newline), and percent-encoded dots or slashes (`%2e`,
`%2f`, `%5c`, any case) are rejected, and the resolved pathname must equal the
path as given. What you review in a dry run is exactly what is sent. Webhook
target URLs must be `https://` too.

## Webhook delivery windows

Apple documents the creation-time filters on a webhook's deliveries as optional.
They aren't: leaving either out returns `400 Required parameter
missing`, and a
window wider than ten days returns
`409 Filter can be a max of
10 days after createdDateTimeAtOrAfter filter`.
`listWebhookDeliveries` therefore always sends both bounds, defaulting to the
last `days` days (7, at most 10), and refuses a wider window before calling
Apple. Verified against a live organization on 2026-12-14.

## `deviceCount` is documented but not real

Apple documents `deviceCount` as an attribute of `MdmServer`. The live API does
not return it, and asking for it explicitly is rejected outright:

```
GET /v1/mdmServers?fields[mdmServers]=serverName,deviceCount
400 A parameter has an invalid value: 'deviceCount' is not a valid field name
```

To count devices on a service, call `listMdmServiceDevices` and read `count` off
the stored collection. Verified against a live organization on 2026-08-10.

## Roles and 403s

An API account's role decides which collections it may read, and the API reports
a shortfall as `403` rather than as an empty list. A 403 from this model
therefore says the credentials are fine and the role is not, and the error text
says so, so it isn't mistaken for an auth failure. Device endpoints need less
privilege than the user, group, and audit endpoints.

## Checks

There is exactly one pre-flight check, `credentialsConfigured` (labelled
`policy`), and it never touches the network: it verifies the Client ID shape,
the Key ID, that the private key parses as EC P-256, and that `tokenUrl` and
`apiBaseUrl` are https Apple endpoints (or that `allowNonAppleEndpoints` is set,
in which case every method also logs a `WARNING` line at info).

Connectivity testing is the `testConnection` **method**, not a check, and that
is deliberate. Checks run ahead of every method, so a live check turns one token
mint into a mandatory cost on every single operation, and token mints are the
scarcest resource this API has. Run `testConnection` when you want to prove the
credentials and the role work; don't pay for it the rest of the time.

## Development

Type checking and the test suites run with the Deno binary that ships with
swamp, from the root of a repo that holds the extension source.

```bash
~/.swamp/deno/deno check extensions/models/apple-business-manager/*.ts
~/.swamp/deno/deno test --allow-all extensions/models/apple-business-manager/
```

The tests generate throwaway P-256 keys at runtime, so no key material is
committed. They cover all three PEM shapes (correctly labelled PKCS#8, genuine
SEC1, and the mislabelled PKCS#8 Apple actually ships) and verify a signed
assertion against its own public key. A second suite covers the write side
without a tenant: every request body against Apple's documented shape, the
dry-run and confirm gate, the per-command parameter rules, and secret masking.
The network path is tested against a stubbed `fetch`: 429 and 5xx retry (and the
refusal to re-send a POST after a 5xx), the 401 re-mint, paging and the
`truncated` flag, the origin guard against absolute and userinfo paths and a
foreign `links.next`, live writes with masked storage, assignment, and activity
polling.

## License

The extension is released under the MIT license.
