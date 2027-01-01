# API

The HTTP API of Suveren's Authority Server. All paths are under `/api`. Request and response bodies are JSON
unless a section says otherwise. Field names are given exactly as they are on the wire; a few of them still
carry older words (`receipt`, `attestation`, `frame`) and say so where they appear.

The words used here: a **mandate** is a person's signed grant of bounded authority; an **authorization** is the
Authority Server's record of one mandate decision, named by an id `authz_<uuid>`; a **ticket** is the Authority
Server's signed permission for one action, issued before the action runs; **scope** is what a mandate is limited
to locally (sent as `scope_hash`); the **Mandate Owner** is the person who granted it.

The source of truth is the route code in `apps/as/src/app/api/**/route.ts`. When this page and the code disagree,
the code wins; fix this page.

## Contents

- [Authentication](#authentication)
- [Errors](#errors)
- [Health](#health)
- [Trust and compatibility](#trust-and-compatibility): pubkey, challenge, compat
- [Mandates](#mandates): `POST /api/as/mandate`, verify, `/api/mandates/*`, `/api/authorizations/*`
- [Tickets](#tickets): `POST /api/as/ticket`, verify, public lookups, `/api/tickets/*`
- [Proposals](#proposals)
- [Groups (Personal and team)](#groups-personal-and-team)
- [Device keys](#device-keys): devices, sessions, pairing, recovery, push, mandate grants
- [Gateway sign-in and Connect](#gateway-sign-in-and-connect)
- [Live events](#live-events)
- [Other routes](#other-routes): profiles, users, teams (signed member lists), admin
- [Retired routes](#retired-routes)

---

## Authentication

`requireAuth` (`apps/as/src/lib/auth.ts`) accepts, in this order:

1. **Session cookie** `hap-session`. A browser gets a 24-hour session; a gateway gets a 30-day one (see
   `POST /api/auth/session`).
2. **API key** in the `X-API-Key` header. A suspended account is refused. With `SUVEREN_DEVICE_KEYS=on` and
   `SUVEREN_API_KEY_RETIRE=on`, a key that was retired for its account no longer authenticates.
3. **Device session** in `Authorization: Bearer <token>`, only with `SUVEREN_DEVICE_KEYS=on`. The token comes from
   `POST /api/devices/session`. A device is a `gateway` (a computer) or an `approve-app` (a phone).

Nothing else authenticates. Without a valid identity a route answers `401 { error }`.

A **phone session** (`approve-app`) may call only: `GET /api/proposals` and `GET /api/proposals/:id`; `POST
/api/proposals/:id/{approve,reject,resolve,withdraw,wraps}`; `GET /api/mandates`, `GET /api/mandates/mine` (device
keys on); `GET /api/tickets/mine`; `GET /api/authorizations/:id`; the pairing routes and the change-confirmation
routes under `/api/devices`. Anything else is `403 DEVICE_KIND_NOT_ALLOWED`. A phone session past its limit is
`401 SESSION_EXPIRED`.

With device keys on, a write (anything but GET/HEAD) from a dashboard session opened by an **email link**, on an
account that has a device chain, is `403 EMAIL_LINK_READ_ONLY`. Gateways never hold such a session.

**Client identity.** A gateway sends `X-Suveren-Gateway-Version` and `X-HAP-Core-Version`. They are advisory only
and never an authorization input. If `SUVEREN_MIN_GATEWAY_VERSION` is set, an older or unidentified gateway is
refused on `POST /api/as/ticket` with `426 CLIENT_VERSION_UNSUPPORTED`.

**Device-key routes.** Every route marked *device keys* in this page answers `404 { error: "Not found" }` unless
`SUVEREN_DEVICE_KEYS=on`.

## Errors

The mandate, ticket and device-key routes, and most refusals of the proposal routes, use one envelope
(`apps/as/src/lib/error-envelope.ts`):

```json
{ "approved": false, "errors": [{ "code": "BOUND_EXCEEDED", "message": "…", "field": "amount" }] }
```

`code` is a protocol error code or an implementation-specific one. An error may carry more members (`field`,
`expected`, `actual`, `cap`, `requested`, `approvers`, `retry_after`, `replacement`, …). A gateway branches on
`errors[0].code`.

Older routes (groups, lists, users) answer `{ error: "<text>" }`, sometimes with a `code`.

Rate-limited routes answer `429`, with a `Retry-After` header or a `retry_after` member.

## Health

`GET /api/health` — no authentication. Reports only pass/fail and the version; never key material, connection
strings or settings.

```json
{
  "status": "ok",
  "version": "0.3.0",
  "checks": { "store": true, "signingKey": true, "config": true },
  "timestamp": "2026-12-10T12:00:00.000Z"
}
```

- `version` — the released version (`apps/as/package.json`; each release is tagged `vX.Y.Z`).
- `checks.store` — a live `SELECT 1` against Postgres. `checks.signingKey` — the signing key loads.
  `checks.config` — the start-up configuration check passes.
- Only on a server started by the image's `start.js` (it applies the migrations at start): `migrations: { applied, expected }`, the migrations
  recorded in the database and the number this image ships. Healthy only when the two are equal. `null` when the
  database cannot be read.
- Self-hosted image only: `approve_app: { ref, sha }`, the gateway source the bundled phone app was built from.
- `200` when every check passes, else `503` with `status: "error"`. The Docker image's `HEALTHCHECK` uses it.

## Trust and compatibility

### `GET /api/as/pubkey`

No authentication. `200 { publicKey }`: the hex Ed25519 public key this server signs mandates, tickets and
challenges with. Read at request time, never from the build.

### `POST /api/as/challenge`

No authentication. Proves that the server holds its signing key before a caller sends it anything.

- Body `{ nonce }`: base64url characters only (no `+`, `/`, `=`), decoding to exactly 32 bytes. Otherwise
  `400 { code: "MALFORMED_CHALLENGE", message }`.
- `200 { typ: "hap-as-challenge", nonce, issuedAt, signature }`.
- `signature` is Ed25519, standard base64, over these bytes:

  ```
  utf8("hap-as-challenge") || 0x00 || utf8(JCS({ typ, nonce, issuedAt }))
  ```

  JCS is RFC 8785. The prefix makes these bytes different from anything else this key signs, so a challenge
  answer can never pass as a ticket. Code: `signChallenge` in `apps/as/src/lib/keys.ts`.
- Stateless: no nonce is stored. 30 requests a minute per caller, then `429 RATE_LIMITED` with `Retry-After`.

### `GET /api/as/compat`

No authentication. What this server expects of its clients; nothing about accounts.

```json
{
  "protocolVersion": "…",
  "supportedVersions": ["0.8", "0.7"],
  "v08Only": false,
  "ticket": {
    "actionTypeRequired": true,
    "idempotencyKeyRequiredOnSynchronousPath": true,
    "retiredFields": ["attestationHash", "frame_hash", "path"]
  },
  "minGatewayVersion": null,
  "endpoints": {
    "mandate": "/api/as/mandate",
    "ticket": "/api/as/ticket",
    "verifyMandate": "/api/as/verify",
    "verifyTicket": "/api/as/verify-ticket"
  },
  "you": { "gatewayVersion": "…", "hapCoreVersion": "…", "description": "…", "identified": true }
}
```

`supportedVersions` is `["0.8"]` once `SUVEREN_HAP_V08_ONLY=1`. `you` echoes the client headers the server received.

---

## Mandates

### `POST /api/as/mandate` — sign a mandate

Authenticated. The server checks the request against the profile, the group's settings and the caller, then signs
the mandate and stores it under the authorization id the caller chose.

**Required body fields:** `authorization_id` (`authz_<uuid>`, minted by the caller), `profile_id`, `profile_hash`,
`bounds` (plaintext object; a hash alone is refused), `group_id`, `domain`, `did` (must equal the caller's DID),
`gate_content_hashes`, `execution_context_hash`, `scope_hash`, `commitment_mode` (`automatic`, `review` or
`review_above_cap`).

**Optional:** `supported_versions` (no value is read as `["0.6"]` and refused), `bounds_hash` (must match),
`mandate_owners` (owner co-signature), `disclose_fields`, `ttl` or `expires_at`, `above_cap_caps`,
`above_cap_approvers` (both required for `review_above_cap`), `above_cap_approvals`, `title`, `replaces`
(`authz_<uuid>` of the mandate this one edits), `renew`, and the encrypted-intent trio `intent_ciphertext`,
`encrypted_keys`, `approvers_frozen` (all three or none).

**Accounts with a device chain** (device keys on): the mandate is signed only under a grant the owner's devices
stored first (`POST /api/mandates/:id/grants`). The request names it with `mandate_id` and `mandate_version`, uses
the granted `expires_at`, never `ttl`, and must negotiate v0.8. Without a grant: `403 MANDATE_GRANT_REQUIRED`.

**Version.** The server signs the highest version both sides support (`supported_versions` against what it
issues). No common version: `426 VERSION_UNSUPPORTED`.

**Retired fields** are refused with `400 MALFORMED_MANDATE`: `defer_commitment`, `path`, `execution_path`,
`context_hash` (now `scope_hash`).

**`201`:**

```json
{
  "authorization_id": "authz_…",
  "mandate_id": "…",
  "bounds_hash": "sha256:…",
  "scope_hash": "…",
  "domain": "owner",
  "blob": "<signed mandate, hap-core encodeMandateBlob>",
  "expires_at": 1767225600,
  "commitment_mode": "automatic",
  "status": "active",
  "attested_domains": ["owner"],
  "required_domains": ["owner"],
  "deferred_commitment_domains": [],
  "above_cap": false,
  "version": 1,
  "mandate_version": 1
}
```

`status` is `pending` until every required domain has signed. `mandate_version` is present for device-chain
accounts only. `attested_domains` is a wire name: the domains that signed.

**Refusals** (envelope; the main ones):

| Status | Code | When |
|---|---|---|
| 400 | `MALFORMED_MANDATE` | missing or malformed field; retired field |
| 400 | `GATES_NOT_CLOSED` | a gate the profile requires has no content hash |
| 400 | `PROFILE_NOT_FOUND` | unknown `profile_id` |
| 403 | `DID_MISMATCH` | `did` is not the caller's DID (also after the account moved to a new DID) |
| 403 | `NOT_AUTHORIZED_FOR_MANDATE` | caller is not an active member of `group_id` |
| 403 | `PROFILE_NOT_ENABLED_FOR_GROUP` | the team has no settings for this profile (may carry `newFields`, `carriedOverFrom`) |
| 403 | `OWNER_NOT_APPROVER` | the caller is not a grantor of this profile in the team |
| 403 | `MANDATE_GRANT_REQUIRED`, `MANDATE_REVOKED` | device-chain accounts: no grant; revoked while issuing |
| 404 | `GROUP_NOT_FOUND` | |
| 409 | `PROFILE_HASH_MISMATCH`, `BOUNDS_HASH_MISMATCH` | the hash does not match what the server computes |
| 409 | `AUTHZ_REVOKED` | the authorization id was revoked; use a new id |
| 403/409 | `AUTHZ_MISMATCH` | the id exists with another group or other content |
| 409 | `MIXED_CHAIN_ACCOUNTS` | the owner has a device chain but a team approver has none |
| 422 | `PROFILE_INVALID`, `COMMITMENT_MODE_NOT_ALLOWED`, `ABOVE_CAP_CONFIG_INVALID`, `BOUNDS_INVALID_VALUE`, `cap_exceeded`, `ttl_exceeds_max`, `OWNER_SIGNATURE_REQUIRED`, `OWNER_SIGNATURE_INVALID` | the content breaks a profile or team rule |
| 426 | `VERSION_UNSUPPORTED` | no common protocol version |

The same `authorization_id` again with the same content is accepted: another required domain signs, or the
mandate is renewed (`renew: true` raises `version`). Different content under the same id is refused. Code: `apps/as/src/app/api/as/mandate/route.ts`.

### `POST /api/as/verify` — verify a mandate

No authentication. Body `{ blob, authorization_id? }`. Verifies the signature (only mandates this server issued),
the version, the expiry and the owner shape with hap-core's `verifyMandate`.

- Valid: `200 { valid: true, payload, signature, revoked, revoked_at? }`. `revoked` is `null` unless
  `authorization_id` is sent; with it, `true` or `false`.
- Invalid: `200 { valid: false, error, code? }`. No `blob`: `400 { error }`.

### `GET /api/mandates?authorization_id=authz_…`

Authenticated. The live mandates and state of one authorization, for the gateway's cache. The caller must have
created it, be indexed on it, or be an active member of its group; otherwise the answer is the empty shape
`{ authorization_id, mandates: [], complete: false }` (the same as for an unknown id).

`200 { authorization_id, bounds_hash, scope_hash, mandates: [{ domain, blob, expires_at }], complete, revoked,
revoked_at, bounds, profile_id, commitment_mode, required_domains, attested_domains, deferred_commitment_domains,
title, version }`. Missing or malformed id: `400`.

### `GET /api/mandates/mine[?status=…]`

Authenticated. The caller's authorizations in the caller's **active workspace** (the active team, else Personal),
one row per authorization:

`{ mandates: [{ authorization_id, boundsHash, scopeHash, profileId, bounds, frame, requiredDomains,
attestedDomains, status, createdAt, groupId, authMode, title, deferredCommitmentDomains, approversFrozen, aboveCap,
commitmentMode, version, mandates: [{ domain, expiresAt }] }] }`

`status` is `active`, `pending`, `expired` or `revoked`; `?status=` filters by it. `frame` repeats `bounds` for
older readers.

### `GET /api/mandates/pending?domain=…`

Authenticated. Authorizations waiting for the caller's signature in `domain`, only in groups where the caller is an
active member and holds that domain. `200 { pending: [{ authorization_id, profile_id, bounds, frame,
required_domains, attested_domains, missing_domains, created_at, earliest_expiry, remaining_seconds }] }`.
No `domain`: `400`.

### Device-chain mandate routes (device keys)

Device sessions only. The Authority Server carries these objects; the reader verifies signatures itself.

| Route | Who | Body / answer |
|---|---|---|
| `POST /api/mandates/:id/grants` | owner's gateway or phone | `{ grant, sig, check }` — a grant, change or revocation, verified against the owner's chain. `201` stored, `200` same grant again: `{ stored, mandate_id, mandate_version, op, grant_hash, as_chain_seq, revoked_authorization_id? }`. A `revoke` also ends the authorization. |
| `GET /api/mandates/:id/grants` | owner or a member of its team | `{ grants: [{ mandate_id, mandate_version, op, grant, sig, check, grant_hash, as_chain_seq, stored_at }] }` |
| `POST /api/mandates/:id/receipts` | owner's gateway | `{ receipt, sig }` — the gateway's signed confirmation that it received a grant (wire type `suveren-mandate-receipt`; not a ticket). `{ stored, mandate_id, mandate_version, key_id }` |
| `GET /api/mandates/:id/receipts` | as for grants | `{ receipts: [{ mandate_id, mandate_version, key_id, grant_hash, receipt, sig, stored_at }] }` |
| `POST /api/mandates/prepared` | owner's gateway | `{ mandate_id, mandate_version, ciphertext, device_keys }` — a prepared mandate, sealed, one wrap per active device. `201 { mandate_id, mandate_version, expires_at }`. Optional fifth member `grant_members_hash`: see below |
| `GET /api/mandates/prepared` | owner's devices | `{ prepared: [{ mandate_id, mandate_version, submitted_by_key_id, ciphertext, device_key, stored_at, expires_at }] }` — each device gets only its own wrap |
| `GET /api/mandates/:id/body` | owner's devices | `{ bodies: [{ mandate_id, mandate_version, submitted_by_key_id, ciphertext, device_key, granted, stored_at, expires_at }] }` — deleted on revoke and at expiry |
| `POST /api/mandates/:id/body` | owner's devices | exactly `{ mandate_version, device_keys }` — adds wraps for other active devices; a wrap is never replaced. `201 { added }` |

**Replacing a prepared mandate.** Without `grant_members_hash` a second body for the same id and version is refused
(`409 PREPARED_EXISTS`). With it (`sha256:<hex>`, hap-core's `objectHash` of the members the grant will carry, without the
fixed ones such as `op`, `key_id` and `nonce`):

- No grant of that version is stored: the new body replaces the waiting one.
- A grant is stored: the body is taken only if the hash is that grant's (`409 PREPARED_GRANTED` otherwise), in the same
  10 minutes as any late body, and only in place of a body that names no hash (`409 PREPARED_EXISTS` otherwise: the right one is there).
- `409 CHAIN_HEAD_MOVED`: the device chain moved while the request was checked; fetch it and send again. `403 NOT_ACTIVE`: the calling device is not an active computer.

When a body names its hash, a grant **signed on a phone** must match it: `409 GRANT_VERSION_REFUSED` with
`reason: "PREPARED_REPLACED"` means the phone signed a version that was replaced while it was open; nothing is stored. A grant
**signed on a computer** that does not match is stored and drops that body; the computer sends its own within the 10 minutes, otherwise
the grant has no body.
A server from before this rule answers the fifth member with `400 MALFORMED` and stores nothing; send the four members then. Every instance of a
server must run this rule before a gateway sends the fifth member: an older instance would not hold a phone's grant against it.

`:id` must be a mandate id (`400 MALFORMED` otherwise). Code: `apps/as/src/lib/device-keys/mandate-*.ts`.

### Authorizations

| Route | Answer |
|---|---|
| `GET /api/authorizations/:id` | `{ authorization_id, bounds_hash, profile_id, above_cap, approvers_frozen, created_by, group_id, commitment_mode, version, replaces, cumulative_usage? }`. `cumulative_usage` (the team's use of cumulative bounds) only for an active member of the group. |
| `GET /api/authorizations/:id/status` | `{ status }`, or `{ status: "revoked", revocation }` |
| `GET /api/authorizations/:id/intent` | the encrypted intent, for a frozen approver only: `{ intentCiphertext, encryptedKey, approversFrozen }`; otherwise `403`/`404` |
| `POST /api/authorizations/:id/revoke` | the creator or the group admin. Body `{ reason? }`. `201 { revocation }`; already revoked `409 { error, revocation }`. Revocation is permanent. |
| `POST /api/authorizations/:id/delete` | deletes a revoked authorization that has no tickets; open proposals on it are rejected. The revocation is kept. |

---

## Tickets

### `POST /api/as/ticket` — request a ticket

Authenticated. A gateway calls this **before** it runs a consequential action. The server checks the mandate, the
bounds (including cumulative ones) and, in review mode, the approved proposal; then it signs a ticket, or refuses.
No ticket, no execution.

**Body:**

| Field | Required | Meaning |
|---|---|---|
| `authorizationId` | yes | `authz_<uuid>` of the mandate the action runs under |
| `profileId` | yes | |
| `action` | yes | the tool or action name |
| `actionType` | yes | the bounds-level action category from the connector manifest (`charge`, `write`, `post`, …). Never derived from the tool name. Missing: `400 INVALID_ACTION_TYPE` |
| `executionContext` | no | the values the bounds are checked against |
| `idempotencyKey` | automatic and `review_above_cap` mode, without `proposalId` | 1–128 characters from `[A-Za-z0-9._:-]` (a UUID fits) |
| `proposalId` | review mode | the approved proposal |
| `proposalContentHash` | review mode | the proposal's content fingerprint (older gateways: `proposal_content_hash`, or readable `toolArgs`) |
| `contentHash`, `contentBinding` | no | `sha256:<64 hex>` and `{ version, kind: "jcs" \| "text", fields? }`; signed into the ticket as given. The server never sees the content. |
| `boundsHash`, `mandateId` | no | `mandateId` only together with `boundsHash`; the hash must match |

Retired and refused with `400 MALFORMED_TICKET_REQUEST`: `attestationHash`, `frame_hash`, `path`.

**`201 { approved: true, ticket }`.** `ticket` holds exactly the signed fields plus `signature`:

`id, mandateId, groupId, userId, boundsHash, authorizationId, profileId, action, actionType, executionContext,
cumulativeState, limits, version, issuer, timestamp`, and when present `contentHash`, `contentBinding`,
`proposalId`, `proposalContentHash` (v0.8), `idempotencyKey`.

The signature is Ed25519 over the JCS of those fields, made by hap-core's `signTicket`. `authorizationId` and
`idempotencyKey` are Suveren extensions; they are signed too, so any holder can verify the ticket as received.
`version` is the version of the mandate the ticket was issued under.

**Idempotency.** The same `idempotencyKey` with the same request returns the original ticket unchanged:
`200 { approved: true, ticket, idempotent: true }`, even if the mandate was revoked since (the action already
happened). The same key with a different request: `409 IDEMPOTENCY_MISMATCH`. A key is scoped to the caller and the
authorization.

**Review mode.** A `review` mandate needs a `proposalId` of a proposal that is `committed`, belongs to the same
authorization and matches the request. On success the proposal moves to `executed` in the same transaction.
`review_above_cap` asks for a ticket like `automatic` until a cap is passed; then the answer is
`409 APPROVAL_REQUIRED { field, cap, requested, approvers }`, and after approval the gateway asks again with the
`proposalId`.

**Refusals** (envelope; the main ones):

| Status | Code | When |
|---|---|---|
| 400 | `MALFORMED_TICKET_REQUEST`, `INVALID_ACTION_TYPE`, `MALFORMED_CONTENT_HASH`, `MALFORMED_CONTENT_BINDING`, `IDEMPOTENCY_KEY_REQUIRED`, `PROPOSAL_REQUIRED`, `PROPOSAL_MISMATCH`, `PROPOSAL_CONTENT_MISMATCH` | the request is incomplete or does not match |
| 403 | `BOUND_EXCEEDED`, `CUMULATIVE_LIMIT_EXCEEDED` | a bound, or a cumulative bound, does not allow the action |
| 403 | `MANDATE_REVOKED`, `MANDATE_EXPIRED`, `OWNER_IDENTITY_CHANGED` | the mandate no longer holds |
| 403 | `NOT_AUTHORIZED_FOR_PROPOSAL` | the caller may not use it |
| 403 | `COVERAGE_INSUFFICIENT` | not every required domain has signed the mandate yet |
| 403 | `PROPOSAL_REJECTED`, `PROPOSAL_WITHDRAWN`, `PROPOSAL_EXPIRED`, `PROPOSAL_NOT_APPROVED` | the proposal is not approved |
| 403 | `APPROVAL_IMPOSSIBLE` | not enough approvers other than the requester exist |
| 403 | `PROFILE_HASH_MISMATCH` | |
| 404 | `MANDATE_NOT_FOUND`, `PROPOSAL_NOT_FOUND` | no such record; `MANDATE_NOT_FOUND` also when the mandate was given by another person |
| 409 | `BOUNDS_HASH_MISMATCH`, `IDEMPOTENCY_MISMATCH`, `APPROVAL_REQUIRED`, `PROPOSAL_REFUSED`, `PROPOSAL_ALREADY_EXECUTED` | |
| 409 | `VERSION_UNSUPPORTED` | the mandate is older than v0.7: grant it again |
| 422 | `INVALID_ACTION_TYPE` | the profile does not list this action type |
| 426 | `CLIENT_VERSION_UNSUPPORTED` | gateway older than `SUVEREN_MIN_GATEWAY_VERSION` |
| 503 | `PROFILE_UNAVAILABLE` | the profile source cannot be read right now; retry |

When a bound refuses a request that carries an approved proposal, that proposal is closed as refused
(`PROPOSAL_REFUSED` afterwards). The same request again on an already executed proposal returns the original
ticket (`200`, `idempotent: true`); anything else is `409 PROPOSAL_ALREADY_EXECUTED`. Code:
`apps/as/src/app/api/as/ticket/route.ts`.

### `POST /api/as/verify-ticket` — verify a ticket

No authentication. Body `{ ticket: { …fields, signature } }`. The server rebuilds the signed field set
(`ticketSignedSubset`, `apps/as/src/lib/ticket-signed-subset.ts`) and checks the signature.

- `200 { valid: true | false }`. Not ticket-shaped (it has a `typ` member, or lacks `id`, `profileId`, `action`, a
  numeric `timestamp`, or `authorizationId`/the older `attestationHash`): `200 { valid: false, error: "Not a ticket" }`.
- No `ticket` object or a body that is not JSON: `400 { error }`.

### `GET /api/as/public-ticket/:id`

No authentication. A redacted view of one ticket with its signature checked on the server; backs the `/t/:id` page.
`200 { id, profileId, actionType, action, timestamp, boundsHashShort, issuer, signatureValid, contentHash,
contentBinding, identity }` (`PublicReceiptView`, `apps/as/src/lib/public-receipt.ts`). Never returns the user, the
execution context, limits, cumulative state or the signature. Unknown id: `404`. 60 lookups a minute per caller.

### `GET /api/as/tickets/by-content/:hash`

No authentication. Finds tickets by the content they bind: `:hash` is `sha256:<64 lowercase hex>` of content the
caller holds (never the content itself). Only tickets whose profile sets `ticket_lookup` (or the older
`receipt_lookup`) are found. `200 { tickets: [<public view>] }`, newest first; none: `404 { error, note }`.
Malformed hash: `400`. 30 lookups a minute per caller.

### `GET /api/tickets/mine`

Authenticated. The caller's tickets. Query: `profile`, `date` (one UTC day, exact), `before`
(cursor), `limit` (default 50). `200 { tickets, nextBefore }`.

### `GET /api/tickets/:id`

Authenticated. The full stored ticket, for the account it was issued to, the owner of its mandate, or an active
member of its group. Anyone else gets the same `404` as for an unknown id. `200 { ticket }`.

### `GET /api/tickets/export`

Authenticated. Everything needed to verify the caller's history offline, as a download:
`{ format: "hap-evidence-export/1", exportedAt, coverageDays, issuer: { url, publicKey, did }, subject: { userId,
did }, tickets, proposals, authorizations: [{ record, mandates, revocation }] }`. Six exports an hour per account.
A proposal whose content was deleted after its decision exports with `content: null`.

---

## Proposals

A proposal is an action that waits for a person's decision (review mode, or a passed cap in `review_above_cap`).
The shape is `Proposal` in `apps/as/src/lib/proposal-store.ts`.

### `POST /api/proposals` — file a proposal

Authenticated; the caller must be the person who gave the mandate
(`403 NOT_AUTHORIZED_FOR_MANDATE`).

Body: `authorization_id`, `profile_id`, `tool` (required); `execution_context`, `actionType`, `pending_domains`,
`pending_approvers`, `created_by`, and the content:

- Under a **v0.8 mandate**: `content: { ciphertext, encrypted_keys, readers, unreadable }` and
  `proposalContentHash`, nothing readable beside it. The deciders come from the signed mandate; a
  `pending_approvers` list that differs is `400 PROPOSAL_APPROVERS_INVALID`. Too large: `413`.
- Under a **v0.7 mandate**: an encrypted `content: { v, alg, ciphertext, keys, hash }`, or readable `tool_args`
  (refused with `400 CONTENT_NOT_ENCRYPTED` when `SUVEREN_PROPOSALS_REQUIRE_ENCRYPTED=1`).
- Device keys on: `content.device_keys` (one wrap per active device of each reader) and `content.context` (opaque).

The server decides who may decide and which domains are pending; the caller cannot widen or narrow it.
`created_by` may name only the caller or the Mandate Owner. A proposal expires after 72 hours, or earlier with its
mandate.

`201 { proposal }`. A proposal that could never get a ticket is refused before it is stored, in the envelope plus a
top-level `error`: `MANDATE_REVOKED`, `MANDATE_EXPIRED`, `BOUND_EXCEEDED`, `CUMULATIVE_LIMIT_EXCEEDED`,
`APPROVAL_IMPOSSIBLE` (403).

### `GET /api/proposals`

Authenticated. Always limited to the caller's active workspace. One mode per request:

| Query | Lists |
|---|---|
| `?domain=X` | pending proposals in domain `X` of groups the caller belongs to |
| `?domain=X&status=all` | the same, plus those decided in the last 7 days |
| `?status=committed` | the caller's approved proposals, ready for a ticket |
| `?status=rejected` | the caller's rejections of the last 7 days |
| `?approver=me` | proposals waiting for the caller's approval |
| `?creator=me` | the caller's own pending proposals |
| `?readable=me` | open proposals holding a wrap for one of the caller's devices (device keys) |

`200 { proposals }`. A device session also gets `deviceDecisions` on each proposal. No mode: `400`.

### `GET /api/proposals/:id`

Authenticated: the Mandate Owner, the creator or an approver. `200 { proposal }`, any status. Others: `403`.

### Decisions

Each takes optional `content_hash` / `proposalContentHash` (must match what is stored, else `409
CONTENT_MISMATCH`, or `PROPOSAL_CONTENT_MISMATCH` under v0.8; required under v0.8) and `shown_hash`
(`sha256:<64 hex>`, the fingerprint of what the approval card showed; recorded, never compared).

| Route | Who | Body | `200` |
|---|---|---|---|
| `POST /api/proposals/:id/resolve` | a member holding `domain` | `{ action: "commit" \| "reject", domain, outcome?, note?, note_encrypted? }` | commit: `{ status, proposalId, committedDomains, remainingDomains }`; reject: `{ status: "rejected", proposalId, rejectedBy, outcome, note, noteEncrypted }` |
| `POST /api/proposals/:id/approve` | a listed above-cap approver (never the requester) | — | `{ receipt, status, approvedBy, requiredApprovals, approvedCount, remainingApprovers }` |
| `POST /api/proposals/:id/reject` | a listed above-cap approver | `{ outcome?, note?, note_encrypted? }`, or the older `{ reason }` | `{ receipt, status: "rejected", outcome, note?, noteEncrypted? }` |
| `POST /api/proposals/:id/withdraw` | the creator or Mandate Owner | `{ note?, note_encrypted? }` | `{ status: "rejected", proposalId, withdrawnBy }` |

`outcome` is `rejected` (default), `change_needed` (needs a `note` of 1–500 characters) or `replaced`. In `approve`
and `reject`, `receipt` is a wire name: the server's signed record of that decision, not a ticket.

A decision is final: under v0.8 a second one is `409 PROPOSAL_ALREADY_DECIDED`, and someone who may not decide gets
`403 DECIDER_INVALID`. A member who waits for a team admin to confirm a new identity gets `403
APPROVER_RECONFIRMATION_REQUIRED`.

**Device decisions** (device keys on): `approve`, `reject`, `resolve` and `withdraw` take `device_decision: {
decision, sig }`, a decision signed by one of the person's devices. A device session must send it, and so must a
cookie or API-key caller whose account has a device chain (`400 DEVICE_DECISION_REQUIRED`). Refusals include
`NOT_ACTIVE`, `WRONG_ROOT`, `BAD_SIGNATURE`, `FORK`, `DEVICE_MISMATCH` (403); `PROPOSAL_MISMATCH`, `CHAIN_AHEAD`,
`ACTION_TYPE_UNKNOWN`, `DECISION_NONCE_REUSED`, `DEVICE_DECISION_EXISTS` (409); `MALFORMED`,
`DECISION_KIND_MISMATCH` (400).

### Device-key proposal routes (device keys)

| Route | Who | Body / answer |
|---|---|---|
| `GET /api/proposals/:id/decisions` | device session; same readers as `GET /api/proposals/:id` | `{ proposal_id, decisions: [{ user_id, key_id, device_label, decision, sig, as_chain_seq, stored_at }] }` |
| `POST /api/proposals/:id/wraps` | a device of a reader | exactly `{ device_keys: { "<key_id>": { ct, enc } } }` — wraps for the person's own other devices; never replaces one. `201 { added, existing }`. Closed proposal `409 PROPOSAL_CLOSED`; another person's device `409 WRAP_NOT_YOURS` |
| `GET /api/proposals/committed?content_hash=…[&tool=…]` | the owner's gateway | the owner's approved proposals with that content hash: `{ proposals: [{ proposal, decision, mandate_ended?, spend }] }` — lets an approval made on any of the owner's devices be used once |
| `POST /api/proposals/:id/spend` | the owner's gateway | `{ phase: "claim", mandate_id }` → `{ claimed, proposal_id, claimed_at, expires_at }` (10 minutes; `409 SPEND_CLAIMED`/`SPEND_DONE`); `{ phase: "done", mandate_id }` → `{ spent, proposal_id, mandate_id, spent_at }` |
| `POST /api/proposals/:id/release` | the claiming gateway | gives a claim back before `done`: `{ released, proposal_id }`; else `409 SPEND_DONE`/`SPEND_NOT_HELD` |

**Retention** (device keys on): when a proposal ends (ticket issued, refused, rejected, withdrawn, expired) its
sealed content, device wraps and card context are deleted. After `SUVEREN_RETENTION_BACKSTOP_DAYS` (default 30) all
content of every proposal that no longer waits goes. The fingerprint, the decision and the ticket stay; a read then
shows `content: null` in the same shape.

---

## Groups (Personal and team)

Every account has a **Personal** group. An account is Personal or in one team, never both. A team's admin is the
group's creator (`isAdmin`). Lists are limited to the caller's active workspace.

| Route | Who | Body → answer |
|---|---|---|
| `GET /api/groups` | authenticated | `{ groups: [… , isAdmin] }` |
| `POST /api/groups` | authenticated, not in a team | `{ name }` → `201 { group, inviteCode, ended: { mandates, proposals } }`. Creating a team ends the creator's Personal mandates and pending proposals. In a team already: `409`. |
| `GET /api/groups/me` | authenticated | `{ group, membership, pendingRequest }`; `group: null` in Personal mode. The gateway's source for its mode. |
| `GET /api/groups/create/preview` | authenticated | `{ personalMandates, pendingPersonalProposals }` — what creating a team would end |
| `GET /api/groups/join/preview?inviteCode=…` | authenticated | `{ groupId, groupName, admin: { name }, personalMandates, pendingPersonalProposals }`; bad code `404`; a personal workspace's code is answered like a bad code |
| `POST /api/groups/join` | authenticated | `{ inviteCode }` → `202 { request: { groupId, groupName, status: "pending", requestedAt } }`. Joining is a request the admin confirms. `404` bad code, and for a personal workspace's code (a personal workspace has exactly one member); `409` already in a team or a request pending (`REQUEST_PENDING`); `403` previously disabled there |
| `DELETE /api/groups/join` | authenticated | withdraws the caller's request: `{ withdrawn: true }`, none `404` |
| `GET /api/groups/:id` | member | `{ group, members: [… , name, email], isAdmin }` |
| `DELETE /api/groups/:id` | admin | `{ confirmation: "Delete team <name>" }` → `{ deleted, groupId }`. Personal groups cannot be deleted. |
| `GET /api/groups/:id/requests` | admin | `{ requests: [{ userId, name, email, requestedAt, … }] }` |
| `POST /api/groups/:id/requests/:userId` | admin | `{ action: "confirm" \| "decline" }` → `{ member, ended }` or `{ declined: true }` |
| `POST /api/groups/:id/invite` | admin | `{ expiresIn? }` → a new invite code. Teams only: `400` for a personal workspace |
| `PUT /api/groups/:id/members/:userId` | admin | `{ domains: string[] }` → `{ member }` |
| `DELETE /api/groups/:id/members/:userId` | admin | removes the member, revokes their mandates in the group, rejects their proposals → `{ ok: true }`; `409 LIST_REQUIRED` for a person the team's signed list names |
| `POST /api/groups/:id/members/:userId/disable` · `/reactivate` | admin | `{ member }` |
| `POST /api/groups/:id/leave` | member (not the last admin) | `{ member }` |
| `POST /api/groups/:id/admin-transfer` | admin | `{ newAdminUserId }` → `{ group }` |
| `POST /api/groups/:id/members/:userId/confirm-identity` | admin, browser session | `{ identity_code }` → `{ confirmed: true }` — confirms a member again after the member took a new identity |
| `GET /api/groups/:id/mandates` | admin | the group's authorizations, shaped like `/api/mandates/mine` plus `owner` |
| `GET /api/groups/:id/tickets` | member | as `/api/tickets/mine`; the admin sees the group's, a member their own in the group |
| `GET /api/groups/:id/profile-config/:profileId` | member | `{ profileId, config, inheritedFrom }`, plus `eligible_approvers: [{ user_id, did }]` with device keys on. No settings: `404` |
| `PUT /api/groups/:id/profile-config/:profileId` | admin | `{ approvers, grantors?, approvals?, caps? }` → `{ profileId, config }` |
| `DELETE /api/groups/:id/profile-config/:profileId` | admin | `{ ok: true }` |
| `GET /api/groups/:id/profile-config/:profileId/approvers/pubkeys` | member | `{ pubkeys: { <userId>: <pubkey> } }` |

With `SUVEREN_TEAM_CONFIG_SIGNED=on` (and device keys on), a `PUT` or `DELETE` of profile-config needs a change
request the admin confirmed on their own device, named by `X-Change-Request-Id` or `change_request_id`; one
confirmation, one change. With device keys on, a member named in the team's signed member list joins, leaves or is
disabled only through `/api/teams/:id/*` (`409 LIST_REQUIRED` on the routes here).

`GET`/`PUT /api/groups/:id/limits` and `/api/groups/:id/path-domains`: `GET` still answers for old readers; `PUT`
is `410` (use `profile-config`).

---

## Device keys

Everything here is *device keys* (404 while `SUVEREN_DEVICE_KEYS` is not `on`). Signed objects and their checks
are defined in hap-core's `device-keys` module; its error codes (`MALFORMED`, `WRONG_ROOT`, `BAD_SEQ`, `BAD_PREV`,
`NOT_AUTHORISED`, `CHECK_REQUIRED`, …) pass through unchanged. Each person has a **device chain**: a signed list of
their devices, rooted in a root DID.

### Sessions

| Route | Body → answer |
|---|---|
| `POST /api/devices/challenge` | `{ key_id }` → `{ nonce, expires_at, aud }`. No session. 30 a minute per caller, 10 per key. |
| `POST /api/devices/session` | `{ signin, sig, check? }` (a phone adds its passkey `check`) → `{ token, expires_at, user: { id, name, email, did }, head, pending_identity_reset? }`. The token is a Bearer token (gateway: 1 hour, then it signs in again; phone: 12 hours). Refusals `401` with the hap-core code, `NOT_ACTIVE`, `ACCOUNT_SUSPENDED`, `BAD_CHECK`. |
| `DELETE /api/devices/session` | ends the caller's session → `{ ended: true }` |

### Chain

| Route | Who | Body → answer |
|---|---|---|
| `GET /api/devices/chain?did=…[&since=…]` | any signed-in caller | `{ root_did, entries, head, pending_identity_reset? }`; none `404 NO_CHAIN`. A chain that its owner gave up (new identity, or the account was deleted) is answered with the same shape plus `retired: true`, only to a signed-in member (or anchor holder) of a team whose stored list, hand-over or anchor names that DID; any other caller gets `404 NO_CHAIN`. A retired chain only proves the past: a reader MUST NOT wrap content for its devices |
| `POST /api/devices/chain` | genesis: `{ entry, enrolment_code, passkey? }`; else a device session: `{ entry, pairing_id? }` | `201 { head }`. An entry signed by the recovery code goes through recovery, never here (`403 ROOT_ENTRY_VIA_HANDOFF`). |
| `POST /api/enrolment-codes` | email-link dashboard session, account without a chain | `201 { code, expires_at }`, a one-time code for genesis; a chain exists `409 CHAIN_EXISTS` |

### Pairing a new device

The pairing id, derived from the QR code's secret, is the capability. Mailboxes live 10 minutes.

| Route | Body → answer |
|---|---|
| `POST /api/devices/pairings` | a granting device's session: `{ pairing_id, expires_at }` → `201 { expires_at }` |
| `GET /api/devices/pairings/:id` | no session: `{ messages, chain }`; `404 NO_PAIRING` before it exists and after it expires |
| `POST /api/devices/pairings/:id/messages` | no session: `{ kind, body, mac }` → `201 {}`. Each kind once (`409 KIND_EXISTS`); at most 5 messages of 8 KB. The receiving device checks the MAC. |
| `POST /api/devices/pairings/:id/passkey` | no session: the new phone's WebAuthn registration `{ cred_id, pub, rp_id, client_data_json, attestation_object }` → `201 {}`; once (`409 PASSKEY_EXISTS`) |

### Change confirmations (a computer asks the person's phone)

| Route | Who | Body → answer |
|---|---|---|
| `POST /api/devices/confirmations` | gateway | `{ request_id, envelope, sender_sig, ciphertext, device_keys }` → `201 { request_id, expires_at }` |
| `GET /api/devices/confirmations` | phone | `{ requests }` — open requests with this phone's own wrap |
| `GET /api/devices/confirmations/:id` | phone with a wrap, or the sending gateway | the request; the gateway sees status and answer |
| `DELETE /api/devices/confirmations/:id` | sending gateway | withdraws it → `204` |
| `POST /api/devices/confirmations/:id/answer` | phone | `{ confirmation, sig, check? }` → `201 { status: "answered" }`; the first answer wins (`409` after) |

### Recovery

For a person who lost their devices but holds the recovery code. Every step is rate-limited.

| Route | Body → answer |
|---|---|
| `POST /api/devices/recovery/chain` | no session: `{ lookup, sig }` signed by the root key → `{ root_did, entries, head, pending_identity_reset? }`. Every failure is the same `404 NO_CHAIN`. |
| `POST /api/devices/recovery/handoffs` | no session: `{ entry, code_challenge, port, state_hash }` — stages a root-signed entry; the account gets a single-use 10-minute email link → `201 { handoff_id, expires_at }` |
| `POST /api/devices/recovery/link` | form post from the emailed page: `token` → sets the `hap-recovery` cookie for this recovery only |
| `POST /api/devices/recovery/authorize` | form post `handoff, port, state, csrf` with that cookie → `302` to the gateway's loopback `/recover/callback?code&state` (or `?error=`) |
| `POST /api/devices/recovery/redeem` | no session: `{ code, code_verifier }` → `{ head, entry_hash }`; single use |
| `POST /api/identity/reset` | email-link session alone: asks for a new root DID without the recovery code; takes effect after 72 hours → `201 { request }` |
| `GET /api/identity/reset` | email-link or device session → `{ request }` or `{ request: null }` |
| `POST /api/identity/reset/cancel` | no session: `{ request_id, cancel, sig, check? }` signed by an active device of the old chain |

### Push notifications

| Route | Answer |
|---|---|
| `GET /api/push/key` | no session: `{ key }`, the VAPID public key for `pushManager.subscribe`. No key configured: `503 PUSH_NOT_CONFIGURED` |
| `PUT /api/devices/me/push` | phone: the browser's `PushSubscription` JSON `{ endpoint, keys: { p256dh, auth } }` → `{}`. Unknown push service: `PUSH_ENDPOINT_NOT_ALLOWED` |
| `DELETE /api/devices/me/push` | phone → `{}` |
| `POST /api/push/flush` (`Authorization: Bearer <SUVEREN_PUSH_FLUSH_SECRET>`), `GET` (`Bearer <CRON_SECRET>`) | sends notifications held after a failed send → `{ sent }`. Without its secret (or one shorter than 32 characters) `404`; wrong secret `401` |

### Dashboard passkeys

Needs `SUVEREN_DASHBOARD_ORIGIN` (else `503 DASHBOARD_ORIGIN_NOT_CONFIGURED`).

| Route | Who | Body → answer |
|---|---|---|
| `POST /api/passkeys/register/options` | browser dashboard session of an account with a chain | → `201 { request_id, expires_at, publicKey }` (WebAuthn creation options); at most 5 open |
| `POST /api/passkeys/register/credential` | the same session | `{ request_id, registration: { cred_id, pub, rp_id, client_data_json, attestation_object } }` → `{ request_id, cred_id, rp_id, expires_at }` |
| `GET /api/passkeys/register/pending` | a device session | `{ pending: [{ request_id, cred_id, rp_id, code, created_at, credential_at, expires_at, account }] }` — the device shows `code`, the six digits the dashboard shows |
| `POST /api/passkeys/register` | a device session | `{ register, sig, check }` signed by the device → `201 { registered: true, cred_id }` |
| `POST /api/passkeys/login/options` | no session | `{ challenge, rpId, userVerification, timeout, expires_at }`; single use, 2 minutes |
| `POST /api/passkeys/login` | no session | `{ challenge, cred_id, authenticator_data, client_data_json, signature, user_handle }` → a 24-hour browser session cookie and `{ user }`; every refusal `401 PASSKEY_SIGNIN_REFUSED` |

---

## Gateway sign-in and Connect

| Route | Purpose |
|---|---|
| `POST /api/auth/session` | `X-API-Key` → `hap-session` cookie and `{ user: { id, name, email, did }, sessionExpiresAt }`. A caller that sends `X-Suveren-Gateway-Version` gets a 30-day session, a browser 24 hours. A retired key: `401 API_KEY_RETIRED`. |
| `POST /api/auth/logout` | ends the session, redirects to `/` |
| `POST /api/auth/register` | create an account (several companies, `SUVEREN_MULTI_COMPANY=on`; `404` when registration is off, always on a one-company server) |
| `POST /api/auth/generate-key` | the first API key for a signed-in account → `{ apiKey }`; one exists already `409`; `410` while `SUVEREN_API_KEY_RETIRE=on` |
| `POST /api/auth/renew-key` | `410`: key rotation is not offered |
| `GET /api/auth/welcome`, `GET /api/auth/verify-email` | email links; open a session and redirect |
| `POST /api/connect/signin/start`, `/link`, `/complete`, `/status`, `/continue` | *device keys*: the browser sign-in for Connect (`apps/as/src/lib/device-keys/connect-signin.ts`) |
| `POST /api/connect/authorize` | *device keys*: the Connect button; form post `port, state, code_challenge, csrf` → `302` to the gateway's loopback address |
| `POST /api/connect/token` | *device keys*: no session; `{ code, code_verifier, gateway_key }` → `201 { enrolment_code, expires_at, account: { id, name, email } }`, the enrolment code bound to `gateway_key` |

## Live events

`GET /api/events` — off unless `SUVEREN_LIVE_EVENTS=on` (else `404`, and gateways poll). Server-Sent Events for
the caller's session. Events carry a kind and an id, never content; the gateway then reads the item the normal way.

```
event: hello   data: {"mode":"listen"|"counter","maxStreamS":240,"v":<n>,"catchUp":<bool>}
event: change  data: {"t":"proposal"|"mandates"|"devices"|"team"|"resync","i":"<id>"|null,"v":<n>}
:ka            (keepalive every 20 s)
```

A stream ends itself after `SUVEREN_EVENTS_MAX_STREAM_S` seconds (default 240); the gateway reconnects with
`?since=<v>` and gets `catchUp: false` when nothing changed. A caller may hold 3 streams (a fourth ends the
oldest); a server process holds at most 500 (`503` beyond). `listen` mode uses Postgres `LISTEN` on
`SUVEREN_DB_LISTEN_URL` (else `SUVEREN_DB_URL`); `counter` mode reads an append-only log every 2 s
(`SUVEREN_EVENTS_MODE=counter` forces it). A disabled team member hears nothing of the team.

## Other routes

**Profiles.** `GET /api/profiles?q=` → `{ profiles }`; `GET /api/profiles/:id` → the profile, or `404`.
Profiles come only from the configured sources (the bundled folder, or `HAP_PROFILE_SOURCES`); `POST /api/profiles`
answers `405`. `?type=community` still answers, with an empty list.
`GET /api/domains` → `{ domains }`.

**Users and keys.** `GET /api/users` → the caller and the members of the caller's groups.
`PUT /api/users/me/pubkey` `{ pubkey }` / `GET` → `{ userId, pubkey }` (the encryption key that proposals and
intents are sealed to). `GET /api/users/:userId/pubkey` → `{ userId, pubkey, did? }`.
`GET`/`PUT /api/users/me/identity-disclosure` `{ always }` → `{ always, verified, name, method, verifier,
verified_at }`, the owner's standing choice to disclose a verified name in mandates.

**Teams with a signed member list** (*device keys*, device sessions; the server carries, the reader verifies with
hap-core):

| Route | Purpose |
|---|---|
| `POST`/`GET /api/teams/:id/anchor` | a member's or requester's signed "I trust this admin for this team"; the GET also carries `admitted_in_version` (null until the anchor admitted its person once; a person removed and added again signs a new anchor) |
| `GET /api/teams/:id/anchors/:userId` | the admin reads one person's latest anchor (with `admitted_in_version`) |
| `GET /api/teams/:id/trust?from=<version>` | the member lists and signed leaves, for verification |
| `GET /api/teams/:id/offers` | what the admin's gateway may sign next (removals, replacements, re-sign) |
| `GET /api/teams/:id/unlisted` | the admin only: active members the member list does not name yet (an existing team moving onto the list) |
| `POST /api/teams/:id/members` | the admin adds people: list version head + 1 |
| `POST /api/teams/:id/members/remove` · `/replace` · `/resign` | the admin removes people, replaces a member's old DID, or signs the same list again |
| `POST /api/teams/:id/leave` | a member's signed exit |
| `POST`/`GET`/`DELETE /api/teams/:id/handover`, `POST .../handover/list`, `POST .../handover/sign` | hand the admin role over in three signed steps |

Each route's header comment in `apps/as/src/app/api/teams/` gives its body, answer and codes.

**Admin** (`ADMIN_USER_IDS`; self-hosted also the administrators granted in the database, see `server_admins`; never a
device session). Reading takes the dashboard cookie or the API key: `GET /api/admin/waitlist`, `GET /api/admin/invites`.
Every change takes only the administrator in person (below; the API key, a key-opened or email-link session:
`403 { error, code: 'ADMIN_SIGNIN_REQUIRED' }`; another site: `403 CROSS_SITE`; `src/lib/admin-in-person.ts`
`adminChange`, both editions): `DELETE /api/admin/users/:userId` (answers `{ message, listed?: [{ id, name }] }`: the teams whose signed list still names the deleted person until their admin signs the removal), `POST .../activate`, `POST .../suspend`,
`POST`/`DELETE .../verify`; `POST /api/admin/waitlist/:email/approve` and `/reject`, `DELETE /api/admin/waitlist/:email`;
`POST /api/admin/invites`; `DELETE /api/admin/pending/:email`; `POST /api/admin/profiles`;
`POST /api/admin/backfill-content-index`. Every other answer of these routes is unchanged. Two-person staff actions
in a browser session opened with a passkey (a key-opened one: `403 ADMIN_SIGNIN_REQUIRED`):
`/api/admin/identity-resets/:id/override` (+ `/confirm`) and
`/api/admin/groups/:id/members/:userId/identity-confirmation` (+ `/confirm`).

**Admin in person** (an administrator, and a dashboard session the admin opened in a browser **with a passkey**,
`opened_by` `passkey` from `/api/passkeys/login`; both editions. Refused with `403 ADMIN_SIGNIN_REQUIRED`: the API
key, a browser session opened with the API key or from an email link, a device session and a gateway session;
same-origin. See `apps/as/src/lib/admin-passkey.ts`): `POST /api/admin/users/:userId/send-login` (both editions; the
dashboard's "Send Login"); `DELETE /api/admin/users/:userId/passkeys` removes another administrator's sign-in
passkeys and ends their passkey sessions (break-glass; `200 { removed }`, `409 OWN`, `409 NOT_ADMIN`, `404`; both
editions; logged self-hosted). Self-hosted only (`404` on
suveren.ai, JSON): `POST /api/admin/members` adds a person to the company team (`{ name, email, admin? }` →
`201 { user, team, admin, email_delivers, signin_code_available }`; `admin: true` makes the person an
administrator); `POST`/`DELETE /api/admin/users/:userId/admin` grants or removes administrator rights (`409 LAST_ADMIN`
when no other active administrator would remain, `409 SET_ON_SERVER` for an id in `ADMIN_USER_IDS`; logged); `POST`/`DELETE
/api/admin/users/:userId/signin-code` makes (`201 { code, expires_at }`, shown once) or cancels the one-time sign-in
code a member types on the Connect page instead of the emailed code (device keys on only). See
`apps/as/src/lib/member-signin-code.ts`.

**Administrator passkey** (both editions; device keys on and `SUVEREN_DASHBOARD_ORIGIN` set, else `404` / `503
DASHBOARD_ORIGIN_NOT_CONFIGURED`): an administrator's `browser` dashboard session from this site, opened with the API key
while the account has no sign-in passkey yet (the bootstrap), or opened with a passkey (adding another). `POST
/api/admin/passkey/options` → `201 { request_id, expires_at, publicKey }` (WebAuthn creation options); `POST
/api/admin/passkey/credential` `{ request_id, registration }` → `200 { cred_id }`, stored as a `passkeys` row of kind
`admin` that signs in through `/api/passkeys/login` while the account is an administrator. Refusals in the
device-route envelope: `409 ADMIN_PASSKEY_EXISTS` (a key-opened session of an account that has a passkey),
`403 ADMIN_REQUIRED`, `401 BROWSER_SESSION_REQUIRED` (API key header, email-link, device or gateway session),
`403 CROSS_SITE`, and the registration checks of a dashboard passkey. `POST /api/auth/session` from a browser (no
gateway header) adds `next: "/admin/users"` when an administrator without a passkey could register one; a gateway's
answer is unchanged.

---

## Retired routes

The v0.7 wire renamed the routes. An old internal route answers **`410 Gone`** in the error envelope with code
`VERSION_UNSUPPORTED` and a `replacement` member; nothing is served under the old name. Two public lookup routes
whose links were printed in emails and pages redirect permanently (`308`) instead.

| Old route | Answer | Use |
|---|---|---|
| `POST /api/as/attest` | 410 | `POST /api/as/mandate` |
| `POST /api/as/receipt` | 410 | `POST /api/as/ticket` |
| `POST /api/as/verify-receipt` | 410 | `POST /api/as/verify-ticket` |
| `GET /api/attestations` | 410 | `GET /api/mandates` |
| `GET /api/attestations/mine` | 410 | `GET /api/mandates/mine` |
| `GET /api/attestations/pending` | 410 | `GET /api/mandates/pending` |
| `GET /api/receipts/:id` | 410 | `GET /api/tickets/:id` |
| `GET /api/receipts/mine` | 410 | `GET /api/tickets/mine` |
| `GET /api/receipts/export` | 410 | `GET /api/tickets/export` |
| `GET /api/groups/:id/attestations` | 410 | `GET /api/groups/:id/mandates` |
| `GET /api/groups/:id/receipts` | 410 | `GET /api/groups/:id/tickets` |
| `GET /api/as/public-receipt/:id` | 308 | `GET /api/as/public-ticket/:id` |
| `GET /api/as/receipts/by-content/:hash` | 308 | `GET /api/as/tickets/by-content/:hash` |
| `GET /api/as/receipts` | removed | `GET /api/tickets/mine` |

Also retired: `POST /api/auth/renew-key` (410), `PUT /api/groups/:id/limits` and `PUT /api/groups/:id/path-domains`
(410, use `profile-config`).

### Retained chains of past admins (device keys)

What is kept: the device chain of a past team admin (or of anyone a stored team list or anchor names as admin) whose account was deleted or took a new identity, exactly as it was: public keys, device kinds and labels, timestamps and signatures. The device label is part of the signed entry, so it cannot be removed without breaking verification. Who can read it: only a signed-in member (or anchor holder) of a team whose stored list, hand-over or anchor names that DID; everyone else gets `404`. How long: while any such team record exists; deleting the last such team deletes the copy with it. The DID can never be enrolled again while the copy exists.
