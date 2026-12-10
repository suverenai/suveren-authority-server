# API Surface

## Auth
- `POST /api/auth/register` — Create account, receive API key
- `POST /api/auth/session` — Exchange API key for session cookie
- `POST /api/auth/renew-key` — Rotate API key
- Dashboard passkey (device keys step 17, plan 6.4, DEC-20; flag on, else 404; `SUVEREN_DASHBOARD_ORIGIN` must be set, else `503 DASHBOARD_ORIGIN_NOT_CONFIGURED`; an `http://localhost` address, for the dev and test lanes, needs `SUVEREN_ALLOW_HTTP_LOCAL_ORIGINS=1` on a built AS, never honoured where `SUVEREN_DEPLOYMENT=production`; the same holds for `SUVEREN_APP_ORIGIN`):
  - `POST /api/passkeys/register/options` — a `browser` dashboard session of an account with a device chain (`401 BROWSER_SESSION_REQUIRED` for an email-link session, API key or device session; `409 NO_DEVICE_CHAIN`; `403 CROSS_SITE`; at most 5 open requests, `429`). 201 `{ request_id, expires_at, publicKey }` (WebAuthn creation options; the user handle is a hash of the account id)
  - `POST /api/passkeys/register/credential` — the same session; `{ request_id, registration: { cred_id, pub, rp_id, client_data_json, attestation_object } }`; verified against the dashboard address and the request's challenge (`PASSKEY_REQUIRED`, `PASSKEY_INVALID` 400; `PASSKEY_TAKEN`, `PASSKEY_REQUEST_USED` 409; `PASSKEY_REQUEST_EXPIRED` 410). 200 `{ request_id, cred_id, rp_id, expires_at }`
  - `GET /api/passkeys/register/pending` — a device session (gateway or phone) of the account; its own dashboard passkeys that wait for a device to approve them (made, not approved, not expired). 200 `{ pending: [{ request_id, cred_id, rp_id, code, created_at, credential_at, expires_at, account: { email, name } }] }`; the device shows `code`, the six digits the dashboard shows. Flag off: 404
  - `POST /api/passkeys/register` — a device session (gateway or phone); `{ register, sig, check }`, `register` = `{ typ: "suveren-passkey-register", v: 1, root_did, key_id, chain_seq, chain_head, request_id, cred_id, rp_id, issued_at }` signed by the session's device, with its check over the object hash. Refusals: `CHECK_REQUIRED`, `NOT_AUTHORISED`, `NOT_ACTIVE`, `WRONG_ROOT`, `BAD_SIGNATURE` (403), `FORK`, `CHAIN_AHEAD`, `PASSKEY_MISMATCH`, `PASSKEY_NOT_READY`, `PASSKEY_REQUEST_USED`, `TOO_MANY_PASSKEYS` (409), `STALE` (400). 201 `{ registered: true, cred_id }`
  - `POST /api/passkeys/login/options` — no session. 200 `{ challenge, rpId, userVerification, timeout, expires_at }` (single use, 2 minutes; 30 per caller address a minute, `429 TOO_MANY_REQUESTS`)
  - `POST /api/passkeys/login` — `{ challenge, cred_id, authenticator_data, client_data_json, signature, user_handle }` (the account is the one the user handle names); a `browser` session cookie (24 h) and 200 `{ user }`; every refusal `401 PASSKEY_SIGNIN_REFUSED` (also once the device that approved the passkey is no longer active)
- `POST /api/connect/signin/continue` — Connect (device keys, DEC-91; flag on, else 404): one click for a newer Connect request in a browser still signed in for Connect (status `again`); re-binds this browser's sign-in to the request the page shows, which `/api/connect/authorize` then uses once. See `lib/device-keys/connect-signin.ts`
- Every dashboard write (anything but GET/HEAD through `requireAuth`, plus `POST /api/profiles` and `POST /api/auth/generate-key`) from an email-link session of an account with a device chain: `403 EMAIL_LINK_READ_ONLY` (flag on; plan 6.4 point 4, DEC-15). Gateways never hold an email-link session. The DEC-33 exceptions (enrolment code, identity reset, recovery) are unchanged

## Trust bootstrap (unauthenticated)
- `POST /api/as/challenge` — **G2.** Proof of key possession, before a caller
  hands this AS anything. Body: `{ "nonce": "<base64url, 32 bytes>" }` —
  base64url charset only (no `+`, `/`, `=`), must decode to exactly 32 bytes,
  else `400 { code: "MALFORMED_CHALLENGE", message }`. Response `200`:
  `{ typ: "hap-as-challenge", nonce, issuedAt, signature }` — nothing else is
  ever returned.

  **Signature — domain-separated, NOT plain JCS.** `signature` is Ed25519
  over:

  ```
  bytes = utf8("hap-as-challenge\u0000") || utf8(JCS({ typ, nonce, issuedAt }))
  ```

  i.e. the literal ASCII bytes of `"hap-as-challenge"` followed by ONE `0x00`
  byte, concatenated with the JCS-canonical (RFC 8785) JSON of **exactly**
  those three fields (no more, no fewer — `{typ,nonce,issuedAt}`, which under
  JCS's lexicographic key sort serializes as
  `{"issuedAt":…,"nonce":"…","typ":"hap-as-challenge"}`). Signed with the
  SAME Ed25519 key as every ticket, and the SAME encoding
  (`Buffer#toString('base64')`, standard alphabet — a caller verifying
  against `GET /api/as/pubkey` decodes it exactly like a ticket's
  signature; hap-core's own decoders normalize base64url chars, a no-op on
  standard base64, so either form already works).

  This is deliberately **not** the same bytes a ticket, attestation, or
  approval signs (those always sign plain JCS, which starts with `{` and
  carries no prefix) — the AS implements this in `signChallenge` /
  `verifyChallengeSignature` (`lib/keys.ts`), so the exact construction lives
  in one place. Without the prefix this response would itself be a
  validly-signed ticket-shaped object by this server's own rules, which is
  exactly what `POST /api/as/verify-receipt` independently refuses (see
  below) as a second, independent close on the same gap.

  Stateless — no nonce is stored, so there is nothing to replay. Rate-limited
  per caller IP (30/min; `429` with `Retry-After` past that).

## Attestations
- `POST /api/as/attest` — Sign attestation (team-managed or external mode)
- `GET /api/as/pubkey` — AS Ed25519 public key
- `POST /api/as/verify` — Verify attestation blob
- `GET /api/attestations/mine` — User's own attestations (active/pending/expired)

## Proposals
- `POST /api/proposals` — Create proposal (deferred commitment). The caller must be the mandate's owner or an active member of its group (`NOT_AUTHORIZED_FOR_MANDATE`, 403); `created_by` in the body is replaced by the authenticated caller. `actionType` is stored only when the mandate's profile registers it (up to 64 characters), and `POST /api/as/ticket` then requires the same `actionType` for that proposal. Refused, and nothing stored, when the proposal could never be ticketed: `MANDATE_REVOKED` / `MANDATE_EXPIRED` (403), or — if the body carries `actionType` — `CUMULATIVE_LIMIT_EXCEEDED` (403) when a cumulative bound has no room today. Envelope `{ approved: false, errors: [{ code, message, … }] }` plus the message as a top-level `error` string (for gateways that predate the refusal).
- Retention (device keys step 17, flag on): once a proposal ends (ticket issued, refused, rejected, withdrawn, expired) its `content.ciphertext`, `content.keys`, device wraps and card context are deleted; after the backstop (30 days, `SUVEREN_RETENTION_BACKSTOP_DAYS`) all content of every proposal that is not waiting goes, encrypted notes and `committed` proposals included. `GET /api/tickets/export` then exports such a proposal with `content: null`, same shape. `content_hash`, the decision and the ticket stay. A read then answers `content: null` with the `contentHash` as before; the response shape is unchanged
- `GET /api/proposals` — Query proposals by domain. A device session (`Authorization: Bearer`, flag on) also gets `deviceDecisions` on every proposal; cookie and API-key callers get the body as before
- `POST /api/proposals/{id}/resolve` — Commit or reject a proposal. `…/approve`, `…/reject`, `…/resolve` and `…/withdraw` accept `device_decision: { decision, sig }` (flag on); a device session must send it (`DEVICE_DECISION_REQUIRED`, 400), and so must a cookie or API-key caller on an account with a device chain; a legacy caller on an account without a chain may omit it. Refusals: `NOT_ACTIVE`, `WRONG_ROOT`, `BAD_SIGNATURE`, `FORK` (403), `PROPOSAL_MISMATCH`, `CHAIN_AHEAD`, `ACTION_TYPE_UNKNOWN`, `DECISION_NONCE_REUSED`, `DEVICE_DECISION_EXISTS` (409), `MALFORMED`, `DECISION_KIND_MISMATCH` (400), `DEVICE_MISMATCH` (403). Response bodies are unchanged

## Live events (0.46.1, off unless `SUVEREN_LIVE_EVENTS=on`, else 404)
- `GET /api/events` — Server-Sent Events for the caller's session. First frame `event: hello` with `{ mode: "listen" | "counter", maxStreamS }`; then `event: change` with `{ t: "proposal" | "mandates" | "devices" | "team" | "resync", i: <id> | null }` — ids only, never content; `:ka` keepalive every 20 s. The stream ends itself after `SUVEREN_EVENTS_MAX_STREAM_S` seconds (default 240); the client reconnects and reads once to catch up. Covers the caller's own user and every group they belong to.
- Mode: `listen` (Postgres `LISTEN suveren_live` on one connection per server process, on `SUVEREN_DB_LISTEN_URL` or else `SUVEREN_DB_URL`) when a self-sent `NOTIFY` actually arrives; otherwise `counter` (each stream reads its new rows of the append-only `live_event_log` every 2 s). `SUVEREN_EVENTS_MODE=counter` forces the counter. Writes announce themselves through triggers (migrations 035/036) in the writing transaction — only while the switch is on: the server copies `SUVEREN_LIVE_EVENTS` into `live_events_settings.enabled` at start, and while it is off the triggers return at once (no NOTIFY, no log row, no lock). Log rows older than an hour are pruned. A caller may hold 3 open streams (a fourth ends the oldest); a server process at most 500 (beyond: 503). A stream ends after `SUVEREN_EVENTS_MAX_STREAM_S` (default 240, at most 280; the route's `maxDuration` is 300). A disabled team member hears nothing of the team.

## Receipts
- `POST /api/as/receipt` — Record execution receipt. **G4:** when the request
  carries `idempotencyKey`, the SIGNED ticket payload carries it verbatim
  (string, exactly the request's value) — a ticket names the request it
  answers, on both the automatic path (where it is already required) and the
  review path (optional there, carried through only if sent). Omitted
  entirely — never `null` — when the request sends none. A replay (same
  key, same body) returns the ORIGINAL ticket unchanged and never re-signed,
  including tickets stored before this field existed (no value, not `null`).
  Public views (`GET /api/as/public-receipt/{id}`) never expose it.
  `idempotencyKey`, when present, must be 1–128 characters from
  `[A-Za-z0-9._:-]` (a UUID — what the gateway actually sends — fits
  comfortably), else `400 { code: "MALFORMED_RECEIPT_REQUEST" }`.
- `GET /api/as/receipts` — Query receipts by attestation or time range
- `POST /api/as/verify-receipt` — Independently verify a signed ticket. Body
  `{ receipt: {...} }` → `{ valid: boolean }`. Restricted to ticket-shaped
  objects: any object carrying a `typ` field (e.g. the `/api/as/challenge`
  response) is rejected outright, and the object must otherwise have a
  string `id`, `profileId`, `action`, a numeric `timestamp`, and one of
  `authorizationId` / the retired `attestationHash` — the shape every ticket
  this AS has ever stored has, including pre-authorization-identity ones.

## Teams
- `GET /api/groups/me` — The caller's active team (`group` carries `isAdmin`, added 2026-12-10), or `group: null`
- `POST /api/groups` — Create team. With `SUVEREN_GROW_PERSONAL=on` the caller's own Personal workspace becomes the team in place (same id, mandates kept, `ended` is zero, additive `grown: { keptMandates }`); the create preview then lists nothing as ending and adds `growsInPlace`, `keptMandates`, `keptPendingProposals`, `signAgain`
- `GET /api/groups/{id}/earlier-rules` — Mandates signed before the team grew from a Personal workspace or before admin changed hands; admin: `{ notice, mandates }`, member: own `signAgain` ones. 404 with the switch off
- `POST /api/groups/{id}/earlier-rules/dismiss` — Admin hides that notice. 404 with the switch off
- `POST /api/groups/join` — Join via invite code
- `PUT /api/groups/{id}/members/{userId}` — Assign domains (admin)
- `POST /api/groups/{id}/invite` — Regenerate invite code

## Profiles
- `GET /api/profiles` — Browse/search all profiles
- `POST /api/profiles` — Publish a community profile
- `GET /api/profiles/{id}` — Profile detail
