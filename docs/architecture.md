# Architecture — the map

> **Conformance is reported elsewhere.** `suveren-gateway/docs/CONFORMANCE.md` is the
> public, requirement-level report of where this implementation stands against the
> specification. The conformance suite lives in `suverenai/suveren-e2e`.

**Purpose:** let anyone (human or agent) navigate to the *actual* code for a
question instead of reasoning from memory. Every claim here names a file and a
symbol you can open.

**This document is validated.** `suveren-authority-server/docs/check-architecture.mjs` asserts every
referenced file and symbol still exists. If it fails, the map is wrong — fix the
map, not the check. References are symbols, not line numbers, so ordinary edits
do not invalidate them.

**Rule for using it:** if the map and the code disagree, the code is right.
Follow the reference before you answer.

---

## 1. What each repository owns

| Repo | Owns | Does **not** own |
|---|---|---|
| `hap-core/` | The protocol contract — verification, hashing, attestation decode, canonicalisation. ~2k lines, the whole conformance surface. | Storage, transport, UI, accounts |
| `hap-profiles/` | Authority as data: what bounds exist per profile, how each is enforced (`boundType`), what scopes it | Any enforcement logic |
| `content/` | The normative spec (v0.5: `protocol.md`, `governance.md`, `review.md`) | Implementation |
| `suveren-gateway/` | Gatekeeper + Executor. Local enforcement, credential vault, MCP proxy, the human UI | Signing, cumulative limits |
| `suveren-authority-server/` | Authority Server (`apps/as`): signing, cumulative limits, approval, revocation — **plus** the whole product surface (accounts, teams, admin, onboarding). `apps/as` is self-contained (its own copy of formerly shared code is in `apps/as/src/shared/`, enforced by `scripts/check-boundaries.mjs`) — see `apps/as`'s own module map below. | Credentials, tool execution |
| `suveren-e2e/` | Real-stack tests: spawns a real AS, a real gateway, real MCP connectors | — |
| `hap-*-mcp/` | Reference connectors (CRM, records, LinkedIn, calendar) | Authorization decisions |

**The asymmetry matters:** the protocol is ~2k lines; the Authority Server is
~60 routes and ~30 stores, most of it product. An external implementer targets
`hap-core` + the spec, not Suveren.

---

## 2. Module map

### `hap-core` — the contract

| Module | Responsibility |
|---|---|
| `src/gatekeeper.ts` | `verify()` — the whole verification pipeline: signature, version, bounds_hash/scope_hash, expiry, actionType registry, local per_transaction + scope checks. `boundActionTypes` selects which bounds govern an action. v0.7 removed local cumulative enforcement entirely — a Gatekeeper MUST NOT refuse on a cumulative bound from its own records; only the Authority Server's ticket history is authoritative (no local replacement for the retired `checkBoundsV4`/`boundGovernsAction`). |
| `src/frame.ts` | `canonicalBounds`, `computeBoundsHash`, `computeScopeHash` (v0.7; was `computeContextHash`) — what gets signed. **Rejects unknown keys**, so callers cannot smuggle fields into the frame. |
| `src/mandate.ts` | `decodeMandateBlob`, `verifyMandateSignature` (v0.7; was `src/attestation.ts` → `decodeAttestationBlob`/`verifyAttestationSignature` — the file was renamed, not aliased) |
| `src/types.ts` | `GatekeeperRequest`, `ProfileBoundsField`, `BoundType` — the shapes everything else agrees on |
| `src/content-binding.ts` | `computeContentHash` (Level-2 provenance) |
| `src/identity.ts` | `deriveIdentityLine` — the "authorized by X, verified by Y" line |

### `suveren-gateway/apps/mcp-server` — Gatekeeper + Executor

| Module | Responsibility |
|---|---|
| `src/lib/tool-proxy.ts` | **The centre of the system.** `createGatedToolHandler` builds the per-tool handler: read path, write path, receipt request, execution. |
| `src/lib/read-gate.ts` | Read enforcement predicates — all pure. `readToolIsGoverned`, `boundsSatisfyReadGate`, `composeReadQuery`, `detectAgeConflict`, `maxReadAgeDays` |
| `src/lib/scope-specificity.ts` | `selectAuthorization` — most-specific-wins when grants overlap |
| `src/lib/gatekeeper.ts` | `verifyExecution` — thin wrapper that builds the `GatekeeperRequest` and calls hap-core |
| `src/lib/sp-client.ts` | `postReceipt`, `submitProposal` — the only outbound path to the Authority Server |
| `src/lib/integration-manager.ts` | Spawning and supervising downstream MCP servers |
| `src/lib/denial-log.ts` | Refusals, encrypted at rest — what the human sees as "Recent blocks" |
| `src/lib/execution-log.ts` | Local record of executed actions; `sumByWindow` backs consumption display |

### `suveren-gateway/apps/control-plane` — UI backend + vault

| Module | Responsibility |
|---|---|
| `src/lib/vault.ts` | Credential storage, AES-256-GCM. `UnsealProvider` is the seam for future unattended unlock; today only `ApiKeyUnsealProvider`. **Boots locked.** |
| `src/lib/mcp-bridge.ts` | Control-plane → MCP server internal channel (loopback + shared secret) |
| `src/routes/autostart.ts` | Login-service registration; shells out to the CLI rather than duplicating platform logic |
| `src/index.ts` | Route mounting, auth guard, health, install-method detection |

### `suveren-authority-server/apps/as` — Authority Server

> The repository is an npm workspace root with one workspace, `apps/as`
> (this app). Since 2026-12-08 `apps/as` is self-contained: the nav, footer,
> register form, design tokens (`globals.css`) and brand/SEO/locale helpers it
> uses are its own copy under `src/shared/`. Paths below are relative to
> `apps/as`.

| Module | Responsibility |
|---|---|
| `src/app/api/as/mandate/route.ts` | **The authority ceremony** (v0.7; moved from `src/app/api/as/attest/route.ts`, which now answers 410). Validation → identity gate → cap enforcement → sign → atomic NX store |
| `src/app/api/as/ticket/route.ts` | **Ticket issuance** (v0.7; moved from `src/app/api/as/receipt/route.ts`, which now answers 410). `checkBound` dispatches on `boundType`; windowed consumption enforced here |
| `src/lib/bound-selection.ts` | `selectBound` — which bounds govern which action (`appliesTo`; none declared = every action type; never the field name) |
| `src/lib/bound-check.ts` | `checkBound` — enforce one bound (per-transaction, cumulative sum/count, enum) against windowed consumption and the execution context. Shared by the ticket route (all bounds) and the proposal route (cumulative only), so both refuse with the same code and message |
| `src/lib/proposal-mandate-state.ts` | `mandateEndedFor`, `withMandateEnded` — is the mandate behind a waiting proposal revoked or expired? The commit and approve routes use it to close the proposal as `refused`; the read routes add `mandateEnded` so a card and the AI know before anyone presses Approve |
| `src/lib/proposal-room.ts` | `findNoRoomRefusal` — is there room today in the cumulative bounds that govern this action? Called when a proposal is created, so a proposal that could never be ticketed is refused at once (`CUMULATIVE_LIMIT_EXCEEDED`) instead of dying at the ticket |
| `src/lib/authz-store.ts` | Authorization identity lifecycle: NX create, content-locked renew, permanent revoke |
| `src/lib/proposal-store.ts` | Review mode — proposals and their atomic state transitions. Proposals are encrypted end to end: `toolArgs` is nullable — an encrypted proposal carries `content` (the HPKE-sealed envelope) instead, and `contentHash` is ALWAYS present (computed from `toolArgs` at write time for a legacy row, carried from `content.hash` for an encrypted one) |
| `src/lib/hap-version.ts` | HAP v0.8 wire: the switch `SUVEREN_HAP_V08_ONLY` (`v08Only`), which versions are issued and advertised, whether a mandate version is still exercised, the owner-facing "grant again" text, and reading a live mandate's signed payload (version, deciders, `above_cap_approvals`) for the proposal and decision routes. Every v0.8-only rule in the routes is gated on the mandate's version, so a 0.7 mandate keeps 0.7 behaviour while the switch is off |
| `src/lib/proposal-content.ts` | Shape/size validation for the encrypted `content` envelope and `note_encrypted`, and the legacy fingerprint `computeToolArgsContentHash` (sha256 over hap-core's JCS) — the Authority Server never reads plaintext here, only validates envelopes and hashes what a legacy caller still sends readable |
| `src/lib/receipts-store.ts` | `getWindowedConsumption` — rolling daily/weekly, **calendar** monthly; `getCumulativeStateByBound` — the dashboard's per-bound figures over the action types each bound governs |
| `src/lib/keys.ts` | Ed25519 signing key. From `SP_PRIVATE_KEY` or `SUVEREN_SIGNING_KEY_FILE`; in production nothing else is accepted (§6). Dev and tests may use an ephemeral key |
| `src/lib/active-workspace.ts` | An account is Personal or in one team. `getActiveWorkspace` — an account's active team if any, else Personal; `personalPausedError` — the PERSONAL_PAUSED refusal for a new mandate/proposal/ticket against the caller's OWN Personal group while they're active in a team; `summarizePersonalEnding` — what joining or creating a team would end, read-only (backs the join/create preview routes) |
| `src/lib/group-join-requests-store.ts` | `group_join_requests` — one pending row per user (PK `user_id`); entering an invite code creates a row here, not a `group_members` row — the admin's confirm/decline on the Members page is what actually joins or discards it |
| `src/lib/device-keys/chain-store.ts` | Device keys: the device list. `appendGenesis` (one-time enrolment code; sets `users.root_did`, and `users.did = root_did` with the old DID in `previous_did`), `appendDeviceEntry` (device-signed `add`/`remove`/`set` under a device session). Both run hap-core's `verifyChain` over stored entries plus the new one with the account row locked, then derive the `devices` rows. `appendEntry`  also stores root-signed entries (`reset`, `rotate-root`, `signer: "root"`) with an email-link session of the account instead of a device session (no email link → EMAIL_LINK_REQUIRED); a `reset` ends every old device's sessions in the same transaction. `appendGenesis` refuses a Connect-bound enrolment code whose genesis admits another key (ENROLMENT_KEY_MISMATCH). A phone (`approve-app`) is stored only with its passkey registration made at the app address (3.2 rule 2a): stored under a pairing id by the new phone and named by the admitter's `add` (`pairing_id`); otherwise PASSKEY_REQUIRED. A `genesis` on a phone is refused `409 PHONE_GENESIS_OFF` (constant `PHONE_GENESIS_ENABLED`); its verification code stays for later. The registration goes into `passkeys` in the same transaction, and a `set` may not give a phone another check key; `getChainByRootDid(did, since, viewerUserId)` also answers, read-only and marked `retired: true`, for a DID no account holds any more, but only to a member of a team whose stored list, hand-over or anchor names it (the chain as it was, from `device_chain_history`; migration `048_retained_admin_chains.sql` adds the lookup indexes); `retainChainOfDeletedUser` (in `users.ts` `deleteUser`'s transaction) copies such a chain there as `deleted:<userId>`; `purgeRetainedChains` (from `groups-store.ts` `deleteGroup`, which now also deletes the team's lists, anchors and leaves) removes it with the last team naming it; a genesis for a DID kept in history is `409 ROOT_DID_RETIRED` |
| `src/lib/device-keys/device-session.ts` | Device keys: device sign-in. `issueChallenge` (stored single-use nonce, 60 s), `signIn` (hap-core `verifySignin` + nonce consumed atomically → 1-hour bearer session, `sessions.kind = 'device'`; a phone  also sends `check`, its passkey's assertion over `objectHash(signin)`, verified with hap-core `verifyCheck` against the check key in the verified chain, and gets a 12-hour session with an idle clock that only writes refresh: past a limit a write is `401 SESSION_EXPIRED`), `resolveDeviceAuth` — the bearer path; `lib/auth.ts` `resolveAuth` calls it as its third path (flag on only) |
| `src/lib/device-keys/enrolment.ts` | `issueEnrolmentCode` — only for a dashboard session from an email link (`sessions.kind = 'email-link'`, set by `api/auth/welcome` and `api/auth/verify-email`), never for an account-key or gateway session |
| `src/lib/device-keys/device-notices.ts` | The seam for "the AS notifies every device" after a stored root-signed entry (`notifyDevicesOfRootSignedEntry`, called after commit). The production channel is `device-notice-channel.ts` |
| `src/lib/device-keys/device-notice-channel.ts` | `installDeviceNoticeChannel` — the production sink behind the device-notice seams: a push (kind only) to the person's phones; installed at module load by `chain-store.ts`, `recovery.ts`, `identity-reset.ts` |
| `src/lib/device-keys/device-event-mail.ts` | Emails about device-list changes: sent after commit, never blocking; switch-on only; rate-limited per account per process. Texts in `device-event-mail-texts.ts` (all DRAFT) |
| `src/lib/relative-redirect.ts` | `relativeRedirect` (route handlers: a relative `Location`, so a TLS-terminating proxy keeps https) and the middleware's absolute redirect (Next 14.2's middleware wrapper refuses a relative `Location`) |
| `src/lib/device-keys/connect.ts` | Connect, AS side. `authorizeConnect` (only a session of kind `connect-signin`, which only `connect-signin.ts` creates: the guard against login CSRF; CSRF token derived from the session, PKCE S256 challenge → 60 s authorisation code, redirect `http://127.0.0.1:<port>/<fixed path>` built from a port number only); `redeemConnectCode` (code + verifier + gateway public key → enrolment code bound to that key, and the account name/email). Routes `api/connect/authorize` (POST, 302; a refusal after the session, origin and CSRF checks is a 302 to the loopback with `error=<CODE>&state=`, built by `connectErrorRedirect`) and `api/connect/token` (POST). The pages are in `connect-page.ts` |
| `src/lib/device-keys/connect-signin.ts` | Email sign-in for Connect; the page contract is in its header comment. `startConnectSignin` (bind cookie, only its hash stored; link token + 6-digit code mailed; same answer for any address; never looks the address up), `inspectConnectLink` (read only: bound browser → sign in, other browser → shows the code), `completeConnectSignin` (link or code, only with the bind cookie, one use, 5 code tries counted before the comparison; an unknown address gets its account here; the only creator of `connect-signin` sessions, which live in their own cookie `hap-connect-session`; `validateSession` refuses the kind, so one is no dashboard session and replaces none; `CONNECT_SIGNUP_FOLLOWS_REGISTRATION_GATE` is true: an unknown address follows today's registration and waitlist rules (invite code, else the waitlist); the name of a new account is asked once after the click, `NAME_REQUIRED`), `claimConnectAuthorization` (authorize uses only the sign-in's stored port/state/challenge, once), `endConnectSignin` (logout), `connectSigninStatus` (a sign-in that proved the address and ended on the waiting list is over: stage `waitlisted` with `active` once the account exists, never `waiting` again). Per-address mail and code-try counters are a sliding 24 h log in SQL that fails closed (`connect_signin_events`); a new account and its workspace are made in the completion's transaction; the address is looked up case-insensitively (`getUserByEmailCaseInsensitive`); cookies are `__Host-` prefixed over HTTPS. Routes `api/connect/signin/{start,link,complete,status}` (same-origin JSON POST, 404 with the flag off). Table `connect_signins` (migrations `021_connect_signins.sql`, `022_connect_signin_hardening.sql`, `023_connect_signin_code_verified.sql`, `038_connect_signin_waitlisted.sql`) |
| `src/lib/device-keys/page-shell.ts` | The frame of the person-facing device-key pages (`/connect`, `/connect/signin`, `/recover`, `/recover/link`): `shell` (route-handler HTML, no-store, no Referer, never framed, `default-src 'none'`; the one inline script and the style sheet are pinned by SHA-256 in the CSP, no `unsafe-inline`), `escapeHtml` (re-exported from `src/lib/escape-html.ts`, which the email HTML uses too), `PAGE_CSS` (the suveren.ai tokens). |
| `src/lib/email/outgoing.ts` | Checks before any email transport (SMTP, Brevo, console) sends: `assertSafeOutgoing` refuses a recipient that is not one plain address (`isPlainEmailAddress`, the same rule the member route and Connect sign-in accept) and a name or subject with a line break or other control character. The SMTP provider (`smtp.ts`) passes From and To to nodemailer as `{ name, address }`, never as a header string; every value in the email HTML (`lib/email/index.ts`, `device-event-mail.ts`, `recovery.ts`) goes through `escapeHtml` |
| `src/lib/device-keys/connect-page.ts` | The Connect pages: `connectPage('connect' \| 'signin')` and `CONNECT_SCRIPT`, the one script that drives start, link, complete and status and ends in the plain `POST /api/connect/authorize` form. Every refusal code is mapped to plain words in `say`; values reach the page only as text (a test runs the script against a fake DOM whose HTML setters throw). Routes `/connect` and `/connect/signin` (the page the mailed link opens, token in the fragment). Without JavaScript: one clear message. |
| `src/lib/device-keys/recovery.ts` | The recovery hand-off, AS side; contract = the gateway's `device-recovery-contract.ts`. `lookupRecoveryChain` (request signed by the root key IN FORCE, aud + 300 s window + answered once; every failure the same `404 NO_CHAIN`), `stageHandoff` (dry-run of `appendEntry`'s verification, port and state hash fixed now, one open handoff per account, mails the account a single-use link, tells every device), `consumeLink` (the mailed link mints the `hap-recovery` session of THAT handoff; no other session authorises), `authorizeHandoff` (claim once, then `appendEntry(entry, { emailLink })`, 302 to the loopback), `redeemHandoff` (one-time code + PKCE). Routes `api/devices/recovery/{chain,handoffs,link,authorize,redeem}`, pages `/recover` and `/recover/link` (route handlers, static HTML via `recovery-page.ts` and `page-shell.ts`, no script, work without JavaScript). Table `recovery_handoffs`, `recovery_lookup_seen` (migration 024) |
| `src/lib/device-keys/flag.ts` | `deviceKeysEnabled` — every device-key route answers 404 unless `SUVEREN_DEVICE_KEYS=on`, so merging does not let the live account create a chain before switch day  |
| `src/lib/auth.ts` | `resolveAuth`: session cookie, then `X-API-Key`, then — only with `SUVEREN_DEVICE_KEYS=on` — a device session by `Authorization: Bearer` (`authMode: 'device'`, `deviceKeyId`, `deviceKind`). `requireAdmin` (and `admin/profiles`, which checks for itself) refuses a device session. `requireAuth` refuses a phone session (`approve-app`) everywhere except proposal reads and approve/reject/resolve/withdraw (`approveAppMayCall`, default deny; `DEVICE_KIND_NOT_ALLOWED`, shown as 403 by the proposal and ticket routes via `authErrorResponse`, a plain 401 elsewhere). With the flag off nothing changes. |
| `src/lib/device-keys/decisions.ts` | Device keys: decisions. `verifyDeviceDecisionFor` checks `device_decision: { decision, sig }` with hap-core `verifyDecision` against the approver's verified chain (proposal id, mandate id, action, action type, fingerprint; kind equals the route's; signing key equals the session's key; nonce once per person). `withDeviceDecision` stores `proposal_decisions` in the same database transaction as the state change (the CAS functions in `proposal-store.ts` take the transaction); a change that loses its race rolls the decision back. `withDeviceDecisions` adds `deviceDecisions` to a device session's reads only. A device session must send the decision (`DEVICE_DECISION_REQUIRED`); so must a cookie or API-key caller on an account that has a device chain (`users.root_did`); a legacy caller on an account without a chain may omit it |
| `src/lib/device-keys/approval-spends.ts` | Approval from any own device. `committedFor` (the person's committed proposals by content hash, with the stored commit decision as stored and the spend state), `claimSpend` (atomic insert-or-take-over-lapsed; 10-minute claim; second claim `SPEND_CLAIMED`/`SPEND_DONE`), `finishSpend` ("done": only the claiming computer, only after a `mandate_issuances` row of the person for the named mandate), `releaseSpend` (only the claiming computer, never after done or after issue). Only the authorization owner (a creator who is not the owner gets 404); claim needs mandate_id and a live mandate, done must name it. The AS stores and carries decisions, never vouches. Table `approval_spends` (migration `027_approval_spends.sql`) |
| `src/app/api/proposals/committed/route.ts` | `GET /api/proposals/committed?content_hash=&tool=` (gateway device session; flag off 404). Also `proposals/[id]/decisions` (`GET`, device session, same visibility as `GET /api/proposals/:id`), `proposals/[id]/spend` (`POST`, `phase` claim or done) and `proposals/[id]/release` (`POST`) |
| `src/lib/device-keys/mandate-grants.ts` | Device keys: mandate grants. `storeGrant` verifies `{ grant, sig, check }` with hap-core `verifyGrant` against the session account's chain (signature, check by a granting device over this grant, named head, every member); versions (`grant` is 1, `change` the next, `revoke` the current and final); nonce once per person; a `revoke` ends the authorization and deletes the body in the same transaction. `grantFieldsOf` derives the members a grant must carry from hap-core's owner-signature projection plus `authorization_id`, `group_id`, `chain_dids`. `requireValidGrant` / `guardMandateGrant` re-verify the stored grant against the chain as it is now: used by `api/as/mandate` (issue under the id the grant names), `api/as/ticket` and `api/proposals` (`MANDATE_GRANT_REQUIRED`). A mandate stands on the grant of the version ISSUED (`mandate_issuances`, `recordIssuance`), so a stored `change` waits until it is issued; a change of bounds, scope, intent gate or mode names a new `authorization_id` + `replaces`, and issuing it ends the old authorization. Bites for every account with `users.root_did` or an applied identity reset, flag on or off (`accountHasChain`) |
| `src/lib/device-keys/proposal-wraps.ts` | Proposal content encrypted to every device. Shape checks for `content.device_keys` (one `{ ct, enc }` wrap per key id) and `content.context` (one opaque base64url ciphertext); at submission every key id must be an active device of a reader (`PROPOSAL_APPROVERS_INVALID`); `addProposalWraps` (re-wrap: only for another active device of the caller's own person, `WRAP_NOT_YOURS` otherwise; only a device that holds a wrap itself; a stored wrap is never replaced). Served to a device session through `withDeviceDecisions` (own wrap only); cookie and API-key callers get today's body. Columns `proposals.content_device_keys` and `content_context` (migration `029_proposal_device_wraps.sql`) |
| `src/app/api/proposals/[id]/wraps/route.ts` | `POST /api/proposals/:id/wraps` (device session of a reader; flag off 404) |
| `src/lib/device-keys/mandate-bodies.ts` | Sealed mandate bodies: ciphertext and one wrap per active device, nothing else; prepared for 7 days, then until the signed expiry; deleted on revoke, on a newer version and at expiry; re-wrap for a later device, never replacing a wrap. Table `mandate_bodies` |
| `src/lib/device-keys/mandate-receipts.ts` | Gateway receipts of a grant: verified with hap-core `verifyReceipt`, stored once per (mandate, version, gateway), served to devices that may see the mandate. Table `mandate_receipts` |
| `src/lib/device-keys/device-route.ts` | `requireDeviceCaller`: a device session of an allowed kind for the mandate-grant routes, nothing else |
| `src/lib/device-keys/passkey-registration.ts` | A phone's WebAuthn registration, verified. `parseRegistration` (structure, `clientDataJSON` type/origin/not cross-origin, relying party hash, flags UP+UV+AT, credential id and key; a phone's check key ES256 P-256 on the curve only, a dashboard or administrator sign-in passkey also RS256 or EdDSA; CBOR and keys in `passkey-keys.ts` on Node crypto: no WebAuthn library is a dependency), `matchRegistration` (challenge = `sha256("suveren-passkey-register-v1" 0x00 key_id)`, and the entry's `device.check` names this credential and key), `registrationChallenge`. Attestation "none": the registration does not prove possession of the key (the first sign-in check does) and the origin is a client-written field, so this guards against a look-alike page, not a program. "Phone" is not a security class: `kind` is the entry's claim, synced passkeys are accepted, `sign_count` is not checked, the origin is not checked at sign-in; nothing may rely on it for a phone-only rule  |
| `src/lib/device-keys/passkey-keys.ts` | Passkey keys and signatures on Node crypto. `coseToKey` (a COSE_Key read strictly: ES256 P-256 on the curve, RS256 with a 2048 to 4096-bit modulus, EdDSA Ed25519), `verifySignInAssertion` (a sign-in passkey's assertion: relying party, UP+UV, `webauthn.get`, challenge, signature), `readCbor` (definite lengths, depth-limited). `CHECK_KEY_ALGS` = ES256 only: a device's check key signs protocol objects and hap-core `verifyCheck` reads ES256 only. `SIGN_IN_ALGS` = ES256, RS256, EdDSA for dashboard and administrator sign-in passkeys (Windows Hello often makes RS256 keys); `signInPubKeyCredParams` is what the creation options offer, in that order |
| `src/lib/device-keys/app-origin.ts` | `appAddress` / `parseAppOrigin`: the phone app's address from `SUVEREN_APP_ORIGIN` (bare https origin; http for localhost only; unset = no phone is admitted, `503 APP_ORIGIN_NOT_CONFIGURED`). Its host is the passkey's relying-party id; its origin is the only one that may send `Authorization` across sites (`src/middleware.ts` answers its preflight; `next.config.mjs` no longer lists the header for every origin) |
| `src/lib/device-keys/pairing.ts` | The pairing mailbox (migration `030_phone_pairing.sql`: `pairing_mailboxes`, `passkeys`, `sessions.last_use_at`). `createMailbox` (a granting device's session; 10 minutes; 5 open per person; pairing ids are 16 canonical bytes, checked before any rate-limit key; bodies are capped before parsing; NUL in a body is a 400), `readMailbox` (the id is the capability; messages and the owner's chain), `postMessage` (each kind once, first wins, 5 x 8 KB; the server cannot check a MAC), `storePairingPasskey` (a joining phone's registration under the pairing id, for the admitter's `add`). Routes `api/devices/pairings`, `…/[id]`, `…/[id]/messages`, `…/[id]/passkey`; a phone session may call exactly these (`approveAppMayCall`) |
| `src/lib/device-keys/push.ts` | Notifications to phones (migration `033_push_notifications.sql`: `push_subscriptions`, `push_sends`, `push_held`). `notifyWaitingProposal` (called by `api/proposals` POST after the proposal is stored, only when it carries device wraps; never throws): one notification to every active phone that holds a wrap, payload `{ ids }` encrypted to the phone, limits per person: `PUSH_HOURLY_CAP` 50 an hour, every waiting proposal notifies at once, nothing is held for grouping (the phone groups them); over the cap nothing is sent or held. `flushHeldNotifications` (only `api/push/flush`, by hand: POST with `SUVEREN_PUSH_FLUSH_SECRET`, or GET with `CRON_SECRET`; no cron calls it; a submission never sends other people's held notifications; skips people at the cap). A send to nobody that failed in a retryable way (5xx, 429, network, timeout) is tried once more after ~1.5 s, then not counted and its ids are held again and go out with the person's next notification; device notices (`notifyDeviceNotice`) have their own cap of 20 an hour (`push_sends` rows with count 0), separate from the proposal cap; each phone is sent only the ids it holds a wrap of. `storeSubscription` / `deleteSubscription` (`api/devices/me/push` PUT/DELETE, phone session only; `isAllowedEndpoint`: known push services over HTTPS, plus exact `SUVEREN_PUSH_EXTRA_ORIGINS` for a test endpoint). A subscription is deleted with its device (`chain-store.ts` `deriveDevices`, `identity-reset.ts`), with the account (`users.ts` `deleteUser`) and on a 404/410 from the push service. `api/push/key` serves the VAPID public key |
| `src/lib/device-keys/web-push.ts` | Web Push on Node crypto, no library: `encryptPayload` (RFC 8291, `aes128gcm` of RFC 8188, one record; appendix A vector in `web-push.test.ts`), `decryptPayload` (the receiving side, for tests), `vapidKeys` (from `SUVEREN_VAPID_PRIVATE_KEY`, a P-256 scalar; unset = push off), `vapidAuthorization` (RFC 8292 ES256 JWT), `buildPushRequest` |
| `src/lib/device-keys/change-confirmations.ts` | A computer's change to a connector login confirmed on the person's phone (migration `034_change_confirmations.sql`: `change_confirmations`). The AS only carries: `postRequest` (a gateway session; the envelope must name and be signed by that gateway; wraps only for the person's active phones; 15 minutes; 5 open per person; request ids are 16 canonical bytes), `listForPhone` / `readOne` (a phone its own wrap only; the sending gateway the status and the answer), `postAnswer` (a phone's signed `suveren-change-confirmation`; its check required for an allow; names this request, gateway, phone and identity; first answer wins), `withdraw` (the sending gateway). The gateway verifies the answer again against its own chain. Routes `api/devices/confirmations`, `…/[id]`, `…/[id]/answer`; the phone's are on `approveAppMayCall` |
| `src/lib/device-keys/team-trust.ts` | Teams: who is a colleague (migration `028_team_trust.sql`: `team_member_lists`, `team_anchors`, `team_leaves`, `group_join_requests.member_did/member_name`). Stores and carries hap-core's signed member list, member anchor and leave; verifies them with hap-core, never vouches (gateways verify again). `storeMembersList` (admin posts version head + 1 that adds people: `409 LIST_HEAD_MOVED`; every added DID needs an anchor naming this admin and team and a pending request naming the same root DID; list, membership and `confirmed_root_did` in one transaction), `storeRemovalList`, `storeHandoverList` (change of admin, two signatures, with `groups.created_by`), `storeAnchor` (`409 ANCHOR_HEAD_MOVED`), `storeLeave` (membership ends at once), `listsFrom` / `leavesFrom` (read from the caller's pin), `checkJoinStage` (`TEAM_STAGE_MISMATCH`). A person who leaves or is removed no longer counts: `member-side-effects.ts` (`settleApprovalsOfDeparted`) withdraws their approval from the group's still pending proposals and takes them off its possible approvers (`pending_approvers`), closes a pending proposal that can no longer reach its count (`APPROVAL_IMPOSSIBLE`), and closes an approved proposal without a ticket whose count rested on their approval (`APPROVAL_REQUIRED`, the same sentence as the ticket route), so a person added back does not count again; the ticket counts only approvers who are still members (`deciderLeftGroup`). The dashboard offers no Disable / Reactivate for a person the list names (`LIST_REQUIRED`: the admin's gateway signs the removal). One anchor admits once (`team_anchors.admitted_in_version`); anchors, lists and leaves are written under the team lock; `leavesFrom` pages leaves (`leaves_truncated`); a requester reads admin and head only. |
| `src/app/api/teams/[id]/{trust,anchor,anchors/[userId],members,members/remove,leave}/route.ts` | The team-trust routes (device session; flag off: 404). `GET trust?from=` (admin DID, head, contiguous lists from `from`, leaves), `POST/GET anchor`, `GET anchors/:userId` (admin reads a requester's anchor), `POST members`, `POST members/remove`, `POST leave`. `groups/join` copies root DID and name onto the request; `groups/:id/requests/:userId` answers `LIST_REQUIRED` and `groups/:id/admin-transfer` needs the two-signature list once a team has a list |
| `src/lib/device-keys/team-changes.ts` | Teams: changes to the member list (migration `031_team_handover.sql`: `team_handover_proposals`; `team_anchors` lines are per root DID: a new identity starts a new line, version 1). `proposeHandover` / `submitHandoverList` / `completeHandover` / `withdrawHandover` (hand-over in three steps, since the list names a device of each admin: she names hers, he builds and signs the list, she adds her signature; hap-core verifies both; stored with `groups.created_by` by `storeHandoverList`), (a take-over by a member when the admin took a new identity is not built), `storeReplacementList` (a member's new identity is a new join: the list replaces the old DID by the new one; needs a new anchor), `storeResignList` (same members again by a device that stays, once the head list's signer device is gone), `teamOffers` (what the admin's gateway offers to sign: remove, replace, re-sign; computed, never stored), `teamUnlisted` (admin only: the active members the head list does not name yet, so an existing team can move onto the list; computed, never stored). `confirm-identity` answers `USE_MEMBER_LIST` for a team with a list. |
| `src/app/api/teams/[id]/{members/replace,members/resign,handover,handover/list,handover/sign,offers,unlisted}/route.ts` | The member-list change routes (device session; flag off: 404): `POST members/replace`, `POST members/resign`, `POST/GET/DELETE handover`, `POST handover/list`, `POST handover/sign`, `GET offers`, `GET unlisted` |
| `src/lib/housekeeping.ts` | Deletions the privacy page promises for data with no other owner (migration `040_privacy_retention.sql`). `deleteExpiredRateLimitBuckets` (the rate-limit key is the caller's IP; deleted once the window plus one window is over), `deleteExpiredRegistrations` (expired `pending_registrations` and `resend_cooldowns`; `waitlist_entries` rejected for `REJECTED_KEEP_DAYS` = 90 days, counted from `rejected_at`, or undecided for `UNDECIDED_KEEP_DAYS` = 365; approved ones stay), `maybeSweepExpired` (lazy, once a minute per process, from `rateLimit` and `POST /api/auth/register`; no scheduler). Independent of `SUVEREN_DEVICE_KEYS` |
| `src/lib/device-keys/proposal-retention.ts` | Retention of proposal content (switch on only; migration `032_retention_dashboard_passkeys.sql`: `proposals.content_deleted_at`). `deleteEndedContent` (ciphertext, content keys, device wraps and card context of an ended proposal: executed, refused, rejected, withdrawn, expired; called by `proposal-store.ts` in the same transaction as each terminal CAS), `deleteAllPastBackstop` (after `SUVEREN_RETENTION_BACKSTOP_DAYS`, default 30: ALL content, notes included, of every proposal that is not waiting, `committed` ones too; a change-needed note is read by the submitting gateway after the rejection, so only the backstop removes it), `deleteOldPasskeyRequests` (approved dashboard passkey requests after 30 days), `applyProposalRetention` / `maybeApplyProposalRetention` (lazy sweep from `GET /api/proposals` and `GET /api/proposals/:id`, once a minute per process, one awaited step of at most `RETENTION_BATCH` rows each, `for update skip locked`, partial indexes `proposals_retention_due` / `proposals_retention_backstop`; there is no scheduler). Also called from identity-reset's rejection SQL and from `updateProposal`, which never writes the encrypted content back. Keeps the row, decision, fingerprint, ticket (`api/tickets/export` then shows `content: null`, same shape); never touches legacy plaintext (PE8) |
| `src/lib/device-keys/dashboard-passkeys.ts` | Dashboard sign-in by passkey (switch on only; migration 032: `passkey_registrations`, `passkey_login_challenges`, a unique dashboard credential id). `startRegistration` (a `browser` session of a chain account), `submitCredential` (the browser's registration, verified by `passkey-registration.ts` `parseRegistration` against `SUVEREN_DASHBOARD_ORIGIN`, challenge = the request's), `approveRegistration` (`suveren-passkey-register`, signed by the session's device, active and granting at the named head, with its check over the object hash; then `passkeys` kind 'dashboard'), `loginOptions` / `login` (single-use challenge, 30 per caller address a minute; the account from the assertion's user handle, then the credential; origin checked here, assertion by `passkey-keys.ts` `verifySignInAssertion` (ES256, RS256 or EdDSA); valid only while the approving device is active; the passkey row is deleted with the device's `remove` and with a new root DID, in the same transaction). Routes `api/passkeys/register/{options,credential}`, `api/passkeys/register`, `api/passkeys/login/options`, `api/passkeys/login`; screens `app/dashboard/passkeys`, `app/login/PasskeySignIn.tsx` (texts DRAFT in `passkey-texts.ts`). `lib/auth.ts` `refuseEmailLinkWrite` (from `requireAuth`, `POST /api/profiles`, `/api/auth/generate-key`) refuses every write from an email-link session of a chain account (`EMAIL_LINK_READ_ONLY`); routes answer it with `authErrorOr401` (403 for it, 401 as before for everything else) |
| `src/app/api/mandates/[id]/grants/route.ts` | `POST`/`GET /api/mandates/:id/grants` (device session). Also `[id]/receipts`, `[id]/body`, and `api/mandates/prepared/route.ts` (`POST`/`GET`) |
| `Dockerfile`, `start.js`, `app-server.js` (in `apps/as`) | Self-hosted image only; Vercel uses none of them. A build stage fetches the PUBLIC gateway source at `GATEWAY_REF` and fails unless it is commit `GATEWAY_SHA`, installs with `pnpm --frozen-lockfile` and builds `apps/approve` only; its `dist` is copied to `/app/approve-dist`. `start.js` (the CMD) starts `createAppServer` from `app-server.js` (no dependencies; GET/HEAD only, no path outside the app directory, SPA fallback, `index.html`/`sw.js` no-cache, `/assets` immutable, the live CSP of app.suveren.ai with `connect-src` = the AS origin, HSTS, writes `SUVEREN_PUBLIC_URL` into `<meta name="suveren-as-url">` at start) on `SUVEREN_APP_PORT` (default 3001) only while `SUVEREN_APP_ORIGIN` is set, then requires Next's `server.js`; either server dying ends the process non-zero. `/api/health` adds `approve_app` `{ref, sha}` (from the image's `SUVEREN_APPROVE_APP_REF/SHA`); hosted has no such key. With `SUVEREN_PUBLIC_URL` set, `middleware.ts` also sets `Cache-Control: no-store` on `/api/` answers (Vary: Origin does not survive in Next 14) |
| `start.js`, `src/selfhost/boot.ts`, `src/selfhost/scheduler.ts`, `scripts/build-runtime.mjs` (in `apps/as`) | The start-up runtime, for every server `start.js` starts (the image), whatever its settings; Vercel never runs `start.js`. `scripts/build-runtime.mjs` (esbuild; `npm run build:runtime`, run by the Dockerfile builder stage) bundles `src/selfhost/boot.ts` and `src/selfhost/cli-main.ts` into plain node files under `dist-runtime/` (git-ignored), because the image has no tsx. Before any server listens, `start.js` calls `migrateAtStart` (`validateConfig`, then the schema guard, then the company-mode fail-safe `assertCompanyModeMatchesData`, then `applyMigrationsListed` from `db.ts` (`applyMigrations` is the same thing without a return value, which db tests pin); it logs `[suveren] applied N migrations:...` or `database is current`); a failure ends the process with exit 1 and one line. After the servers listen it calls `startScheduler`: `SCHEDULER_JOBS` run once a minute (first run 10 s after start), calling the functions directly: `housekeeping` (`deleteExpiredRateLimitBuckets`, `deleteExpiredRegistrations`), `proposal-retention` (`applyProposalRetention`), `push-flush` (`flushHeldNotifications`) and `live-events-prune` (only with live events on). Hosted has no cron (`vercel.json` has none; `api/push/flush` is a manual secret route), so every job there is lazy. Each run takes a per-job transaction-scoped Postgres advisory lock on its own connection (`withJobLock`; a second instance skips the run) and logs a run only when it changed something (`[scheduler] <job> ok in N ms:...`) or failed, plus one `[scheduler] <job> alive: N runs, nothing to do` heartbeat per job per hour (a skipped run is counted, not logged); a `SchedulerJob.run` returns `{ summary, changed }` |
| `src/lib/secret-files.ts` | Self-hosted only. `applySecretFiles` reads `SUVEREN_DB_URL_FILE` and `SMTP_URL_FILE` (Docker/Compose secrets) into `SUVEREN_DB_URL` / `SMTP_URL` before anything reads the environment (called by `migrateAtStart` and `runCli`); naming both the value and the file is an error. |
| `src/lib/schema-guard.ts` | Self-hosted only. `readSchemaState` compares `schema_migrations` with the migration files this image ships (`expectedMigrationFiles` in `db.ts`): `unknown` (recorded, not shipped: an older image on a newer schema; `assertNoUnknownMigrations` throws the one-line `Refusing to start:...` message that `start.js` and the CLI print) and `pending`. `/api/health` adds `migrations: {applied, expected}` and turns 503 when they differ, only where `start.js` applied the migrations (`migrateAtStart` sets `SUVEREN_MIGRATED_AT_START`); Vercel keeps exactly its old JSON (pinned by `health-migrations.test.ts`) |
| `src/selfhost/cli.ts` (`cli-main.ts` is the entry) | `docker exec <container> suveren-as <command>` (the Dockerfile writes `/usr/local/bin/suveren-as`, which runs `dist-runtime/cli.js`). Commands: `migrate`, `create-admin --email <e> [--name <n>]` (reuses `createAdmin` from `scripts/create-admin.ts`; admin rights stay in `ADMIN_USER_IDS`, so it prints the exact value to set), `key-fingerprint` (`signingKeyFingerprint`: SHA-256 of the raw signing public key, the gateway's pairing format), `generate-signing-key <path>` / `generate-vapid-key <path>` (`writeNewSecretFile`: mode 0400, never overwrites), `push-check` (`checkPush`: a POST with no body to the three push services through `pushFetch`, so the company proxy applies; any HTTP answer is reachable), and `backup` / `restore`, which only print why they are not here (no `pg_dump` in the image: the dump tool must match the database server, so it runs in the database's own container) |
| `deploy/compose/` | The Docker Compose install kit for the self-hosted image (not used by Vercel): `compose.yaml` (as, Caddy proxy, bundled Postgres + backup; internal networks, secrets as files) with option files (`compose.push.yaml`, `compose.external-db.yaml`, `compose.db-ca.yaml` (the company CA for your own Postgres, `secrets/db_ca.pem`), `compose.smtp.yaml`, `compose.acme-dns.yaml`, `compose.byo-cert.yaml`; push, your own Postgres and SMTP each give `as` the `egress` network), `caddy/` (two hostnames, TLS from company certificate files or ACME DNS-01), `backup/backup.sh` (nightly pg_dump, 14 days), `install.sh` (asks, writes `.env`, generates the signing and push keys with the image's own node, starts, waits for health, creates the first administrator once with `suveren-as create-admin`: the API key goes to `secrets/admin_api_key` (0400), the id to `ADMIN_USER_IDS` in `.env`, then `as` is recreated), `README.md` (DRAFT IT guide). The image's own entry point runs: the database URL and the SMTP URL are secret files (`SUVEREN_DB_URL_FILE`, `SMTP_URL_FILE`). Sets `SUVEREN_TRUSTED_PROXY=1`. Checked against real servers by `scripts/selfhost-kit-check.sh` (the default install) and `scripts/selfhost-kit-variants.sh` (external-db, smtp, push, backup-restore, rerun, acme-dns-config), CI jobs `selfhost-kit`, `selfhost-kit-variant`, `selfhost-kit-rootless`. Released per version tag `vX.Y.Z` by `.github/workflows/release.yml`: the image to ghcr.io (amd64 + arm64, cosign-signed, SBOM and provenance) and this folder as `suveren-as-compose-X.Y.Z.tar.gz` + `SHA256SUMS` on the GitHub release, packaged by `scripts/release-kit.sh` (adds `image.ref`, the image by version and digest). |

---

## 3. The flows

### 3.1 Consequential action (the invariant, in code order)

All in `tool-proxy.ts` → `createGatedToolHandler`, in this order:

1. `selectAuthorization` — pick the governing grant (most-specific-wins)
2. `state.gatekeeper.verifyExecution` — local check via hap-core
3. If review mode → `spClient.submitProposal`, **return without executing**
4. `spClient.postReceipt` — the Authority Server enforces cumulative limits and signs
5. If the AS answers `approval_required` → `submitProposal`, **return without executing**
6. `executionLog.record`
7. `appendVerificationFooter` (Category-A profiles)
8. `integrationManager.callTool` ← **execution, last**

> The invariant is visible in the ordering: the downstream tool is called only
> after a receipt exists. Any change that moves step 8 earlier breaks HAP.

### 3.2 Read (no receipt — different rules)

Also in `createGatedToolHandler`, the `category === 'read'` branch. Reads are
enforced **locally only**, because nothing consequential happens:

1. Governance declared? Else deny (`ungoverned`)
2. Static gate satisfied? Else deny (`read_gate`)
3. Age window set? Else deny (`unset_age`) — an unbounded window is not a default
4. Resource in scope? Else deny (`resource`)
5. Requested age beyond the window? Deny (`age_window`) — **before** fetching
6. Query safely composable? Else deny (`query_unsafe`)
7. Fetch, then post-fetch checks: excluded containers (`spam`), item age (`age`)

Every denial goes through `denyRead`, which records to the denial log.

### 3.3 Authority ceremony

`suveren-authority-server/apps/as/src/app/api/as/mandate/route.ts` (v0.7; moved from
`.../attest/route.ts`), in order: field validation
(**plaintext `bounds` required** — the AS computes the hash and refuses a
caller-supplied one that disagrees) → per-ceremony identity (`authz_<uuid>`) →
commitment mode → E2EE intent (all-or-nothing, disclosure hash recomputed) →
profile resolution → required gates closed → group membership → **team approver
gate** → domain → bounds hash → cap enforcement (hard ceiling 422, or above-cap
escalation) → TTL → subject validation → **identity gate** → sign → atomic NX
store.

> **Never sign before the identity gate.** The route is written so a rejected
> ceremony is never signed.

> **Name disclosure = request flag OR the owner's standing choice.** "Subject
> validation" stamps the verified name when the request sends
> `disclose_identity: true` *or* `users.disclose_identity_always` is set (owner
> sets it via `/api/users/me/identity-disclosure`). A request cannot opt out of
> the standing choice — paths that never ask (the gateway's AI-proposed
> mandates) still carry the name.

> **Membership is not authority to grant.** In a non-personal group the caller
> must be a GRANTOR for that profile (`profile-config-store` → `isGrantor`,
> see the note on grantors and approvers below; the wire code stays
> `OWNER_NOT_APPROVER`, pinned by the published v0.7 conformance vectors). A
> profile whose grantor set is empty (and not `'all'`) is not available to
> the group at all. Personal groups skip the gate.
>
> **The gate is retroactive on existing data.** Teams that predate it have no
> `group-profile-config:*` row, so deploying it refuses every team ceremony
> until one exists. `suveren-authority-server/apps/as/scripts/migrate-team-approvers.ts` reports every
> (group, profile) pair that has grants and backfills `approvers` with the
> group admin only — run its dry run, then `--apply`, **before** the deploy.

> **Grantors and approvers (direction: content/0.7/review.md "Group roles: who
> may grant, who approves above the cap" and "A group can cap reads and
> capability switches"): `group_profile_configs` splits one role into two.**
> `profile-config-store.ts`'s `ProfileConfig` now carries `grantors` (who may
> sign — `'all'` or a userId list, falling back to `approvers` when absent:
> `effectiveGrantors`, never a frozen snapshot — see that function's doc
> comment on why a snapshot would go stale), `approvers` (who may clear an
> above-cap proposal, unchanged), and `approvals` (how many distinct
> approvers are needed, default 1 — `effectiveApprovals`). Each cap in
> `caps` is now `{ value, kind: 'hard' | 'approval' }`, not a bare number;
> `effectiveCapKind` OVERRIDES the stored `kind` to `'hard'` whenever the
> config has no approvers at all, the field is `enforcedBy: "gatekeeper"`
> (a read limit — reads carry no ticket, nothing could ever clear an
> approval one read at a time), or the field is an `enum` boundType (a
> capability switch, checked only at signing, never promoted to a
> per-call approval). `enumExceedsCap` compares an enum cap by the
> `values` array's order — but see its doc comment for a real, unresolved
> discrepancy: review.md's text says `values` is ordered most-restrictive
> first, while every shipped profile checked (`read_access`,
> `export_access`, `delete_access`, `archive_access`, `rollback_allowed`)
> orders it permissive-first; this function follows the DATA, not the
> prose.
>
> Mandate-signing (this route): `checkCaps` + `findOmittedHardCapField` run
> right after the grantor gate. A hard violation refuses signing
> (422 `cap_exceeded`); an omitted `enforcedBy: "gatekeeper"` capped field
> also refuses (the honest option — never silently filled); an
> approval-kind violation on an `automatic`-requested mandate PROMOTES it to
> a signed `commitment_mode: "review_above_cap"`, reusing hap-core's
> EXISTING `above_cap_caps`/`above_cap_approvers` fields (no hap-core change
> in this phase — see the module's own header comment). `'review'` requests
> are left alone (every call already goes to proposal).
>
> Ticket time (`api/as/ticket/route.ts`): the review_above_cap cap check now
> dispatches through `checkBound` itself against the cap value, covering
> `cumulative_sum`/`cumulative_count` as well as `per_transaction` — it used
> to check `per_transaction` only, so a cumulative team cap ("emails per
> day", the decision's own leading example) never actually triggered
> `APPROVAL_REQUIRED` before this. Both above-cap sites now also call
> `refuseIfApprovalImpossible`: if the configured approvers minus the
> proposer (`record.createdBy`) cannot reach the required `approvals` count,
> the ticket is refused hard (`APPROVAL_IMPOSSIBLE`) rather than creating a
> proposal nobody eligible could ever clear — but ONLY when
> `approvalsRequiredForTeam` reports `governed: true` (an actual
> `group_profile_configs` row exists). A personal workspace, or an
> owner-chosen `review_above_cap` where the owner names themself as their
> own sole `above_cap_approvers` entry — a pre-existing, separate mechanism
> this phase does not touch — is `governed: false` and keeps working exactly
> as before; `content/0.7/vectors/required-refusals.json`'s "above-cap" row
> pins that case.
>
> Approval (`proposal-store.ts`'s `casApprove`, `api/proposals/[id]/
> approve/route.ts`): a proposal now commits once `requiredApprovals`
> DISTINCT approvers have signed — not once every `pendingApprovers` entry
> has (the earlier behaviour). The approve route refuses the proposer
> (`meta.createdBy`, the authorization's owner) with `APPROVER_IS_PROPOSER`
> — again gated on `teamGoverned`, for the same owner-chosen-mechanism
> reason above. Migration `012_team_cap_roles.sql`: `grantors` stays
> NULLABLE on purpose (null = "falls back to current approvers", computed
> fresh on every read); existing `caps` numbers backfill to
> `{ value, kind: 'approval' }` (the `effectiveCapKind` overrides, computed
> from the CURRENT profile schema rather than stored, are what actually
> make a read-limit/enum cap hard — not this migration).
>
> **Team settings are per exact profile version — but carry over at read time
> (Build C+B, 2026-10-10).** `group_profile_configs` is still keyed by the full
> versioned id, so a new version has no row of its own. The gate (and every
> other reader of a group's profile config) now calls
> `resolveProfileConfig(group_id, profile_id)`
> (`apps/as/src/lib/profile-config-inherit.ts`), which returns the exact row if
> one exists, else computes what it WOULD be by carrying the nearest older
> configured version forward — reusing `profile-config-copy.ts`'s own
> `pickCopySource`/`planCopy` — else a structured `gap` (`no_older_config` or
> `new_fields_need_values`, the latter naming the blocking field(s)) that the
> refusal below is built from. Nothing is persisted: an explicit row always
> wins because the carry-over is only computed when the exact lookup misses,
> and a departed approver or a removed field's cap drops out on every read
> because membership and the profile schema are read fresh each time — see
> that file's header for why read-time beat persisting a copy. The dashboard's
> Profiles tab shows "Settings carried over from X" for this case (still via
> Edit + Save, which is what turns it into an explicit row) and "Copy settings
> from version X" only when carry-over is NOT already covering it (blocked by
> a new field). The `PROFILE_NOT_ENABLED_FOR_GROUP` refusal
> (`profileNotEnabledError` in the mandate route) names the team to ask and,
> when relevant, the new fields an admin must set.

### 3.4 Review mode

Two entry points, both landing in `proposal-store`: the grant's commitment mode
is `review`, or the Authority Server answers `approval_required` (above cap).
Either way the tool is **not** executed and the human resolves the proposal.

> **The gateway learns the outcome by polling, scoped to the mandate owner.**
> `GET /api/proposals?status=committed` (every gateway, every 5s — ready to
> execute) and `?status=rejected` (a 7-day "what changed"
> feed so the gateway can tell its AI once) both go through
> `proposal-store.ts`'s `getCommittedProposals`/`getRejectedProposalsForCaller`,
> which join `authorizations` and keep only rows where the caller is the
> mandate's `created_by` (or, as a forward-compat OR, the proposal's own
> `created_by` — rarely set today; neither `submitProposal` call site in the
> gateway's `tool-proxy.ts` sends it). **Fixed 2026-10-11:**
> `getCommittedProposals` used to take no caller at all and return every
> user's committed proposals — toolArgs included — to anyone authenticated;
> every gateway polling every 5s made the exposure continuous. `created_by`
> on `authorizations` is "the mandate owner" in the same sense §3.3's
> `create_mandate` note uses it: whoever holds the mandate, which is also
> whoever's gateway actually executes a committed proposal riding on it.

> **Proposals are encrypted end to end: the
> Authority Server must not be able to read what an action contains.**
> `POST /api/proposals` accepts an encrypted `content` envelope (HPKE
> X25519-sealed per recipient, same construction as the existing intent
> encryption in `suveren-gateway/apps/control-plane/src/lib/e2e-crypto.ts`) in
> place of readable `tool_args`; `SUVEREN_PROPOSALS_REQUIRE_ENCRYPTED=1`
> refuses a plaintext create outright (`CONTENT_NOT_ENCRYPTED`). Every
> proposal — encrypted or legacy — carries a `contentHash` fingerprint
> (`lib/proposal-content.ts`'s `computeToolArgsContentHash`, sha256 over
> hap-core's JCS), and `POST /api/as/ticket`'s review-mode content match
> (`findProposalContentMismatch` in `app/api/as/ticket/route.ts`) now compares
> that fingerprint instead of deep-equaling `toolArgs` — the AS is never
> handed an encrypted proposal's plaintext, so it cannot compare it the old
> way. A mismatch answers `CONTENT_MISMATCH` with no content in the body,
> replacing the old `PROPOSAL_MISMATCH` branch that used to echo
> expected/actual `toolArgs` on a content mismatch. The same optional
> `content_hash` fingerprint check (`contentHashMismatch`) gates
> resolve/approve/reject, so a decision on stale or wrong content is refused
> (409) before any state change. A `change_needed` note may be
> `note_encrypted` (G5) instead of plaintext `note`, for the same reason.
> `scripts/pe8-strip-proposal-plaintext.ts` (not run by this change) is the
> later cleanup: once `SUVEREN_PROPOSALS_REQUIRE_ENCRYPTED=1` has been live
> for a while, it nulls the readable `tool_args`/`note` that terminal
> (executed/rejected) legacy rows still carry — `content_hash` is left
> intact, so such a row stays verifiable by fingerprint.

> **Fixed 2026-10-12: a bound refusal must never leave a proposal `executed`.**
> Live bug (demo gateway log): a ticket request riding an approved (committed)
> proposal that then exceeded a cumulative bound was refused — but the
> `committed → executed` CAS (`executeProposalAtomic` in
> `suveren-authority-server/apps/as/src/lib/proposal-store.ts`) used to run BEFORE the
> cumulative/bounds checks in `POST /api/as/ticket`, not after, so the
> proposal was left `executed` though no ticket was ever issued and nothing
> ran. `check-pending-commitments` then told the agent the action had
> already run. Fixed by moving the transition to AFTER the bounds loop,
> inside the SAME DB transaction as the checks (`withTransaction` in
> `app/api/as/ticket/route.ts`) — and by giving a proposal a genuine terminal
> state for this case: a new `status: 'refused'` (distinct from a human
> `rejected` decision) with a `refusal: { code, message, at }` field, written
> atomically by `refuseProposalAtomic` (same CAS shape as
> `executeProposalAtomic`, guarded by `WHERE status = 'committed'`). A refused
> proposal can never be executed or refused again — a later ticket request
> for it answers `409 PROPOSAL_REFUSED`; a new attempt needs a new proposal.
> `refused` is excluded from both `?status=committed` and `?status=rejected`
> (it is neither) but is returned by `GET /api/proposals/:id` and
> `?status=all`, same as any other terminal state. Cumulative counting: a
> refused ticket was, by construction, never stored as a receipt, so it never
> counts against the bound.

> **A decision can bind what
> was shown.** The gateway's approval card (the preview plus the request and
> history reads) is hashed locally (JSON → JCS → sha256) and the snapshot
> kept only on the gateway; the decision sent to the AS — approve
> (`POST /api/proposals/:id/approve`), reject (`.../reject`), or resolve
> commit/reject (`.../resolve`) — may carry that fingerprint as an optional
> `shown_hash` (`sha256:<64 hex>`, validated by `lib/proposal-content.ts`'s
> `validateShownHash`; malformed → `400 MALFORMED_SHOWN_HASH`).
>
> **One entry per DECISION, not per proposal.** A multi-party proposal
> (resolve's `pendingDomains`, or `review_above_cap`'s `pendingApprovers` —
> the mandate route sets BOTH on a `review_above_cap` grant, so one proposal
> can in principle go through both flows) can have several decisions before
> it reaches a terminal state, each read at a different time and able to
> show different history — a single column would let a later decider
> silently overwrite an earlier one's evidence. Migration
> `011_proposal_shown_hash.sql` adds the nullable `proposals.shown_hashes`
> jsonb map instead, keyed by `lib/proposal-store.ts`'s `shownHashKey(kind,
> id)` — `domain:<domain>` for the resolve flow (matching `committedBy`/
> `rejectedBy`'s own key), `approver:<userId>` for the above-cap approve/
> reject flow (matching `approvedBy`/`approverRejectedBy`'s own key); the
> prefix keeps the two id spaces from ever colliding in this one map. Each
> of the four CAS functions (`casApprove`/`casReject`/`casCommitDomain`/
> `casRejectDomain`) writes its own key via `shownHashesMerge`: omitted →
> the map is untouched (an older gateway, or a later decider who sends
> none); sent, but the key is ALREADY present → also untouched — first
> write wins, since a decision is final (the same reasoning the `refused`
> status and the content-hash mismatch check already rest on). The AS never
> reads or compares the content any entry's hash stands for — it only
> stores and returns the map, as `shownHashes` on `GET /api/proposals/:id`
> and in the `GET /api/tickets/export` bundle (both already return/
> serialize the full `Proposal` object, so no separate wiring was needed
> there). **Not** in the signed ticket payload — that is a hap-core change,
> left for a later hap-core change.

### 3.5 Workspace separation

Work-plan "Added 2026-10-11 — an account is Personal OR in one team". An
account is either Personal or a member of one team (singleton-team invariant,
`groups-store.ts`'s `getActiveTeamMembership`); joining or creating a team
MOVES it.

- **Join is a request, not membership.** `POST /api/groups/join` creates a
  row in `group_join_requests` (`group-join-requests-store.ts`), never a
  `group_members` row. The admin confirms or declines on
  `POST /api/groups/:id/requests/:userId` — confirm calls `groups-store.ts`'s
  `addMemberDirect` (membership) then `member-side-effects.ts`'s
  `applyMemberSideEffects` on the NEW member's own Personal group (decision
  3). The requester can withdraw (`DELETE /api/groups/join`) while pending.
- **`applyMemberSideEffects` now returns counts** (`{ mandatesRevoked,
  proposalsRejected }`) — `POST /api/groups` (create) and the confirm route
  both surface them as the API contract's `ended: { mandates, proposals }`.
  `lib/active-workspace.ts`'s `summarizePersonalEnding` computes the same
  scan read-only, backing `GET /api/groups/join/preview` and
  `GET /api/groups/create/preview` (shown BEFORE the person commits to
  joining/creating).
- **Personal paused.** While an account has an active team,
  `personalPausedError` refuses a NEW mandate (`POST /api/as/mandate`),
  proposal (`POST /api/proposals`), or ticket (`POST /api/as/ticket`) against
  its OWN Personal group, with `PERSONAL_PAUSED` naming the team. This is
  deliberately defence-in-depth: decision 3 already revokes/rejects a
  Personal workspace's live authority the moment its owner moves into a
  team, so in steady state there is nothing left to refuse here — the check
  exists for the window before that revocation lands (or a legacy mixed
  account the migration below has not reached yet).
- **A gateway only reaches the active workspace.** `GET
  /api/mandates/mine`, and `GET /api/proposals` (`?status=committed`,
  `?status=rejected`, `?domain=X`, `?approver=me`) additionally filter to
  `getActiveWorkspace(userId).group.id` — on top of, not instead of, their
  pre-existing per-caller ownership scoping (`docs/architecture.md` §3.4).
  Proven by a case decision 3 does NOT clean up on its own: a proposal
  already `committed` (not `pending`) before the move survives decision 3
  untouched and would otherwise still be listed. `?approver=me`
 (`getProposalsForApprover`) deliberately does NOT also require the caller
  to be a `group_members` row of the authorization's group — `pending_approvers`
  is an ad-hoc per-action approver list set directly on `POST /api/proposals`,
  not derived from group config, and does not assume group membership at all
 (`store-contract/listings.test.ts`'s "proposals for an approver" pins an
  approver with no membership in the mandate's group, by design); the
  active-workspace filter alone is what makes leaving/removal hide a team's
  entries, since `getActiveTeamMembership` already excludes a departed member.
- **A pending request does not outlive the account moving on.**
  `POST /api/groups` (create) deletes the caller's own pending request to
  join a DIFFERENT team — simpler than refusing team creation, since the
  creator's own more definitive action is left to win silently and no new
  error code is needed for what is a rare race. The confirm branch of
  `POST /api/groups/:id/requests/:userId` does the same when its
  defence-in-depth re-check finds the requester already active elsewhere: it
  deletes the stale request (not just refuses), so a request that can never
  be confirmed stops reappearing in the admin's queue.
- **Migration:** `scripts/ws5-end-mixed-personal.ts` — for every
  account already active in a team (from before Personal-pause existed),
  ends its Personal mandates/proposals via the same `applyMemberSideEffects`
  path. `--dry-run` (default) reports counts per account (userId only);
  `--apply` writes. Idempotent.
- **Server settings** (owner decision 2026-12-11). With nothing set the server
  is one company's server; suveren.ai is one installation that sets its values.
  `src/lib/settings.ts` reads every setting per call (no imports, so the Edge
  middleware reads it too): `multiCompanyNow` (`SUVEREN_MULTI_COMPANY` on/off,
  default off), `searchIndexingNow` (`SUVEREN_SEARCH_INDEXING`, default off =
  `X-Robots-Tag: noindex`), `productSiteNow` (`SUVEREN_PRODUCT_SITE`, default
  off: Suveren's own sales title and description, legal links, "Secured by
  Suveren", the share box's "Suveren.ai" and the texts that name suveren.ai),
  `trustedProxyNow` (`SUVEREN_TRUSTED_PROXY` none / N / `vercel`, required),
  `runtimePublicOrigin`. `src/lib/config.ts` turns them into `isMultiCompany` /
  `isOneCompany`, `searchIndexing`, `isProductSite`, `ISSUER_NAME`
  (`SUVEREN_ISSUER_NAME`, required), `VERIFIER_DID`, `ALLOW_REGISTRATION`
  (several companies only), `brevoSenderEmail` / `brevoSenderName`,
  `vapidSubject`, and checks them in `validateConfig`
  (`settingValueProblems`: a switch other than on/off is refused in every mode;
  production also needs an address, the issuer name, the proxy setting, a push
  contact when push is on, usable profile sources in remote mode and a Brevo
  sender). The address is `SITE_URL` in `src/shared/config.ts`:
  `SUVEREN_PUBLIC_URL` (run time; redirects and the API's browser origins
  follow it), else `NEXT_PUBLIC_SITE_URL` (fixed at build, Vercel), else a
  Vercel preview's own address. The profile source is `SUVEREN_PROFILE_SOURCE`
  (default bundled; remote reads only `HAP_PROFILE_SOURCES`, no GitHub default).
  The deprecated `SUVEREN_EDITION` is still read: `self-hosted` = the
  defaults, `master` = several companies plus `HOSTED_DEFAULTS` (the values
  suveren.ai ran with); a setting given by name wins; `validateConfig` logs it
  once. The fail-safe `src/lib/company-mode-guard.ts`
  (`assertCompanyModeMatchesData`, `CompanyModeMismatchError`): a one-company
  server on a database with a Personal workspace refuses to start, from
  `src/instrumentation.ts` `register()` (Vercel, `next start`, `next dev`) and
  from `migrateAtStart` (the image). On a Vercel build (`VERCEL=1`, which has the
  target environment's settings) `npm run build` first runs
  `scripts/check-settings-at-build.mjs`: it bundles `src/selfhost/settings-check.ts`
  (`checkSettingsAtBuild`: on `VERCEL_ENV=production` every production check
  (`productionConfigProblems` in `config.ts`, the database setting included), then
  the fail-safe against the database; on any other Vercel build (a preview, no
  database of its own) the same checks without the database setting and without
  the fail-safe, with one log line) and stops the build when one refuses, so the
  previous deployment keeps serving. Every other build skips it. The test suite runs with
  `SUVEREN_EDITION=master` unless a test chooses (`src/test/hosted-defaults.ts`);
  the twins compare suveren.ai's settings by name with the company defaults
  (`src/test/modes.ts`).
- **One company: accounts are team only** (owner decision 2026-12-10). With
  `SUVEREN_MULTI_COMPANY` off (the default) no Personal workspace is ever created.
  `src/lib/company-team.ts`: `provisionWorkspace` is what every account-making
  path calls (several companies: `createPersonalWorkspace`, unchanged; one company:
  `joinCompanyTeam`). The company team is the oldest non-personal group (no
  column, no migration); `joinCompanyTeam` creates it, named `ISSUER_NAME`,
  with the first account as its team admin, under a transaction advisory lock,
  and adds every later account as a member. `suveren-as create-admin` passes
  it to `createAdmin` (`scripts/create-admin.ts`) as `placeAccount`, and adds
  an existing account with no workspace (made by an older image) to the team
  without a new key. `POST /api/groups`, `POST /api/groups/:id/leave`,
  `POST /api/teams/:id/leave` and `DELETE /api/groups/:id` refuse with
  `TEAM_ONLY` there; the dashboard hides create/join/leave/invite/delete. No
  response shape a gateway reads changes; a gateway sees no `isPersonal` group.
- **Self-hosted: adding members and the one-time sign-in code** (owner decision
  2026-12-11). The admin's copied login link (`send-login`) opens a dashboard
  session only; Connect accepts only a `connect-signin` session, so without
  email no gateway could connect. `src/lib/member-signin-code.ts`:
  `issueMemberSigninCode` (6 digits, SHA-256 of `<account id>:<code>` stored,
  24 h, one open code per account, ends the address's wrong-try lock),
  `memberCodeMatches` (read by `completeConnectSignin` in
  `src/lib/device-keys/connect-signin.ts`, self-hosted only, in the same code
  field and under the same counters as the emailed code),
  `consumeMemberSigninCode` (in the session's transaction: one use),
  `revokeMemberSigninCode`, `openMemberSigninCodes`. `addTeamMember`
  (`src/lib/company-team.ts`) makes the account and its team row in one
  transaction, no API key. Routes `api/admin/members` and
  `api/admin/users/[userId]/signin-code` take only the administrator in person
  (`src/lib/admin-in-person.ts`, `requireAdminInPerson` in `src/lib/auth.ts`:
  a browser dashboard session; never the API key, a device or a gateway
  session); so does `send-login`, on both editions. Dashboard: `app/admin/users/MemberActions.tsx`. Command:
  `suveren-as create-user [--admin]` (`create-admin` = `--admin`). The Connect
  page wording for self-hosted is `connectScript` in
  `src/lib/device-keys/connect-page.ts` (suveren.ai gets `CONNECT_SCRIPT`
  unchanged). Texts: `src/lib/member-texts.ts`. Table `member_signin_codes`
  (migration `043_member_signin_codes.sql`).
- **Self-hosted without email: the administrator's code for a change made with
  the master code.** `src/lib/device-keys/recovery-admin-code.ts`:
  `recoveryByAdminCode` (one company AND a transport that reaches nobody, from
  the server's settings only) replaces the mailed link, nothing else. The stage
  makes no link; `waitingRecoveries` shows the administrator account, kind and
  time; `issueRecoveryCode` (8 digits, stored as an HMAC over the hand-off
  under a key derived from the signing key, ends with it, for the `entry_hash` the administrator saw); `redeemRecoveryCode` (five
  tries per hand-off, counted under the row lock) mints the same
  `hap-recovery` session as `consumeLink`. The root signature is checked as
  before. Routes `api/devices/recovery/code` and
  `api/admin/users/[userId]/recovery-code` (administrator in person), page
  `app/admin/users/WaitingRecoveries.tsx`, command `suveren-as recovery-code`
  (trusts whoever can run a command in the container). Made and used codes are
  in `server_admin_events`. Texts: `src/lib/device-keys/recovery-code-texts.ts`.
  Table `recovery_admin_codes` (migration `049_recovery_admin_codes.sql`).
- **Administrators** (owner decision 2026-12-11). `src/lib/server-admins.ts`:
  `isServerAdmin` is what every admin check calls (`requireAdmin` in
  `src/lib/auth.ts`, `requireBrowserAdmin` in
  `src/lib/device-keys/admin-session.ts`, the admin and dashboard layouts, the
  profiles route). Several companies: `ADMIN_USER_IDS` only, unchanged. One company:
  `ADMIN_USER_IDS` OR a `server_admins` row; the setting is the emergency route
  and cannot be taken away on the dashboard (`SET_ON_SERVER`).
  `grantServerAdmin` / `removeServerAdmin` run under one advisory lock and log
  to `server_admin_events` (`recentAdminEvents`, shown on the Users page);
  `takeOutOfServiceUnlessLastAdmin` guards suspend and delete; the last active
  administrator (both sources counted) is refused with `LAST_ADMIN`. Route
  `api/admin/users/[userId]/admin` (administrator in person only).
  `suveren-as create-user --admin` grants the role and still prints the
  `ADMIN_USER_IDS=` line install.sh reads (migration `044_server_admins.sql`).
- **Administrators act only after a passkey sign-in** (owner decision
  2026-12-11, both editions). `src/lib/admin-passkey.ts`. `requireAdminInPerson`
  (`src/lib/auth.ts`), `requireBrowserAdmin`
  (`src/lib/device-keys/admin-session.ts`) and the admin layout
  (`adminGate`, screen `src/app/admin/AdminPasskeyGate.tsx`) accept only a
  `browser` session with `opened_by = 'passkey'`. Bootstrap: a key-opened
  session of an administrator without a sign-in passkey reaches only
  `startAdminPasskey` / `finishAdminPasskey` (routes `api/admin/passkey/*`,
  caller check `src/lib/admin-passkey-route.ts`), which store a `passkeys` row
  of kind 'admin' (no device behind it; `login` in
  `src/lib/device-keys/dashboard-passkeys.ts` accepts it while the account is an
  administrator); the check runs again under a row lock on the account.
  Every older admin route that changes something (suspend, activate, delete,
  verify, the waitlist, invites, pending registrations, profiles, the
  content-index backfill) takes the same administrator in person through
  `adminChange` (`src/lib/admin-in-person.ts`), which keeps each route's other
  answers; the GET routes (`api/admin/invites`, `api/admin/waitlist`) keep
  `requireAdmin`, so the API key alone only reads.
  Break-glass `resetAdminPasskeys`: route `api/admin/users/[userId]/passkeys`
  (another administrator in person) and `suveren-as reset-admin-passkey`.
  Logged as 'passkey-add' / 'passkey-reset' in `server_admin_events`
  (self-hosted; migration `045_admin_passkeys.sql`).
- **An administrator's API key after the passkey.** `src/lib/admin-key.ts`,
  run only from the server's own command (no dashboard button).
  `rotateAdminKey` (`suveren-as rotate-admin-key`): a new key printed once; in
  one transaction the old hash is replaced, the gateway sessions and the
  browser sessions the old key opened (or of unknown origin) end, and
  'key-rotate' is logged (self-hosted; migration `046_admin_key_rotate.sql`).
  `adminKeyStatus` (`suveren-as admin-key-status`, the key on stdin): what
  install.sh asks on a rerun before it removes `secrets/admin_api_key` once the
  key's administrator has a sign-in passkey.

---

## 4. The seams

Bugs cluster where two things must agree. Check the seam before assuming a
component is wrong.

| Seam | Both sides must agree on | Known failure |
|---|---|---|
| Gateway ↔ hap-core | `GatekeeperRequest` shape | A path read from the frame — which no profile declares — silently disabled every local cumulative check |
| Gateway ↔ Authority Server | Which bounds govern which action | The AS matched by parsing field *names*; a bound named for its domain was never enforced |
| Manifest ↔ profile | Bound names in `boundField` must exist in the profile | Gating on a bound the profile lacks → correct fail-closed, but silent to the user |
| Spec ↔ implementation | Normative requirements | Only part of the MUSTs is mapped to tests, and there are no clause identifiers to cite (§6) |
| Build dir ↔ published tarball | `files` whitelist | A release shipped unable to start |
| Gateway ↔ OS service manager | Environment (PATH), process ownership | Autostart started the gateway where it could spawn nothing |

---

## 5. Data model

```
profile (hap-profiles/<name>/<v>.profile.json)
  boundsSchema.fields[].boundType   how each bound is ENFORCED
  contextSchema.fields[]            what SCOPES it
  gates                             what a human must close
        │
        ▼  ceremony (as/attest) — signed
attestation
  bounds_hash, context_hash, gate_content_hashes
  commitment_mode, expiry, subjects
        │
        ▼  per action (as/receipt) — signed, BEFORE execution
receipt
  execution context, content_hash (optional), receipt_id
```

Enforcement dispatches on `boundType.kind`: `per_transaction`,
`cumulative_sum`, `cumulative_count`, `enum`. Adding a limit is a **data**
change. Anything requiring new code per bound has broken the model.

---

## 6. Limits of this map, and rules pinned by tests

### What the map does not settle

- **The conformance mapping is partial.** `conformance/core-musts.ts` in
  `suverenai/suveren-e2e` maps normative MUSTs from Ticket Issuance,
  Gatekeeper & Executor, Read Authorization, Mandate Issuance and Proposals to
  the tests that exercise them, or to the ledger entry that records an open
  requirement. Not every MUST in the specification is mapped. The
  specification's sections are named, not numbered, so there are no clause
  identifiers to cite. Per-requirement status: `suveren-gateway/docs/CONFORMANCE.md`.
- **The live suite runs only against this Authority Server.** HAP defines no
  endpoints, so `suveren-e2e` speaks this server's HTTP API. Its offline half
 (published vectors, profile contract, the MUST map) runs against any
  implementation; see that repo's README.

### Rules that close earlier gaps

Each rule below once failed in code. Each is now enforced and covered by tests.

- **A configured signing key is required in production.** With
  `NODE_ENV=production`, the server refuses to start or sign without
  `SP_PRIVATE_KEY` or `SUVEREN_SIGNING_KEY_FILE` (`lib/keys.ts`,
  `lib/config.ts`). `SUVEREN_ALLOW_EPHEMERAL` is not accepted there. Dev,
  unit tests and `next build` still use an ephemeral key.
- **Bound selection never reads a field name.** A cumulative bound with
  `appliesTo` governs exactly the action types it names. A cumulative bound
  without `appliesTo` governs every action type (`selectBound`,
  `lib/bound-selection.ts`). Before, a count bound whose name did not match the
  action type was skipped; calendar's `booking_daily_max` enforced nothing
  for `write`.
- **New mandates only on profile versions whose limits can be enforced.**
  The mandate route runs hap-core's `validateProfile` and answers
  `422 PROFILE_INVALID` when a count bound does not declare `appliesTo`. Old
  profile versions with such bounds keep their existing mandates but get no
  new ones. This includes email@0.4–0.7, which declare `read_daily_max` as
  `enforced: false`; email@0.8 and later do not declare it.
- **A personal workspace cannot be joined.** Its invite code resolves to
  nothing (`resolveInviteCode` in `lib/groups-store.ts`): join and preview
  answer as for an unknown code, a leftover join request can only be declined,
  and the store refuses to add a member.

---

## 7. Keeping this true

`node docs/check-architecture.mjs` fails if a referenced file or symbol is
gone. CI runs it on every push and pull request (`.github/workflows/ci.yml`,
step "docs/architecture.md matches reality").

Update the map when a **responsibility moves or a flow changes**, not when a
line moves. If it needs frequent updating it has drifted into describing code
rather than architecture.
