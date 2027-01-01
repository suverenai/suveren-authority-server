# Store-contract tests

The behaviour the Authority Server's stores must keep through the move from
Redis to Postgres. They were written
**before** the Postgres implementation, against the stores' exported functions
and the real route handlers, and pass today against the in-memory fallback.
The same files must pass unchanged against Postgres.

**The implementer may not edit these tests.** A test that looks wrong goes to
the lead with the reason; changes go through the lead. Weakening an assertion to
get green is not a fix.

## Run

```bash
npm test -w @suveren/as -- store-contract
```

No Redis env (`SP_KV_*`) set → the in-memory fallback runs. `env.ts` points
profile loading at no source (no network) and allows the ephemeral key.

## What each file protects

| File | Seam | Protects |
|---|---|---|
| `authz-write-once.test.ts` | 1 | Mandate create is first-write-wins and never overwrites; revocation is first-write-wins, permanent, survives record deletion; a revoked id cannot be renewed or re-attested; renew is content-locked (`AUTHZ_MISMATCH`); parallel creates/attests with one id → exactly one winner |
| `proposal-transitions.test.ts` | 2 | Only `pending → committed → executed` and `pending → rejected` succeed; approve-after-reject, reject-after-commit, double commit/approve, resolve on expired/executed all refuse; the `committed → executed` CAS lets exactly one parallel caller through; a committed proposal yields exactly one ticket |
| `ticket-cumulative-bounds.test.ts` | 3 | **N parallel tickets vs cap N−1 → exactly one refused, consumption = cap** (`cumulative_count` and `cumulative_sum`, also across two grants of one group); refusals consume nothing; partition by group and actionType; rolling daily/weekly and calendar-monthly windows, exact boundaries |
| `ticket-window-edges.test.ts` | 3 | one second less than a window old counts, exactly a window old does not (daily, weekly); the month's first second counts; the ticket, the filing of a proposal, a mandate's usage and the dashboard agree at the same instant |
| `ticket-not-your-mandate.test.ts` | — | a ticket request on another person's mandate is answered like one on a mandate that does not exist |
| `ticket-idempotency.test.ts` | 4 | Same key + same body → same ticket, counted once (also after revocation / cap exhaustion); same key + different body → `IDEMPOTENCY_MISMATCH`; keys scoped per grant and per caller; key required in automatic mode |
| `sessions.test.ts` | 5 | 24 h browser / 30 d gateway TTL; `revokeGatewaySessions`; suspension, deletion and key change end sessions and authentication |
| `stores-roundtrip.test.ts` | 6 | Users, groups, profile resolution, group limits, path domains, profile config, registration (pending, waitlist, invites, login tokens, cooldown), pubkeys, rate limit: round-trip + not-found / duplicate / refused transitions |
| `listings.test.ts` | 7 | Lists callers rely on are complete and do not leak: a user's grants, fingerprint twins, pending multi-owner grants, tickets per grant / group / user / day / page, tickets by content hash (newest first), proposal lists, group members; a stored ticket's signature still verifies after read-back |

`harness.ts` creates real users, workspaces, profiles and grants through the
stores and the attest route; it mocks nothing and resets nothing (tests are
isolated by fresh random ids, so list assertions use "contains / not contains").

## Rules the Postgres implementation must respect for these to stay meaningful

- **Time:** windows and TTLs use the application clock (`Date.now`) or the
  explicit timestamps passed in (`receipt.timestamp`, `nowSec`). Do not replace
  them with the database clock.
- **Parallel cases:** in memory, most critical sections contain no I/O, so the
  parallel tests pass without any lock. They become real tests once the store
  does I/O. Proven: adding one macrotask between the consumption read and the
  ticket insert (no lock) makes all three parallel cap tests fail.

## Known violations (`it.fails`)

Four cases assert the intended contract and **fail today** (on Redis too). They
are marked `it.fails`, so the suite is green while they fail; when a fix makes
one pass, vitest reports it as a failure. Then the lead flips it to `it`.

1. `proposal-transitions`: resolve commit ∥ resolve reject → both answered 200.
2. `proposal-transitions`: approve ∥ reject on a single-approver proposal → both 200.
3. `proposal-transitions`: the same approver approving twice in parallel → both
   200, two signed approval receipts.
4. `ticket-idempotency`: parallel requests with one idempotency key → a fresh
   ticket each, consumption counted N times.

Cause of 1–3: the proposal routes do read → check status → `updateProposal`
with no compare-and-set. Cause of 4: the key is looked up before, and recorded
after, signature verification and the insert.

## Not testable here (belongs in hap-e2e)

- Cross-process concurrency: two AS instances on one database (serverless). A
  single vitest process cannot show it.
- Migrations at start under the advisory lock, and two instances starting at once.
- The gateway's view: a refused ticket must stop the downstream tool call.
- Redis-only behaviour being retired: the legacy (pre-user-scoped) idempotency
  key fallback, plain-key API-key lookups, and `backfillContentIndex`.
