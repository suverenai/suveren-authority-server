# Suveren Authority Server

> **HAP is the protocol. Suveren is an implementation of it.**
>
> The Human Agency Protocol (HAP) is an open-source protocol for bounded
> AI-agent authority. It defines the roles (**Authority Server**,
> **Gatekeeper**, **Executor**) and the concepts (profiles, mandates, bounds,
> scope, tickets). **Suveren** implements them: this repo is the **Authority
> Server**, and [`suveren-gateway`](https://github.com/suverenai/suveren-gateway)
> is the **Gateway** (Gatekeeper + Executor). The protocol is open — anyone can
> build their own compliant Authority Server.

This repository is the **Suveren Authority Server** — Suveren's implementation of
the HAP **Authority Server** role. It's the cloud side: the signing authority,
mandate store, teams and roles, ticket signing, and the management UI. The
protocol is open; this is a production-grade, hosted implementation of it.

Part of [suveren.ai](https://www.suveren.ai).

## Repository layout

An npm-workspaces repo with one app, `apps/as`. The marketing site is the
separate `suveren-website` repo. On suveren.ai, the AS's `next.config.mjs`
forwards anything it doesn't own to that site (`WEB_ORIGIN`, build-time);
without `WEB_ORIGIN` (self-hosted) unmatched paths return 404.

| Path | What |
|---|---|
| `apps/as/` | This app — the Authority Server: signing, mandates, teams, tickets, the dashboard/admin UI, `/api/**`. Needs Postgres (`SUVEREN_DB_URL`) and the signing key. |
| `docs/` | Internal engineering docs — `api.md`, `architecture.md` (+ its checker `check-architecture.mjs`), `data-model.md`. |
| `scripts/` | `check-boundaries.mjs` (workspace import rules), `personal-name-scan.mjs`, `selfhost-image-check.sh` and `selfhost-kit-check.sh` at the repo root; `apps/as/scripts/` has the AS's own one-off maintenance scripts (below). |

---

Let your AI agents act — within bounds you control.

The Authority Server manages authorization and accountability. It tracks who can authorize what, signs each mandate a person grants, and signs a ticket for each consequential action **before** it runs. Works for personal use or across teams.

---

## What It Does

**Authorization** — Define what your agents are allowed to do. Set bounds, time limits, and choose between automatic execution or per-action review.

**Personal or Team** — Use it solo or create a team. Assign roles to control who can approve what. For critical actions, require approval from multiple members.

**Automatic or Review** — Routine actions execute automatically within your bounds. High-stakes actions pause for your review before the agent acts.

**Tickets** — No consequential action runs without a ticket. The Authority Server signs the ticket when it authorises the action, before it runs: which action, under which mandate, within which bounds. No ticket, no execution.

**Verification** — Endpoints to verify a mandate or a ticket. Whoever holds a ticket can check it against the published key.

---

## Relationship to the Gateway

```
Authority Server                      Suveren Gateway (local)
┌───────────────────────┐             ┌───────────────────────┐
│  Accounts & teams     │             │  Vault (credentials)  │
│  Domain authority     │◄───────────►│  Gate content (local) │
│  Profile catalog      │  API calls  │  Gatekeeper           │
│  Ed25519 signing      │             │  MCP tool proxy       │
│  Mandate storage      │             │  Agent connection     │
│  Ticket signing       │             │  Proposal review UI   │
└───────────────────────┘             └───────────────────────┘
```

The AS answers "who has authority to authorize what." The gateway answers "is this specific tool call authorized right now" — and requests a ticket from the AS before the call runs. The AS signs the ticket; no ticket, no execution.

Together they ensure your AI agents act within the bounds you set — high autonomy without losing accountability.

---

## Documentation

| Document | What it is |
|---|---|
| [docs/api.md](docs/api.md) | The full API surface, authentication, and integration details. |
| [docs/architecture.md](docs/architecture.md) | The code-level map across all repos — which module owns what, the flows, and the seams where bugs cluster. Validated by a checker (`node docs/check-architecture.mjs`), so it cannot silently rot. **Read before assuming how a flow works.** |
| [suveren-gateway/docs/CONFORMANCE.md](https://github.com/suverenai/suveren-gateway/blob/main/docs/CONFORMANCE.md) | **Public.** Suveren's implementation report: which protocol version this server claims on the wire, which conformance vectors it reproduces, and every normative requirement it does not yet meet. |

### Where conformance status lives — and where it must not

Implementation status is **not** part of the protocol specification. It left
`hap-protocol/content/` on 2026-09-03, because a specification has to be
checkable by readers who cannot see the implementation — and this one is
proprietary, so status written into the spec was an unverifiable claim that
also published internals of a closed system.

So: anything shipped here that changes whether a normative requirement is met
updates **`suveren-gateway/docs/CONFORMANCE.md` in the same change**, in the specification's
own terms and without naming internals a reader cannot inspect. File-level
detail, and anything not yet safe to publish, goes to
`doc/internal/conformance-detail.md` on the maintainer's machine (not in
this repo). Neither goes into
`hap-protocol/content/`.

---

## Maintenance scripts

Run from this directory with credentials pulled into `.env.local`
(`vercel env pull .env.local` — the scripts read `SUVEREN_DB_URL` through
`@next/env`). Every script is dry-run by default.

| Script | When to run |
|---|---|
| `apps/as/scripts/migrate-team-approvers.ts` | **Before deploying the AS build that carries the team approver gate.** The gate refuses a team ceremony unless the caller is a configured approver for that profile, and teams created earlier have no approver config — deploying first locks them out. Dry run reports every (group, profile) pair that has authorizations plus who would be refused; `--apply` backfills `approvers` with the group admin only (never removes anyone, idempotent). Non-admins who granted before stay refused by design and are listed so the admin can re-add them. |
| `apps/as/scripts/migrate-upstash-to-postgres.ts` | **Ran once, at the Redis → Postgres cutover (done).** Reads every key from the source Redis (read-only token) and writes it into Postgres; `--dry-run` reports counts per key kind, `--apply` writes (idempotent — safe to re-run), `--verify` re-checks counts and samples records after. See docs/data-model.md for the key → table mapping. |

`apps/as/scripts/purge-legacy-identity.ts` purged a Redis keyspace (pre-v0.6
fingerprint identity) that never existed in Postgres — retired, refuses to
run; kept only for its pure `isGuarded`/`runPurge` logic and that test. The
other one-off Redis-era tools this section used to list (`audit-data.ts`,
`purge-v04.ts`) were deleted outright when the store moved to Postgres —
they read the store directly and had no correct behavior left to keep.

```bash
npx tsx apps/as/scripts/migrate-team-approvers.ts            # dry run
npx tsx apps/as/scripts/migrate-team-approvers.ts --apply    # write
```

---

Protocol specification: [humanagencyprotocol.org](https://humanagencyprotocol.org)
