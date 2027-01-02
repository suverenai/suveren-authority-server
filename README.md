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

This is Suveren's Authority Server. It signs the mandates people give and a ticket for each action before it runs. It runs at your company, from a Docker image and the install kit in `deploy/compose/`.

## What Suveren does not protect against

Suveren checks what the AI does through the gateway. It cannot see or stop anything the AI does another way. The main cases follow; the list is not complete.

- **Other access the AI has:** connectors, API keys, browser sessions, a terminal or screen control that the AI app has besides the gateway. Your IT removes them or confines the AI: [the setup guide](https://suverenai.github.io).
- **An AI or program that controls the computer** where the gateway runs: its screen, keyboard or command line. It can act as the person. Give such an AI its own computer, virtual machine or container.
- **What the AI does within the limits.** The AI can be wrong, and text it reads can steer it. Where a person set actions to run on their own, they run within the limits without asking anyone.
- **Where data goes after the AI reads it.** What the AI reads through the gateway goes to the AI and its provider. The limits set what it may read, not where it goes afterwards.
- **A wrong approval.** The person sees the action and its details before they approve. Suveren does not check whether the content is right. If they approve it, it runs.
- **Your own Authority Server.** Whoever controls it or its signing key can issue tickets. Protect it like any system that grants access.
- **A wrong setup.** The protection depends on how your IT sets it up: the rights of the service accounts, the locked AI app settings, the Authority Server address.

The software can have errors. It does not replace your own security measures. It comes under the Apache-2.0 licence, as it is, without warranty: [LICENSE](LICENSE). Your IT tests it and decides when it goes live.

## How the server behaves

There is no public registration and no waitlist. New accounts belong to the company's team; administrators add people on the dashboard (or with `suveren-as create-user`) and let them in with a sign-in email or a one-time code. Profiles come from the copy inside the image (`apps/as/bundled-profiles/`). Tickets are signed in your company's name (`SUVEREN_ISSUER_NAME`). Search engines are told not to index it. On the dashboard, administrator actions need a passkey sign-in; the admin API key alone can only read.

The server checks its settings and applies database migrations before it accepts requests. It
refuses to start when a setting is missing, for example `SUVEREN_PUBLIC_URL`, `SUVEREN_ISSUER_NAME`
or `SUVEREN_TRUSTED_PROXY`; the message lists every missing setting. It also refuses a database
that is newer than the image. A scheduler inside the server does the cleanup jobs once a minute.

## Settings

Each behaviour has its own setting. With none of the optional ones set, the server is one
company's server.

| Setting | Default | What it does |
|---|---|---|
| `SUVEREN_PUBLIC_URL` | required | This server's address (`https://...`), used in links, emails and the allowed browser origin. On Vercel, `NEXT_PUBLIC_SITE_URL` at build time can give it instead. |
| `SUVEREN_ISSUER_NAME` | required | The name tickets are signed in, usually your company's name. |
| `SUVEREN_TRUSTED_PROXY` | required | `none` (no reverse proxy in front), or the number of reverse proxies you run in front of the server, or `vercel` on Vercel. It decides which caller address the rate limits count. |
| `SUVEREN_PROFILE_SOURCE` | `bundled` | `bundled`: profiles from the copy inside the image. `remote`: read live from the GitHub repositories in `HAP_PROFILE_SOURCES`. |
| `SUVEREN_SEARCH_INDEXING` | `off` | `on`: search engines may index the server. |
| `SUVEREN_MULTI_COMPANY` | `off` | `on`: several companies on one server, kept apart. People sign up with an invite code or from a waitlist, each account gets its own personal workspace, and people make their own teams. The install kit is made for one company; running several companies through it is not tested. |
| `SUVEREN_PRODUCT_SITE` | `off` | `on`: the pages carry Suveren's own sales title, legal links and brand. Only for Suveren's own website. |
| `SUVEREN_EDITION` | — | Deprecated. `self-hosted` is the defaults above. The server logs a warning when it is set. |

A server that runs as one company refuses to start on a database that holds personal workspaces,
because only a server with several companies makes them. Set `SUVEREN_MULTI_COMPANY=on` if that
server hosts several companies.

## Self-hosting: the Docker image and the install kit

The `Dockerfile` in this repository builds one image. It holds the Authority Server (port 3000) and
the phone approval app (port 3001). The image is `ghcr.io/suverenai/suveren-authority-server:<version>`.
How to get and check it: [deploy/compose/README.md](deploy/compose/README.md). To build it from this
repository instead:

```bash
docker build -t suveren-authority-server:<version> .
```

To install it on a Linux server, use the install kit in `deploy/compose/`. It runs the server, its
Postgres database, a TLS proxy and a nightly backup with Docker Compose. Follow
[deploy/compose/README.md](deploy/compose/README.md) step by step.

## The `suveren-as` command

The image has a command for the operator. Run it inside the container:
`docker compose exec as suveren-as <command>`.

| Command | What it does |
|---|---|
| `migrate` | Applies the database migrations that are still pending, and lists them. |
| `schema-status` | Shows how many migrations the database has and how many the image has. Changes nothing. |
| `create-user --email <email> [--name <name>]` | Adds a person to the team and prints a one-time sign-in code for them (24 hours, one use). They type it on the Connect page instead of an emailed code. No API key. |
| `create-user --admin --email <email> [--name <name>]` | Creates an administrator and prints its API key once. The `ADMIN_USER_IDS` line it prints is optional emergency access: an id in that setting stays an administrator whatever the dashboard says. |
| `create-admin --email <email> [--name <name>]` | The same as `create-user --admin`. |
| `rotate-admin-key --email <email>` | Makes a new API key for an administrator and prints it once. The old key stops working at once. |
| `key-fingerprint` | Prints the fingerprint of the signing key. A gateway shows the same fingerprint when it connects. |
| `generate-signing-key <path>` | Writes a new signing key file. Never overwrites a file. |
| `generate-vapid-key <path>` | Writes a new key file for push notifications. Never overwrites a file. |
| `push-check` | Tests whether the push services can be reached, through the proxy if one is set. |

There is no backup command. Use Postgres's own tools, as the install kit's README shows.

## Which version is running

`GET /api/health` answers with the version, for example `"version": "0.6.5"`. It is the version
in `apps/as/package.json`; each release is tagged `vX.Y.Z` in this repository. The answer also says
whether the database and the signing key work. A server started from the image adds how many
migrations are applied. No login is needed.

## Connect a gateway to your Authority Server

Tell your gateway the address of your Authority Server. On each computer, before the gateway's
first sign-in:

```bash
suveren-gateway config set as-url https://as.company.example
suveren-gateway config set ca-file /path/to/company-root-ca.pem   # only if your company CA signed the certificate
suveren-gateway restart
```

Then sign in on the gateway page. Its Authority Server card shows a **Key fingerprint**. Compare it
with `suveren-as key-fingerprint` over a second channel, for example a phone call. A gateway that
was already signed in to another Authority Server locks after the change and must sign in again.
IT can also set the address centrally; see the gateway's
[managed settings](https://github.com/suverenai/suveren-gateway/blob/main/docs/managed-settings.md).

## Repository layout

An npm-workspaces repo with one app, `apps/as`. The marketing site is the
separate `suveren-website` repo. With `WEB_ORIGIN` set at build time, the AS's
`next.config.mjs` forwards anything it doesn't own to that site; without it,
unmatched paths return 404.

| Path | What |
|---|---|
| `apps/as/` | This app — the Authority Server: signing, mandates, teams, tickets, the dashboard/admin UI, `/api/**`. Needs Postgres (`SUVEREN_DB_URL`) and the signing key. |
| `docs/` | Engineering docs — `api.md`, `architecture.md` (+ its checker `check-architecture.mjs`), `data-model.md`. |
| `scripts/` | `check-boundaries.mjs` (workspace import rules), `personal-name-scan.mjs`, `selfhost-image-check.sh` and `selfhost-kit-check.sh` at the repo root; `apps/as/scripts/` has the AS's own one-off maintenance scripts (below). |

## Local development

You need Node 22 and a Postgres database (version 16 or newer).

```bash
npm ci                                         # from the repository root
cp apps/as/.env.local.example apps/as/.env.local
# in apps/as/.env.local, set SUVEREN_DB_URL=postgres://user:password@localhost:5432/suveren_as
npm run dev                                    # http://localhost:4100
```

The server creates its tables on the first request. Without `SP_PRIVATE_KEY` it makes a new
signing key at every start, so nothing it signed stays valid after a restart. Set a fixed key in
`.env.local` when you need that.

Checks, as CI runs them: `npm run typecheck`, `npm run lint:hooks`, `npm test`,
`node docs/check-architecture.mjs`. `npm test` creates a throwaway database on the Postgres in
`SUVEREN_TEST_DB_ADMIN_URL` (default `postgres://postgres:suveren_test@localhost:55432/postgres`)
and deletes it afterwards.

---

Let your AI agents act — within bounds you control.

The Authority Server manages authorization and accountability. It tracks who can authorize what, signs each mandate a person grants, and signs a ticket for each consequential action **before** it runs. By default it serves one company: one team, and administrators add the people.

---

## What It Does

**Authorization** — Define what your agents are allowed to do. Set bounds, time limits, and choose between automatic execution or per-action review.

**One company, one team** — Administrators add people. Roles set who can approve what. Above a team limit, several members must approve. (Personal workspaces and teams people make themselves exist only with `SUVEREN_MULTI_COMPANY=on`.)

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
| [docs/architecture.md](docs/architecture.md) | Validated by a checker (`node docs/check-architecture.mjs`), so it cannot silently rot. **Read before assuming how a flow works.** |
| [suveren-gateway/docs/CONFORMANCE.md](https://github.com/suverenai/suveren-gateway/blob/main/docs/CONFORMANCE.md) | **Public.** Suveren's implementation report: which protocol version this server claims on the wire, which conformance vectors it reproduces, and every normative requirement it does not yet meet. |

### Where conformance status lives — and where it must not

Implementation status is **not** part of the protocol specification. It left
`hap-protocol/content/` on 2026-09-03, because a specification has to
hold for every implementation, so the status of one implementation does
not belong in it.

So: anything shipped here that changes whether a normative requirement is met
updates **`suveren-gateway/docs/CONFORMANCE.md` in the same change**, in the specification's
own terms and without naming internals a reader cannot inspect. Neither goes into
`hap-protocol/content/`.

---

## Maintenance scripts

One-off scripts for the operator, in `apps/as/scripts/`. Run them from `apps/as` with
`npx tsx scripts/<name>.ts`. They work on the database in `SUVEREN_DB_URL`: set it in the shell,
or in `apps/as/.env.local`, which most of them read. Check which database it points at before you
run a script that writes.

| Script | What it does | Writes? |
|---|---|---|
| `create-admin.ts --email <email> [--name <name>]` | Creates an administrator and prints its API key once. The `suveren-as create-admin` command in the image does the same. | Yes |
| `count-live-mandates.ts` | Counts the live mandates per person and profile. Reads every mandate: not for production. | No |
| `sync-bundled-profiles.ts [--source <hap-profiles checkout>]` | Refreshes the profile copy in `apps/as/bundled-profiles/` from a `hap-profiles` checkout, before a release. | Files only |
| `backfill-api-key-retire.ts` | Retires the API key of every account that has a device chain and a passkey, after the switch `SUVEREN_API_KEY_RETIRE` is on. Prints counts only. | With `--apply` |
| `pe8-strip-proposal-plaintext.ts` | Removes readable proposal content from finished proposals written before content was encrypted. | With `--apply` |
| `ws5-end-mixed-personal.ts` | For each account that is in a team, revokes its Personal mandates and rejects its pending Personal proposals. Written for the change to "Personal or one team". | With `--apply` |
| `migrate-team-approvers.ts` | Gives existing teams an approver list, so the team approver check does not lock them out. Written for the deploy that brought that check (done); idempotent. | With `--apply` |
| `migrate-upstash-to-postgres.ts` | Copied the data from Redis into Postgres, once, at the move to Postgres (done). See `docs/data-model.md`. | With `--apply` |
| `purge-legacy-identity.ts` | Retired; refuses to run. Kept only for the logic its test covers. | No |
| `test-personal-group.ts` | An old manual check. It no longer runs: it needs the in-memory store, which is gone. The unit tests cover it. | No |
| `build-runtime.mjs` | Not a maintenance script: builds the self-hosted start-up code and the `suveren-as` command for the Docker image. | Build output |

```bash
cd apps/as
npx tsx scripts/migrate-team-approvers.ts            # dry run
npx tsx scripts/migrate-team-approvers.ts --apply    # write
```

## Support

We publish security fixes and new versions. We don't offer support: no answers to questions, no help with installs, no issues or pull requests. Report security problems privately as described in [SECURITY.md](SECURITY.md).

## Licence

Apache-2.0: see [LICENSE](LICENSE) and [NOTICE](NOTICE). The licence does not cover the Suveren name and logo: see [TRADEMARKS.md](TRADEMARKS.md).

---

Protocol specification: [humanagencyprotocol.org](https://humanagencyprotocol.org)
