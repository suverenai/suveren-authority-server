# Suveren Authority Server — self-hosted container.
#
# Builds apps/as, the only workspace in this repo. The RUNTIME image below
# copies only `apps/as`'s standalone output plus its own public/ and
# bundled-profiles/. No node_modules tree, no .git, no secrets ever reach it.
#
# `output: 'standalone'` (apps/as/next.config.mjs) + `outputFileTracingRoot`
# (workspace root — required so tracing can follow into the hoisted root
# node_modules; see that file's comments) produce a self-contained `node server.js` — no npm install
# needed in the final stage.

# ---- pins: everything the image is built from is fixed here ----------------------
# Base image: node:22-alpine, looked up 2026-12-09 (digest of the multi-arch index). The tag stays in the
# value so a person can read it; the digest is what Docker checks. To move: look up the new digest
# (docker buildx imagetools inspect node:22-alpine) and change this one line. The owner decides when.
ARG NODE_IMAGE=node:22-alpine@sha256:9b3daf9d7e9859e656fbee474011092d9235b866b0f845f6da7134b799d05518
# The phone approval app is built from the PUBLIC gateway source at one commit. GATEWAY_REF is what is fetched
# (a tag or a commit sha); GATEWAY_SHA is the commit it MUST resolve to: the build fails if they differ, so a
# moved tag or a rewritten branch can never change what ships. To move to a new gateway release change both
# together. This is the only place they are written (scripts/selfhost-image-check.sh reads GATEWAY_SHA here).
# RELEASE-STEP (0.6.5), not done yet: the gateway's tag v0.59.0 does not exist. Until then this is the commit on the gateway's
# main that 0.59.0 is made from. When the tag exists, put its commit (git rev-parse v0.59.0^{commit}) into both lines and
# replace these three lines with: Gateway release 0.59.0 (tag v0.59.0).
# The phone app must be 0.59.0 or newer: this server ends a phone's session after an idle hour for reads too, which older phone
# apps show as an error. It needs the runtime AS-address tag (`suveren-as-url`, since 0.54.0).
ARG GATEWAY_REF=1af45584d3cf255b64d7d56cf45ebd4857ec2335
ARG GATEWAY_SHA=1af45584d3cf255b64d7d56cf45ebd4857ec2335

# ---- deps: install once, cached while source changes ----------------------
FROM ${NODE_IMAGE} AS deps
WORKDIR /repo
COPY package.json package-lock.json ./
COPY apps/as/package.json apps/as/package.json
RUN npm ci

# ---- builder: full source, build apps/as only ------------------------------
FROM deps AS builder
WORKDIR /repo
COPY . .
ENV NEXT_TELEMETRY_DISABLED=1
# No address is given at BUILD time (no NEXT_PUBLIC_SITE_URL), so Next renders every page per request
# (src/app/layout.tsx): no page, the 404 page included, is built with a fixed address. The company's address
# (SUVEREN_PUBLIC_URL) and every other setting are given when the container starts.
# No SUVEREN_DB_URL/SP_PRIVATE_KEY/etc. needed here: every route/layout that
# touches Postgres is `export const dynamic = 'force-dynamic'` (see e.g.
# api/as/pubkey/route.ts), so `next build` never statically probes them and
# never connects to a database — those checks only apply to the running
# server, not `next build`. keys.ts's NEXT_PHASE guard is the equivalent for
# the signing key.
RUN npm run build --workspace=apps/as
# The self-hosted runtime (migrate at start, scheduler, the `suveren-as` command): src/selfhost bundled into
# plain node files, because the image has no tsx.
RUN npm run build:runtime --workspace=apps/as

# ---- approve: the phone approval app, built from the PUBLIC gateway source at a pinned commit -------------
# The app lives in github.com/suverenai/suveren-gateway (apps/approve); GATEWAY_REF / GATEWAY_SHA are pinned at the
# top of this file. Only apps/approve and the workspace packages it needs are installed (lockfile frozen) and only
# apps/approve is built.
# Needs a gateway release that contains the runtime AS-address tag (`suveren-as-url`, since 0.54.0): without it
# the app is built with its default address and the image is not usable self-hosted (start.js says so at start).
# Built on the building machine's own platform: the result is static files, the same for every platform. Emulated, this stage's
# `pnpm install` hung in the releases 0.6.0 and 0.6.4 (arm64 on an amd64 runner) until the job was cancelled, so no image came out.
FROM --platform=$BUILDPLATFORM ${NODE_IMAGE} AS approve
ARG GATEWAY_REPO=https://github.com/suverenai/suveren-gateway.git
ARG GATEWAY_REF
ARG GATEWAY_SHA
ARG PNPM_VERSION=10.32.1
RUN apk add --no-cache git && npm install -g pnpm@${PNPM_VERSION}
WORKDIR /gateway
RUN git init -q . \
 && git remote add origin "$GATEWAY_REPO" \
 && git fetch -q --depth 1 origin "$GATEWAY_REF" \
 && git checkout -q FETCH_HEAD \
 && test "$(git rev-parse HEAD)" = "$GATEWAY_SHA" || { echo "gateway source $GATEWAY_REF is not commit $GATEWAY_SHA" >&2; exit 1; }
RUN pnpm install --frozen-lockfile --filter @suveren/approve...
# @hap/core (a wrapper over the published hap-core) must be built first: the app imports its dist.
RUN pnpm --filter @hap/core build \
 && pnpm --filter @suveren/approve build \
 && test -f apps/approve/dist/index.html
# The gateway source is Apache-2.0 (since 0.55.0): its licence and NOTICE travel with the built app.
RUN test -f LICENSE && test -f NOTICE && cp LICENSE NOTICE apps/approve/dist/

# ---- runner: the actual production image -----------------------------------
FROM ${NODE_IMAGE} AS runner
ENV NODE_ENV=production
ENV NEXT_TELEMETRY_DISABLED=1
ENV PORT=3000
# Docker sets its own HOSTNAME to the container id, and the standalone
# server.js reads `process.env.HOSTNAME || '0.0.0.0'` to decide what to bind
# to — so without this override it binds only to the container's own IP
# (resolved from that id via Docker's internal DNS), not 0.0.0.0/127.0.0.1.
# Found by testing: HEALTHCHECK (below) and any localhost-based probe inside
# the container got ECONNREFUSED on 127.0.0.1 despite the port working fine
# from outside (the docker port-mapping proxy reaches the container's real
# IP directly). This is a known collision for Next.js standalone images —
# explicit is safer than relying on nobody ever reading HOSTNAME upstream.
ENV HOSTNAME=0.0.0.0
WORKDIR /app

RUN addgroup -g 1001 -S suveren && adduser -u 1001 -S suveren -G suveren

# Next's standalone output already mirrors the workspace layout
# (standalone/apps/as/server.js, standalone/node_modules/)
# because outputFileTracingRoot points at the workspace root — copying it as
# one tree keeps that layout, which server.js's own `process.chdir(__dirname)`
# depends on.
COPY --from=builder --chown=suveren:suveren /repo/apps/as/.next/standalone ./
COPY --from=builder --chown=suveren:suveren /repo/apps/as/.next/static ./apps/as/.next/static
COPY --from=builder --chown=suveren:suveren /repo/apps/as/public ./apps/as/public
COPY --from=builder --chown=suveren:suveren /repo/apps/as/bundled-profiles ./apps/as/bundled-profiles
# db.ts reads ./migrations relative to the working directory (/app/apps/as).
COPY --from=builder --chown=suveren:suveren /repo/apps/as/migrations ./apps/as/migrations

# The phone approval app (built above) and the entry point that serves it next to Next.
COPY --from=approve --chown=suveren:suveren /gateway/apps/approve/dist /app/approve-dist
COPY --chown=suveren:suveren apps/as/start.js apps/as/app-server.js ./apps/as/
# Apache-2.0 §4: every copy of the software carries the licence and the NOTICE file.
COPY --chown=suveren:suveren LICENSE NOTICE ./
# start.js and the `suveren-as` command (docker exec <container> suveren-as <command>) both use this bundle.
COPY --from=builder --chown=suveren:suveren /repo/apps/as/dist-runtime ./apps/as/dist-runtime
RUN printf '#!/bin/sh\ncd /app/apps/as && exec node dist-runtime/cli.js "$@"\n' > /usr/local/bin/suveren-as \
 && chmod 0755 /usr/local/bin/suveren-as
# Which gateway source the app was built from; /api/health reports it (approve_app).
ARG GATEWAY_REF
ARG GATEWAY_SHA
ENV SUVEREN_APPROVE_APP_REF=${GATEWAY_REF}
ENV SUVEREN_APPROVE_APP_SHA=${GATEWAY_SHA}

USER suveren
WORKDIR /app/apps/as
EXPOSE 3000 3001

# start-period 120s: the first start applies every migration before the server listens. Measured on this image
# against a fresh database: healthy after ~1s on an idle machine, ~24s when the container gets a tenth of a CPU,
# and at a twentieth of a CPU the first probe that passed came ~85s after start. 15s was too short under load:
# Compose's `depends_on: service_healthy` then aborted the install. A long period costs nothing on a normal start:
# during it Docker probes every 5s (its default start interval) and the first success marks the container healthy.
HEALTHCHECK --interval=30s --timeout=5s --start-period=120s --retries=3 \
  CMD node -e "fetch('http://127.0.0.1:'+(process.env.PORT||3000)+'/api/health').then(r=>process.exit(r.ok?0:1)).catch(()=>process.exit(1))"

CMD ["node", "start.js"]
