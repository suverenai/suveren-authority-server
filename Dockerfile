# Suveren Authority Server — self-hosted container (doc/self-hosted-as.md §6/§9).
#
# Builds apps/as, the only workspace in this repo. The RUNTIME image below
# copies only `apps/as`'s standalone output plus its own public/ and
# bundled-profiles/. No node_modules tree, no .git, no secrets ever reach it.
#
# `output: 'standalone'` (apps/as/next.config.mjs) + `outputFileTracingRoot`
# (workspace root — required so tracing can follow into the hoisted root
# node_modules; see that file's comments) produce a self-contained `node server.js` — no npm install
# needed in the final stage.

# ---- deps: install once, cached while source changes ----------------------
FROM node:22-alpine AS deps
WORKDIR /repo
COPY package.json package-lock.json ./
COPY apps/as/package.json apps/as/package.json
RUN npm ci

# ---- builder: full source, build apps/as only ------------------------------
FROM deps AS builder
WORKDIR /repo
COPY . .
ENV NEXT_TELEMETRY_DISABLED=1
# This image is the self-hosted edition. Saying so at BUILD time makes Next render every page per request
# (src/app/layout.tsx), so no page, the 404 page included, is built with a fixed address: the company's
# address (SUVEREN_PUBLIC_URL) is only given when the container starts. The runner stage sets nothing of
# this: SUVEREN_EDITION is still chosen at `docker run`.
ENV SUVEREN_EDITION=self-hosted
# No SUVEREN_DB_URL/SP_PRIVATE_KEY/etc. needed here: every route/layout that
# touches Postgres is `export const dynamic = 'force-dynamic'` (see e.g.
# api/as/pubkey/route.ts), so `next build` never statically probes them and
# never connects to a database — those checks only apply to the running
# server, not `next build`. keys.ts's NEXT_PHASE guard is the equivalent for
# the signing key.
RUN npm run build --workspace=apps/as

# ---- runner: the actual production image -----------------------------------
FROM node:22-alpine AS runner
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

USER suveren
WORKDIR /app/apps/as
EXPOSE 3000

HEALTHCHECK --interval=30s --timeout=5s --start-period=15s --retries=3 \
  CMD node -e "fetch('http://127.0.0.1:'+(process.env.PORT||3000)+'/api/health').then(r=>process.exit(r.ok?0:1)).catch(()=>process.exit(1))"

CMD ["node", "server.js"]
