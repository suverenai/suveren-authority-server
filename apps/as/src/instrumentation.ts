/**
 * Next.js instrumentation hook (experimental.instrumentationHook in
 * next.config.mjs) — register() runs once at process start, before any
 * request is served, for both `next start` (base-server.js prepareImpl,
 * `!dev` gated) and `next dev` (next-dev-server.js's own
 * runInstrumentationHookIfAvailable — verified against next@14.2.35 in both
 * files). It does NOT run during `next build` (build has no request path to
 * gate); config.ts's own NEXT_PHASE guard is the belt to this suspenders.
 *
 * One job: refuse to start with a clear, complete message if this install's
 * configuration is broken — "the server checks its
 * config at start, refusing to start with a clear message if something is
 * missing."
 *
 * `process.exit(1)` is required here, not optional: a rejection from
 * register() does NOT crash the process on its own. Verified against
 * next@14.2.35 (node_modules/next/dist/server/next-server.js
 * `prepareImpl()`): the caller that awaits `instrumentationHook.register()`
 * catches the rejection, logs "Failed to prepare server Error: …", and the
 * process keeps running — `next start` stays up and serves 500 on every
 * request (reproduced: `NODE_ENV=production npx next start` with no key/store
 * configured logged the refusal message once, then kept answering
 * GET /api/health with a 500 indefinitely). That defeats the entire point of
 * "refuses to start": a container/systemd/Vercel supervisor sees a running,
 * "successful" process, not a crash to restart-loop or alert on. Exiting
 * ourselves is the only way this AS's own instrumentation code can make
 * "refuses to start" actually mean the process is gone.
 *
 * Cannot fire during `next build`: register() is only ever invoked from
 * prepareImpl()/next-dev-server.js's server-startup path (see the file
 * paths above) — `next build` never constructs a request-serving server
 * instance, so this file's code never runs there at all (not merely
 * guarded — there is no call site). config.ts's own NEXT_PHASE guard
 * inside validateConfig() is a second, independent belt for the same
 * reason WEB_ORIGIN's build-time-vs-runtime comment elsewhere in this app
 * treats "verified, not assumed" as the standard: if some future Next
 * version ever did construct a server during build, the guard still holds.
 *
 * Vercel/serverless: the hook runs once per cold start of a new function
 * instance, in-process, before that instance serves its first request — an
 * exit here kills only that instance's cold start, which the platform
 * retries/reports on same as any other boot failure. It has no way to run
 * unless SP_PRIVATE_KEY/SUVEREN_SIGNING_KEY_FILE or SUVEREN_DB_URL are
 * actually missing in production, which suveren.ai's deployment has set
 * today — so this cannot fire there.
 */
export async function register() {
  if (process.env.NEXT_RUNTIME === 'nodejs') {
    const { validateConfig } = await import('./lib/config');
    try {
      validateConfig();
    } catch (err) {
      console.error((err as Error).message);
      process.exit(1);
    }
    await checkCompanyMode();
  }
}

/**
 * The fail-safe for the one-company default (lib/company-mode-guard.ts): a one-company server on a database with
 * Personal workspaces exits, like a configuration error. Skipped without a database setting and during a build.
 * A database that cannot be reached here is logged and left to the requests, which fail on it visibly anyway:
 * this check is about a missing setting, not about an outage.
 */
async function checkCompanyMode(): Promise<void> {
  if (!process.env.SUVEREN_DB_URL || process.env.NEXT_PHASE === 'phase-production-build') return;
  const { assertCompanyModeMatchesData, CompanyModeMismatchError } = await import('./lib/company-mode-guard');
  const { getDb } = await import('./lib/db');
  try {
    await assertCompanyModeMatchesData(getDb());
  } catch (err) {
    const msg = (err as Error).message;
    if (err instanceof CompanyModeMismatchError) {
      console.error(msg);
      process.exit(1);
      return;
    }
    console.error(`[AS] Could not check the company mode against the database at start: ${msg}`);
  }
}
