/**
 * Next.js instrumentation hook (stable in Next 15, no config flag; Next 14
 * needed experimental.instrumentationHook) — register() runs once at process start, before any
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
 * retries/reports on same as any other boot failure. It fires there when a
 * required setting is missing (lib/config.ts validateConfig) or when the
 * company mode does not match the database (lib/company-mode-guard.ts): a
 * deployment without its settings fails visibly instead of changing how it
 * behaves.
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
    // Imported only here: this file is also compiled for the Edge runtime, which has no database driver.
    const { checkCompanyModeAtStart } = await import('./lib/company-mode-guard');
    await checkCompanyModeAtStart();
  }
}
