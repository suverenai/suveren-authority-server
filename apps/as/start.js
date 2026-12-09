'use strict';
/**
 * Container entry point (self-hosted image only; Vercel never runs this). Starts the phone app's static
 * server when SUVEREN_APP_ORIGIN is set (device keys on), then hands over to Next's standalone server.
 * If either server stops, the process exits non-zero so the container restarts.
 *
 * Self-hosted edition (SUVEREN_EDITION=self-hosted): before any server listens it checks the configuration,
 * refuses a database that is ahead of this image (a migration this image does not know), and applies pending
 * migrations (dist-runtime/boot.js, built from src/selfhost by scripts/build-runtime.mjs). Once the servers
 * listen it starts the in-process scheduler (the hosted edition has no cron; see src/selfhost/scheduler.ts).
 */
const path = require('node:path');

function fatal(msg) {
  console.error(`[suveren] ${msg}`);
  process.exit(1);
}

const selfHosted = process.env.SUVEREN_EDITION === 'self-hosted';

function startServers() {
  if (process.env.SUVEREN_APP_ORIGIN) {
    const { createAppServer } = require('./app-server.js');
    const dir = process.env.SUVEREN_APP_DIR || path.join(__dirname, '..', '..', 'approve-dist');
    const port = Number(process.env.SUVEREN_APP_PORT || 3001);
    if (!Number.isInteger(port) || port < 1 || port > 65535) fatal(`SUVEREN_APP_PORT is not a port: ${process.env.SUVEREN_APP_PORT}`);
    if (!process.env.SUVEREN_PUBLIC_URL) fatal('SUVEREN_PUBLIC_URL is required to serve the phone app (it names the Authority Server to the app)');
    let created;
    try {
      created = createAppServer({ dir, asUrl: process.env.SUVEREN_PUBLIC_URL });
    } catch (e) {
      fatal(`phone app not served: ${e && e.message ? e.message : e} (dir ${dir})`);
    }
    // Without the suveren-as-url tag the app would talk to its built-in address (the hosted suveren.ai), not this
    // server: a phone would be paired against the wrong Authority Server. Refuse rather than serve that.
    if (!created.metaFilled) fatal(`phone app not served: this build has no suveren-as-url tag, so it would use its built-in address instead of ${process.env.SUVEREN_PUBLIC_URL} (use a phone app built from a gateway release that has the tag, or unset SUVEREN_APP_ORIGIN)`);
    created.server.on('error', (e) => fatal(`phone app server failed: ${e.message}`));
    created.server.on('close', () => fatal('phone app server closed'));
    created.server.listen(port, process.env.SUVEREN_APP_HOST || '0.0.0.0', () => {
      console.log(`[suveren] phone app served on port ${port}`);
    });
  } else {
    console.log('[suveren] phone app not served (SUVEREN_APP_ORIGIN is not set)');
  }

  // Next's standalone server (a crash of it ends the process non-zero by itself).
  require('./server.js');
}

if (!selfHosted) {
  startServers();
} else {
  let runtime;
  try {
    runtime = require('./dist-runtime/boot.js');
  } catch (e) {
    fatal(`the self-hosted runtime is missing from this image (dist-runtime/boot.js): ${e && e.message ? e.message : e}`);
  }
  runtime.migrateAtStart().then(
    (r) => {
      console.log(r.applied.length === 0
        ? `[suveren] database is current (${r.total} migrations)`
        : `[suveren] applied ${r.applied.length} migration${r.applied.length === 1 ? '' : 's'}: ${r.applied.join(', ')}`);
      startServers();
      runtime.startScheduler();
    },
    (e) => {
      // A configuration error already lists every problem; the schema guard is one line; anything else is the cause.
      const msg = e && e.message ? e.message : String(e);
      if (/^\[AS\] Refusing to start/.test(msg)) console.error(msg);
      else fatal(msg.replace(/^\[AS\] /, ''));
      process.exit(1);
    },
  );
}
