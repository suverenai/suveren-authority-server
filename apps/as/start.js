'use strict';
/**
 * Container entry point (self-hosted image only; Vercel never runs this). Starts the phone app's static
 * server when SUVEREN_APP_ORIGIN is set (device keys on), then hands over to Next's standalone server.
 * If either server stops, the process exits non-zero so the container restarts.
 */
const path = require('node:path');

function fatal(msg) {
  console.error(`[suveren] ${msg}`);
  process.exit(1);
}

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
  created.server.on('error', (e) => fatal(`phone app server failed: ${e.message}`));
  created.server.on('close', () => fatal('phone app server closed'));
  created.server.listen(port, process.env.SUVEREN_APP_HOST || '0.0.0.0', () => {
    console.log(`[suveren] phone app served on port ${port}` + (created.metaFilled ? '' : ' (this build has no suveren-as-url tag: the app uses its built-in address)'));
  });
} else {
  console.log('[suveren] phone app not served (SUVEREN_APP_ORIGIN is not set)');
}

// Next's standalone server (a crash of it ends the process non-zero by itself).
require('./server.js');
