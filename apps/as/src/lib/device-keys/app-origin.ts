/**
 * The phone app's own address (device-keys plan 3.2 rule 2a, DEC-2: `https://approve.suveren.ai`).
 *
 * Read per request from `SUVEREN_APP_ORIGIN` (no default: an Authority Server that was not told the
 * address admits no phone, rather than guessing one). Scheme and host only, no path. `http` is accepted
 * for `localhost` and `127.0.0.1` alone (the dev and test lanes): refused when NODE_ENV is `production` unless
 * `SUVEREN_ALLOW_HTTP_LOCAL_ORIGINS=1` (never where `SUVEREN_DEPLOYMENT=production`); everything else must be `https`.
 *
 * The origin is what a passkey registration must have been made at (`clientDataJSON.origin`); its host is
 * the relying-party id the passkey is bound to. The same origin is the only one that may send an
 * `Authorization` header across sites (CORS, middleware.ts).
 */

export interface AppAddress {
  origin: string;
  rpId: string;
}

/** Parse a configured value; null when it is not a bare origin. Exported for the middleware and the tests. */
export function parseAppOrigin(raw: string | undefined): AppAddress | null {
  const v = (raw ?? '').trim();
  if (!v) return null;
  let u: URL;
  try {
    u = new URL(v);
  } catch {
    return null;
  }
  const local = u.hostname === 'localhost' || u.hostname === '127.0.0.1';
  // http on localhost is for the dev and test lanes only: in a production process it is not an app address.
  if (u.protocol !== 'https:' && !(u.protocol === 'http:' && local && httpLocalAllowed())) return null;
  if (u.username || u.password || u.search || u.hash || (u.pathname !== '/' && u.pathname !== '')) return null;
  if (u.origin === 'null') return null;
  return { origin: u.origin, rpId: u.hostname };
}

/**
 * Whether `http://localhost` / `http://127.0.0.1` may be an address. `next build` inlines `process.env.NODE_ENV` as
 * "production" into the built server, so a built AS (`next start`: the e2e suite, Rehearsal lanes) never saw the
 * development value. A built AS on a test lane therefore opts in at runtime with `SUVEREN_ALLOW_HTTP_LOCAL_ORIGINS=1`;
 * the opt-in is ignored on a deployment that declares itself production with `SUVEREN_DEPLOYMENT=production` — a
 * provider-neutral setting (DEC-108; it replaced a hosting provider's own environment variable). Set it on every
 * production Authority Server (suveren.ai and self-hosted ones) as defence in depth: the opt-in is never set there
 * anyway, so production behaves exactly as before.
 */
function httpLocalAllowed(): boolean {
  if (process.env.NODE_ENV !== 'production') return true;
  return process.env.SUVEREN_ALLOW_HTTP_LOCAL_ORIGINS === '1' && process.env.SUVEREN_DEPLOYMENT !== 'production';
}

/** The configured app address, or null. */
export function appAddress(): AppAddress | null {
  return parseAppOrigin(process.env.SUVEREN_APP_ORIGIN);
}
