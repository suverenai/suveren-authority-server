import { NextResponse } from 'next/server';
import { runtimePublicOrigin } from './settings';

/**
 * A redirect to one of this Authority Server's own pages with a RELATIVE Location (`/login?…`): the browser keeps the scheme and
 * host it used. Behind a TLS-terminating reverse proxy (a self-hosted install) Next's own `request.url` is `http://host`, so a
 * redirect built from it sent people to plain http on the proxy's https port. Never built from forwarded headers.
 *
 * `path` must be a path on this server (starts with one `/`); anything else is refused, so an open redirect cannot slip in.
 */
export function relativeRedirect(path: string, status: 302 | 303 | 307 | 308 = 307): NextResponse {
  if (!path.startsWith('/') || path.startsWith('//') || path.includes('\\')) throw new Error(`relativeRedirect: not a local path: ${path}`);
  return new NextResponse(null, { status, headers: { Location: path } });
}

/**
 * The same redirect for the MIDDLEWARE, with an ABSOLUTE Location. Next's middleware wrapper (next 14.2,
 * dist/server/web/adapter.js) parses every middleware Location with `new NextURL(location)` and no base, so a relative
 * Location throws "Invalid URL" and the request fails with a 500. Route handlers do not pass through that wrapper and keep
 * `relativeRedirect`.
 *
 * SUVEREN_PUBLIC_URL set: its origin, the address the operator configured. The request's own host cannot be used
 * there: the standalone server (the image's `node server.js`) gives the middleware the address it LISTENS on
 * (`0.0.0.0:3000`), not the one the browser asked for, so a signed-out /dashboard was sent to
 * `https://0.0.0.0:3000/login`. No client header (Host, X-Forwarded-*) is read. Set but not an http(s) address: the
 * redirect throws (a 500) rather than point the browser at the listen address (validateConfig refuses it at start).
 *
 * SUVEREN_PUBLIC_URL unset (an address given at build, NEXT_PUBLIC_SITE_URL, as on Vercel): the host is the one the
 * browser asked for (the request's Host). The scheme is https, except for loopback hosts (localhost, 127.0.0.1,
 * [::1]), which stay http — the same rule the gateway applies to an Authority Server address.
 */
export function middlewareRedirect(request: { nextUrl: URL }, path: string, status: 302 | 303 | 307 | 308 = 307): NextResponse {
  if (!path.startsWith('/') || path.startsWith('//') || path.includes('\\')) throw new Error(`middlewareRedirect: not a local path: ${path}`);
  let base: string;
  if (process.env.SUVEREN_PUBLIC_URL) {
    const origin = runtimePublicOrigin();
    if (!origin) throw new Error('middlewareRedirect: SUVEREN_PUBLIC_URL is not a valid address');
    base = origin;
  } else {
    const host = request.nextUrl.host;
    const scheme = isLoopbackHost(request.nextUrl.hostname) ? 'http' : 'https';
    base = `${scheme}://${host}`;
  }
  return new NextResponse(null, { status, headers: { Location: new URL(path, base).toString() } });
}

function isLoopbackHost(hostname: string): boolean {
  const h = hostname.replace(/^\[|\]$/g, '').toLowerCase();
  return h === 'localhost' || h === '127.0.0.1' || h === '::1';
}

/** The path and query of a URL built against a dummy base, for redirects assembled with URLSearchParams. */
export function localPath(url: URL): string {
  return `${url.pathname}${url.search}`;
}
