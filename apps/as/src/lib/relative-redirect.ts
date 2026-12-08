import { NextResponse } from 'next/server';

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
 * The host is the one the browser asked for (the request's Host). The scheme is https, except for loopback hosts
 * (localhost, 127.0.0.1, [::1]), which stay http — the same rule the gateway applies to an Authority Server address. So
 * behind a TLS-terminating reverse proxy (Next sees http://host) the browser is still sent to https, and no forwarded
 * header is read. A self-hosted AS on a non-loopback host is served over https (the gateway refuses anything else).
 */
export function middlewareRedirect(request: { nextUrl: URL }, path: string, status: 302 | 303 | 307 | 308 = 307): NextResponse {
  if (!path.startsWith('/') || path.startsWith('//') || path.includes('\\')) throw new Error(`middlewareRedirect: not a local path: ${path}`);
  const host = request.nextUrl.host;
  const scheme = isLoopbackHost(request.nextUrl.hostname) ? 'http' : 'https';
  return new NextResponse(null, { status, headers: { Location: new URL(path, `${scheme}://${host}`).toString() } });
}

function isLoopbackHost(hostname: string): boolean {
  const h = hostname.replace(/^\[|\]$/g, '').toLowerCase();
  return h === 'localhost' || h === '127.0.0.1' || h === '::1';
}

/** The path and query of a URL built against a dummy base, for redirects assembled with URLSearchParams. */
export function localPath(url: URL): string {
  return `${url.pathname}${url.search}`;
}
