/**
 * Next.js Edge Middleware — Authority Server.
 *
 * Two responsibilities:
 * 1. Dashboard auth guard — redirect to /login if no
 *    hap-session cookie. The pathname-header and pricing-home rewrite logic
 *    moved to apps/web/src/middleware.ts, since both only ever served
 *    web-owned routes.
 * 2. noindex unless SUVEREN_SEARCH_INDEXING=on, and the API's browser origins
 *    when SUVEREN_PUBLIC_URL is set (lib/settings.ts). This is deliberately
 *    NOT in next.config.mjs's headers(), even though that's where the
 *    baseline security headers live: next.config is evaluated once, at
 *    build/dev-startup time, and its return value is baked into
 *    routes-manifest.json — exactly like WEB_ORIGIN's comment already
 *    documents. Confirmed by actually building an image without
 *    the setting and running it with `-e <setting>`
 *    (the normal "one image, configure at `docker run`" self-host flow,
 *    the Dockerfile in this repo): the header was silently absent. Middleware code
 *    runs per-request and reads `process.env` at that time, so it is the one
 *    place this can be a true runtime setting like everything else in
 *    lib/config.ts. The matcher is broadened from '/dashboard' to
 *    everything (excluding Next's own static/image internals) to cover
 *    every response, not just the dashboard guard's original scope.
 */

import { NextRequest, NextResponse } from 'next/server';
import { middlewareRedirect } from '@/lib/relative-redirect';
import { parseAppOrigin } from '@/lib/device-keys/app-origin';
import { runtimePublicOrigin, searchIndexingNow } from '@/lib/settings';

/**
 * CORS for the phone app: `Authorization` may be sent across sites by the app's own
 * origin only. next.config answers every other origin's preflight with `Content-Type, X-API-Key`; here the
 * app's preflight is answered whole, with that origin echoed (never `*`) and `Vary: Origin`. Nothing is
 * answered while `SUVEREN_DEVICE_KEYS` is not `on`, or `SUVEREN_APP_ORIGIN` is unset or not a bare origin. A simple request is not a preflight:
 * its response keeps `Access-Control-Allow-Origin: *` from next.config.
 */
function appOriginOf(request: NextRequest): string | null {
  if (process.env.SUVEREN_DEVICE_KEYS !== 'on') return null;
  if (!request.nextUrl.pathname.startsWith('/api/')) return null;
  const app = parseAppOrigin(process.env.SUVEREN_APP_ORIGIN);
  const origin = request.headers.get('origin');
  return app && origin && origin === app.origin ? app.origin : null;
}

function appPreflight(request: NextRequest): NextResponse | null {
  if (request.method !== 'OPTIONS') return null;
  const origin = appOriginOf(request);
  if (!origin) return null;
  const app = { origin };
  return new NextResponse(null, {
    status: 204,
    headers: {
      'Access-Control-Allow-Origin': app.origin,
      'Access-Control-Allow-Methods': 'GET, POST, PUT, DELETE, OPTIONS',
      'Access-Control-Allow-Headers': 'Content-Type, X-API-Key, Authorization',
      'Access-Control-Expose-Headers': 'Retry-After',
      'Access-Control-Max-Age': '600',
      Vary: 'Origin',
    },
  });
}

export function middleware(request: NextRequest) {
  const { pathname } = request.nextUrl;

  const preflight = appPreflight(request);
  if (preflight) return preflight;

  if (pathname.startsWith('/dashboard')) {
    const sessionCookie = request.cookies.get('hap-session');
    if (!sessionCookie) {
      // Absolute, never relative: Next's middleware wrapper throws on a relative Location (lib/relative-redirect.ts).
      return middlewareRedirect(request, '/login');
    }
  }

  const response = NextResponse.next();
  // The app reads Retry-After on a 429 (cross-site, a response header is hidden unless exposed).
  if (appOriginOf(request)) response.headers.set('Access-Control-Expose-Headers', 'Retry-After');
  if (!searchIndexingNow()) response.headers.set('X-Robots-Tag', 'noindex');
  // SUVEREN_PUBLIC_URL set (the address is given at start, a company's server behind its own proxy): the API answers
  // browsers only from that address and the phone app. Unset (an address fixed at build, NEXT_PUBLIC_SITE_URL, as on
  // Vercel): next.config's `Access-Control-Allow-Origin: *` stays.
  if (process.env.SUVEREN_PUBLIC_URL) {
    // next.config sends `Access-Control-Allow-Origin: *` on /api (fixed at build time) and Next
    // re-applies it after middleware, so it cannot be deleted from here (verified against a real
    // `next start`: a deleted header came back as `*`). It can be overwritten: the allowed origins
    // (the public address, the phone app) get themselves echoed; everyone else gets the public
    // address, which no other site matches, so the browser refuses to hand them the response.
    // Never the string "null": a sandboxed page sends exactly that as its origin.
    if (pathname.startsWith('/api/')) {
      const origin = request.headers.get('origin');
      const pub = runtimePublicOrigin();
      // The phone app's origin counts only while device keys are on (the same rule as appOriginOf).
      const allowed = [pub, appOriginOf(request)];
      response.headers.set('Access-Control-Allow-Origin', origin && allowed.includes(origin) ? origin : (pub ?? 'https://invalid.invalid'));
      // The value depends on the request's Origin, so a shared cache must key on it. Verified against a real
      // `next build` + `next start`: on Next 14.2.35 Next's own `Vary: RSC, Next-Router-State-Tree, ...`
      // replaced this value on route-handler answers; on Next 15.5.31 both arrive (`vary: Origin` and Next's
      // own). Either way API answers also carry `Cache-Control: no-store`, so no shared cache can serve one
      // origin's answer to another. On Next 15 this value REPLACES a route's own Cache-Control (a header set here
      // wins over the route handler's, next/dist/server/send-response.js), so the event stream gets its
      // `no-transform` here too: a compressing proxy must not buffer it.
      response.headers.set('Cache-Control', pathname === '/api/events' ? 'no-store, no-transform' : 'no-store');
      const vary = response.headers.get('Vary');
      if (!vary) response.headers.set('Vary', 'Origin');
      else if (!vary.split(',').some((v) => v.trim().toLowerCase() === 'origin' || v.trim() === '*')) response.headers.set('Vary', `${vary}, Origin`);
    }
  }
  return response;
}

export const config = {
  matcher: ['/((?!_next/static|_next/image|favicon.ico).*)'],
};
