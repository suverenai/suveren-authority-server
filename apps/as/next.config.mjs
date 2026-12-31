/**
 * Authority Server next.config.
 *
 * This app now serves only its own routes (dashboard, admin, login,
 * register, get-started, setup, api-docs, profiles, r/[id], verify,
 * api/**). Everything else is the marketing site, apps/web. In production
 * both are served from the same host (suveren.ai): this config's
 * `rewrites().fallback` forwards any request that doesn't match one of this
 * app's own routes to `WEB_ORIGIN` (the deployed web app's origin) —
 * "fallback" rewrites only run after Next has already tried to match a page,
 * a public file, and a dynamic route and found none (verified against Next
 * 14.2.35: node_modules/next/dist/lib/load-custom-routes.js), so this app's
 * own routes always win first; nothing about them changes.
 *
 * `WEB_ORIGIN` is read at build time (Next.js bakes `next.config` values
 * into the build), so it must be set as a build-time env var wherever this
 * app is deployed together with a web app. Self-hosted / no `WEB_ORIGIN`:
 * there's nowhere to forward to, so unmatched paths just 404 through this
 * app's own router, and `/` redirects straight to `/login` rather than
 * showing a broken homepage.
 */
import { fileURLToPath } from 'node:url';
import { dirname, join } from 'node:path';

const WEB_ORIGIN = process.env.WEB_ORIGIN;

const APP_DIR = dirname(fileURLToPath(import.meta.url));
// apps/as → apps → workspace root (npm workspaces hoist this app's
// dependencies into the root node_modules — the trace root must cover that,
// or a standalone build silently omits them).
const WORKSPACE_ROOT = join(APP_DIR, '..', '..');

/** @type {import('next').NextConfig} */
const nextConfig = {
  // The app uses no next/image: the optimiser endpoint (/_next/image) is off.
  images: { unoptimized: true },

  // Item 9 (container): a self-contained `node server.js` output instead of
  // requiring the full node_modules tree + npm workspaces layout in the
  // image. `outputFileTracingRoot` must point at the workspace root, not
  // this app's own directory — verified: without it, a standalone build from
  // inside an npm-workspaces package cannot resolve modules hoisted to the
  // root node_modules and next build
  // prints "Next.js inferred your workspace root" pointing here anyway.
  output: 'standalone',
  outputFileTracingRoot: WORKSPACE_ROOT,

  // src/instrumentation.ts's register() — config validation at process start.
  // Next 15 runs instrumentation.ts without a flag (the former
  // `experimental.instrumentationHook` is gone and only produces a warning).

  async redirects() {
    if (!WEB_ORIGIN) {
      // No web app to forward to (self-hosted AS only) — send visitors
      // straight to sign-in instead of a homepage this app can't render.
      return [{ source: '/', destination: '/login', permanent: false }];
    }
    return [];
  },

  async rewrites() {
    if (!WEB_ORIGIN) {
      return { beforeFiles: [], afterFiles: [], fallback: [] };
    }
    return {
      beforeFiles: [],
      afterFiles: [],
      fallback: [
        // Homepage — not matched by the generic catch-all below (path-to-regexp
        // needs at least one segment for a named param; '/' has none).
        { source: '/', destination: `${WEB_ORIGIN}/` },
        // Web's own static assets, reached via its `assetPrefix` — see
        // apps/web/next.config.mjs for the matching self-rewrite.
        { source: '/web-assets/:path+', destination: `${WEB_ORIGIN}/web-assets/:path+` },
        // Everything else this app doesn't own. Never forward api/, r/,
        // verify/, dashboard, admin, or Next internals — those are always
        // this app's own, even if a page under them 404s.
        {
          source: '/:path((?!api/|r/|verify/|dashboard|admin|_next/).*)',
          destination: `${WEB_ORIGIN}/:path`,
        },
      ],
    };
  },

  async headers() {
    // Self-hosted noindex lives in src/middleware.ts, not here — next.config
    // is evaluated once at build/dev-startup time (see WEB_ORIGIN's comment
    // above), so a header conditioned on a setting here would only take
    // effect if that var was set at BUILD time, silently missing it for the
    // normal self-host flow of "one image, configure at `docker run`" (item
    // 9's Dockerfile). Confirmed by actually building without it and running
    // with the setting given at `docker run`: the header was absent.
    return [
      {
        // Allow cross-origin requests from agent/deploy demos
        source: '/api/:path*',
        headers: [
          { key: 'Access-Control-Allow-Origin', value: '*' },
          { key: 'Access-Control-Allow-Methods', value: 'GET, POST, PUT, DELETE, OPTIONS' },
          // X-GitHub-Token is intentionally absent: the external-token auth path
          // was removed (src/lib/auth.ts), so advertising the header would invite
          // callers to send a credential nothing reads.
          // Authorization is absent too: only the phone app's own origin may send it
          // across sites, and src/middleware.ts answers that origin's preflight itself
          // (SUVEREN_APP_ORIGIN, read per request). A bearer token is never sent
          // automatically, so no other page can use one; it just cannot ask.
          { key: 'Access-Control-Allow-Headers', value: 'Content-Type, X-API-Key' },
        ],
      },
      {
        // Baseline security headers for everything this app serves.
        source: '/:path*',
        headers: [
          { key: 'X-Content-Type-Options', value: 'nosniff' },
          {
            key: 'Strict-Transport-Security',
            value: 'max-age=63072000; includeSubDomains; preload',
          },
        ],
      },
      {
        // Referrer-Policy and X-Frame-Options for every path EXCEPT the routes that answer with a device-key page
        // (lib/device-keys/page-shell.ts, which sets same-origin and DENY itself). On these keys a header from here
        // and the route's own do not combine safely: Next 14 sent both values ("SAMEORIGIN" and "DENY"), and Next 15
        // REPLACES the route's value with this one (measured on `next start`, 15.5.31: /recover/app answered
        // SAMEORIGIN and strict-origin-when-cross-origin). So every such route is listed here; the test
        // next-config-headers.test.ts finds them by their import and fails when one is missing. Every other path
        // keeps exactly the values it had.
        source:
          '/:path((?!connect$|connect/signin$|recover$|recover/link$|recover/app$|api/connect/authorize$|api/devices/recovery/authorize$|api/devices/recovery/link$).*)',
        headers: [
          { key: 'Referrer-Policy', value: 'strict-origin-when-cross-origin' },
          { key: 'X-Frame-Options', value: 'SAMEORIGIN' },
        ],
      },
    ];
  },
};

export default nextConfig;
