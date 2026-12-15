/**
 * Canonical origin, used by canonical tags, hreflang, robots.txt, sitemap.xml
 * and the JSON-LD @id graph.
 *
 * Preview deployments must not advertise production URLs: a preview that emits
 * `Sitemap: https://www.suveren.ai/sitemap.xml` invites the crawler to treat
 * throwaway builds as canonical. Production keeps the fixed host so the value
 * never depends on which alias served the request.
 *
 * The Authority Server's own copy (src/shared/ holds everything this app used
 * to import from packages/shared, so the app builds without it).
 */
export const SITE_URL = (() => {
  // 1. SUVEREN_PUBLIC_URL, a run-time setting read only on the server (a company's server; one image, each company's
  //    own address). 2. NEXT_PUBLIC_SITE_URL, fixed at build (a Vercel deployment). 3. A Vercel preview's own
  //    address. 4. The deprecated SUVEREN_EDITION=master: the address suveren.ai used before it was a setting.
  // Otherwise a localhost placeholder that only keeps `next build` and local runs importable: validateConfig
  // (lib/config.ts) refuses to start a production server without an address.
  const own = process.env.SUVEREN_PUBLIC_URL;
  if (own) return own.replace(/\/$/, '');
  if (process.env.SUVEREN_EDITION === 'self-hosted') return 'http://localhost:4100';
  const explicit = process.env.NEXT_PUBLIC_SITE_URL;
  if (explicit) return explicit.replace(/\/$/, '');
  if (process.env.VERCEL_ENV === 'preview' && process.env.VERCEL_URL) {
    return `https://${process.env.VERCEL_URL}`;
  }
  if (process.env.SUVEREN_EDITION === 'master') return 'https://www.suveren.ai';
  return 'http://localhost:4100';
})();

/** True when SITE_URL is a configured address, not the localhost placeholder (validateConfig asks this). */
export const SITE_URL_CONFIGURED =
  !!process.env.SUVEREN_PUBLIC_URL ||
  (process.env.SUVEREN_EDITION !== 'self-hosted' &&
    (!!process.env.NEXT_PUBLIC_SITE_URL ||
      (process.env.VERCEL_ENV === 'preview' && !!process.env.VERCEL_URL) ||
      process.env.SUVEREN_EDITION === 'master'));
