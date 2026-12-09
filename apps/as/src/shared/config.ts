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
  const explicit = process.env.NEXT_PUBLIC_SITE_URL;
  if (explicit) return explicit.replace(/\/$/, '');
  if (process.env.VERCEL_ENV === 'preview' && process.env.VERCEL_URL) {
    return `https://${process.env.VERCEL_URL}`;
  }
  // Self-hosted: never advertise suveren.ai. The operator sets NEXT_PUBLIC_SITE_URL (validateConfig
  // refuses to start without it); this placeholder only keeps `next build` and local runs importable.
  if (process.env.SUVEREN_EDITION === 'self-hosted') return 'http://localhost:4100';
  return 'https://www.suveren.ai';
})();
