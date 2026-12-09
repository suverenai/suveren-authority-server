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
  // Self-hosted: SUVEREN_PUBLIC_URL, a run-time setting read only on the server. NEXT_PUBLIC_SITE_URL is
  // NOT used here: Next inlines it into the build, so one image could never take each company's address.
  // validateConfig refuses to start without SUVEREN_PUBLIC_URL; the localhost placeholder only keeps
  // `next build` and local runs importable. Never suveren.ai.
  if (process.env.SUVEREN_EDITION === 'self-hosted') {
    const own = process.env.SUVEREN_PUBLIC_URL;
    return own ? own.replace(/\/$/, '') : 'http://localhost:4100';
  }
  const explicit = process.env.NEXT_PUBLIC_SITE_URL;
  if (explicit) return explicit.replace(/\/$/, '');
  if (process.env.VERCEL_ENV === 'preview' && process.env.VERCEL_URL) {
    return `https://${process.env.VERCEL_URL}`;
  }
  return 'https://www.suveren.ai';
})();
