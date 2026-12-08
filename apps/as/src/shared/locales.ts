/**
 * Locale routing facts, shared by server metadata and the client language
 * switcher.
 *
 * Deliberately dependency-free: LangSwitch is a client component, and importing
 * this from `ai-context` would ship the whole AI_CONTEXT payload to the browser.
 */

export type Lang = 'en' | 'de';

/** Paths that exist in both languages. The German twin is always `/de` + path. */
export const LOCALIZED_PATHS = [
  '/',
  '/it',
  '/security',
  '/terms',
  '/privacy',
] as const;

export function isLocalized(path: string): boolean {
  return (LOCALIZED_PATHS as readonly string[]).includes(path);
}

/**
 * Unlisted previews that also exist in both languages. Only the language switch
 * uses these; they stay out of LOCALIZED_PATHS on purpose, because that list
 * feeds the sitemap's and the metadata's hreflang, and the previews are noindex.
 */
const SWITCH_ONLY_PATHS = ['/preview/pricing', '/suveren-coach'];

/** Strip a leading `/de` to get the canonical English path. */
export function toEnglishPath(pathname: string): string {
  return pathname.replace(/^\/de(?=\/|$)/, '') || '/';
}

/**
 * Where the language switch should point.
 *
 * Unmirrored pages fall back to the locale root rather than 404ing, which is
 * also why they claim no hreflang: there is no translation to point at.
 */
export function localizedHref(pathname: string, lang: Lang): string {
  const base = toEnglishPath(pathname);
  if (!isLocalized(base) && !SWITCH_ONLY_PATHS.includes(base)) return lang === 'de' ? '/de' : '/';
  if (lang === 'en') return base;
  return base === '/' ? '/de' : `/de${base}`;
}
