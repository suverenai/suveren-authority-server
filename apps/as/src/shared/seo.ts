import type { Metadata } from 'next';
import { SITE_URL } from './config';
import { isLocalized } from './locales';

/**
 * Per-page canonical and hreflang wiring.
 *
 * Two rules this exists to enforce:
 *
 * 1. Every indexable page states its own canonical URL. Without one, `/?track=team`
 *    and `/` are two pages to a crawler, and the ranking signals split between them.
 * 2. hreflang is only claimed where a translation actually exists. Pointing
 *    `de` at a page that renders English is worse than claiming nothing.
 */

/** Absolute URL for a site-relative path. */
export function canonicalUrl(path: string): string {
  const clean = path === '/' ? '/' : `/${path.replace(/^\/+|\/+$/g, '')}`;
  return `${SITE_URL}${clean}`;
}

/**
 * Canonical + hreflang for a page.
 *
 * @param path      the English path (`/it`), even when describing the German twin
 * @param lang      which language this page renders
 */
export function alternates(path: string, lang: 'en' | 'de' = 'en'): Metadata['alternates'] {
  const enPath = path === '/' ? '/' : path;
  const dePath = path === '/' ? '/de' : `/de${path}`;
  const self = lang === 'de' ? dePath : enPath;

  if (!isLocalized(path)) {
    // English-only page: state the canonical, claim no translation.
    return { canonical: canonicalUrl(self) };
  }

  return {
    canonical: canonicalUrl(self),
    languages: {
      en: canonicalUrl(enPath),
      de: canonicalUrl(dePath),
      // Tells the crawler which version to serve when no language matches.
      'x-default': canonicalUrl(enPath),
    },
  };
}

/** Pages that must never be indexed (app surfaces, per-action receipts). */
export const NOINDEX: Metadata['robots'] = {
  index: false,
  follow: true,
  googleBot: { index: false, follow: true },
};
