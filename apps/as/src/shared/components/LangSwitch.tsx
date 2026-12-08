'use client';

import { usePathname, useSearchParams } from 'next/navigation';
import { localizedHref } from '../locales';
import type { Lang } from '../i18n';

/**
 * Language switcher.
 *
 * Renders real anchors, not buttons. As a `router.push` handler this was the
 * only route to the German pages, and it left them with no crawlable inbound
 * link anywhere on the site — indexable in theory (sitemap + hreflang), orphaned
 * in practice. The click still records NEXT_LOCALE so the suggestion banner
 * stops asking, but navigation now works without JavaScript.
 *
 * Plain `<a>`, not `next/link`: these links can cross the web/AS zone
 * boundary once the apps split (split-plan §3), so they must not rely on the
 * client router.
 */
export function LangSwitch({ currentLang }: { currentLang: Lang }) {
  const pathname = usePathname();
  // Keep the homepage's pricing version when switching language (/?pricing=yes ⇄ /de?pricing=yes).
  const keep = useSearchParams()?.get('pricing') === 'yes' ? '?pricing=yes' : '';

  function remember(lang: Lang) {
    document.cookie = `NEXT_LOCALE=${lang};path=/;max-age=${60 * 60 * 24 * 30};samesite=lax`;
  }

  return (
    <div className="lang-sw" aria-label="Language">
      <a
        href={localizedHref(pathname, 'en') + keep}
        hrefLang="en"
        className={`lang-btn${currentLang === 'en' ? ' lang-btn-active' : ''}`}
        aria-current={currentLang === 'en' ? 'true' : undefined}
        onClick={() => remember('en')}
      >
        EN
      </a>
      <a
        href={localizedHref(pathname, 'de') + keep}
        hrefLang="de"
        className={`lang-btn${currentLang === 'de' ? ' lang-btn-active' : ''}`}
        aria-current={currentLang === 'de' ? 'true' : undefined}
        onClick={() => remember('de')}
      >
        DE
      </a>
    </div>
  );
}
