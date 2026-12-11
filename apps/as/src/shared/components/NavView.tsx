import { BrandMark } from './BrandMark';
import { ThemeToggle } from './ThemeToggle';
import { MobileMenu } from './MobileMenu';
import { LangSwitch } from './LangSwitch';
import { ShareButton } from './ShareButton';
import { t, type Lang } from '../i18n';

/**
 * Presentational nav. `Nav` (AS) resolves `hasSession` /
 * `firstName` via the session store; `WebNav` (web) only checks cookie
 * presence and always passes `firstName={null}`. Both call this with the
 * resolved `brand` label.
 *
 * Plain `<a>`, not `next/link`, for every link target that can cross the
 * web/AS zone boundary once the apps split (`/`, `/login`, `/dashboard`,
 * `/get-started`) — this component renders on both sides of that boundary.
 */
export function NavView({
  lang = 'en',
  context = 'public',
  hasSession,
  firstName,
  brand,
  companySite = false,
}: {
  lang?: Lang;
  context?: 'public' | 'dashboard';
  hasSession: boolean;
  firstName: string | null;
  brand: string;
  /** A company's server, not Suveren's product site (only the share popup's brand line changes). Default false = the product site, unchanged. */
  companySite?: boolean;
}) {
  const signOutLabel = firstName ? `Sign out (${firstName})` : 'Sign out';
  const homeHref = lang === 'de' ? '/de' : '/';

  return (
    <nav className="nav">
      <a href={homeHref} className="nav-brand">
        <BrandMark size={24} />
        {brand}
        {context === 'dashboard' && (
          <span className="version-badge">Authority Server</span>
        )}
      </a>

      {hasSession && (
        <ul className="nav-links">
          {context === 'dashboard' ? (
            <li><a href="/get-started">Gateway setup</a></li>
          ) : (
            <li><a href="/dashboard">Dashboard</a></li>
          )}
        </ul>
      )}

      <div className="nav-right">
        {!hasSession && <LangSwitch currentLang={lang} />}
        {!hasSession && (
          <a href="/login" className="btn btn-sm btn-secondary">{t('nav.signin', lang)}</a>
        )}
        <ThemeToggle />
        {hasSession && (
          <form action="/api/auth/logout" method="POST" style={{ display: 'inline' }}>
            <button type="submit" className="btn btn-sm btn-secondary">{signOutLabel}</button>
          </form>
        )}
      </div>

      {/* The prop is passed only when true, so the hosted page (including the props React sends to the browser) stays byte-identical. */}
      <ShareButton {...(companySite ? { companySite: true } : {})} />

      <MobileMenu>
        {hasSession && (
          context === 'dashboard'
            ? <a href="/get-started">Gateway setup</a>
            : <a href="/dashboard">Dashboard</a>
        )}
        {!hasSession && (
          <a href="/login" className="mobile-menu-link">{t('nav.signin', lang)}</a>
        )}
        {hasSession && (
          <form action="/api/auth/logout" method="POST">
            <button type="submit" className="mobile-menu-link">{signOutLabel}</button>
          </form>
        )}
        {/* Language and theme on one row; clicks here do not close the menu */}
        <div className="mobile-menu-tools">
          {!hasSession ? <LangSwitch currentLang={lang} /> : <span />}
          <ThemeToggle />
        </div>
      </MobileMenu>
    </nav>
  );
}
