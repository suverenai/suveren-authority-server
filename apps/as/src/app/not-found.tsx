import type { Metadata } from 'next';
import { NOINDEX } from '@/shared/seo';

export const metadata: Metadata = {
  title: 'Suveren - Page not found',
  robots: NOINDEX,
};

/*
 * Deliberately free of <Nav>: Nav reads cookies, and the root not-found is
 * rendered for every unmatched URL, including ones a crawler invented. Keeping
 * it dependency-free keeps the 404 cheap.
 *
 * Plain `<a>`, not `next/link`: these links can cross the web/AS zone
 * boundary once the apps split (split-plan §3).
 */
export default function NotFound() {
  return (
    <main className="container">
      <div className="page-header">
        <h1>Page not found</h1>
        <p>This page does not exist, or it moved.</p>
      </div>
      <div className="prose">
        <p>
          <a href="/">Back to the homepage</a> · <a href="/get-started">Get started</a> ·{' '}
          <a href="/security">Security</a>
        </p>
      </div>
    </main>
  );
}
