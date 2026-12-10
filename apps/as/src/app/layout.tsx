import type { Metadata } from 'next';
import { unstable_noStore as noStore } from 'next/cache';
import { Footer } from '@/shared/components/Footer';
import { SITE_URL } from '@/shared/config';
import { isSelfHosted } from '@/lib/config';
import '@/shared/globals.css';

// This app is now dashboard/admin/API only (split-plan Commit C) — English
// only, no locale detection needed, so <html lang> is a constant rather than
// something read from a request header.
const TITLE = 'Suveren - Let your people delegate their routine to AI';
const DESCRIPTION =
  "Less routine, more time for the work customers pay for. Only what your people authorise reaches your systems; a coach makes sure they delegate.";
// Self-hosted (approved 2026-12-10): a company's own server carries no sales copy — this title and no description.
const SELF_HOSTED_TITLE = 'Suveren - Authority Server';

/**
 * A function, not a constant, so a self-hosted install can opt out of build-time rendering: its public
 * address (SUVEREN_PUBLIC_URL) is only known when the server starts, and a page rendered at build (the
 * 404 page) would carry whatever the build saw. `noStore()` makes every page render per request there.
 * The Docker image builds with SUVEREN_EDITION=self-hosted for exactly this. Hosted: unchanged.
 */
export function generateMetadata(): Metadata {
  if (isSelfHosted) {
    noStore();
    return selfHostedMetadata();
  }
  return {
    metadataBase: new URL(SITE_URL),
    title: TITLE,
    description: DESCRIPTION,
    applicationName: 'Suveren',
    openGraph: {
      type: 'website',
      siteName: 'Suveren',
      locale: 'en_US',
      url: SITE_URL,
      title: TITLE,
      description: DESCRIPTION,
      // This app has no opengraph-image.png/twitter-image.png of its own —
      // those routes live in apps/web now. Absolute URL to the canonical host
      // so dashboard/admin/login pages still get a social preview image: in
      // production it resolves through the AS's own fallback rewrite to web;
      // self-hosted without WEB_ORIGIN it 404s harmlessly (no image, not broken markup).
      images: [`${SITE_URL}/opengraph-image.png`],
    },
    twitter: {
      card: 'summary_large_image',
      title: TITLE,
      description: DESCRIPTION,
      images: [`${SITE_URL}/opengraph-image.png`],
    },
  };
}

/** Self-hosted: the hosted metadata with the title swapped and every description left out. */
function selfHostedMetadata(): Metadata {
  return {
    metadataBase: new URL(SITE_URL),
    title: SELF_HOSTED_TITLE,
    applicationName: 'Suveren',
    openGraph: {
      type: 'website',
      siteName: 'Suveren',
      locale: 'en_US',
      url: SITE_URL,
      title: SELF_HOSTED_TITLE,
      images: [`${SITE_URL}/opengraph-image.png`],
    },
    twitter: {
      card: 'summary_large_image',
      title: SELF_HOSTED_TITLE,
      images: [`${SITE_URL}/opengraph-image.png`],
    },
  };
}

export default function RootLayout({
  children,
}: {
  children: React.ReactNode;
}) {
  return (
    <html lang="en" suppressHydrationWarning>
      <head>
        {/* AI-readable plain-text context (served from /llms.txt, apps/web) */}
        <link rel="alternate" type="text/plain" href="/llms.txt" title="LLM-readable context" />
        <script
          dangerouslySetInnerHTML={{
            __html: `
              (function() {
                var t = localStorage.getItem('theme');
                if (t) document.documentElement.setAttribute('data-theme', t);
                // Marks that scripting is available, before first paint. CSS
                // that hides content until an observer runs is gated on this,
                // so a JS failure degrades to visible rather than to blank.
                document.documentElement.classList.add('js');
              })();
            `,
          }}
        />
      </head>
      <body>
        {children}
        <Footer showLegalLinks={!isSelfHosted} />
      </body>
    </html>
  );
}
