import { NOINDEX } from '@/shared/seo';
import type { Metadata } from 'next';

// robots.txt already disallows this path, but a disallowed URL can still be
// indexed from an inbound link ("indexed, though blocked by robots.txt"). A
// noindex directive is the one that actually keeps it out.
export const metadata: Metadata = {
  title: 'Suveren - Book your demo',
  robots: NOINDEX,
};

import { redirect } from 'next/navigation';
import { Nav } from '@/components/Nav';
import { isSelfHosted } from '@/lib/config';

/**
 * Post-email-confirmation page: the demo booking step.
 *
 * DEMO_BOOKING_URL points at a Google Calendar appointment-schedule booking
 * page (a dedicated "Suveren Demos" calendar) — embedded as an iframe with a
 * plain-link fallback. Swapping the scheduler later (Cal.com, Calendly) is a
 * config change, not a code change. When the env var is unset, the page
 * degrades to the previous "we'll email you" copy so the flow never dead-ends.
 *
 * Self-hosted (doc/self-hosted-as.md §3): unreachable in practice since
 * registration is gated off upstream (/register, POST /api/auth/register),
 * but this is its own route — reachable directly by URL regardless — so it
 * gets the same explicit redirect rather than relying on nothing ever
 * linking here.
 */
export default function WaitlistedPage({
  searchParams,
}: {
  searchParams: { name?: string; email?: string; flow?: string; phone?: string };
}) {
  if (isSelfHosted) {
    redirect('/login');
  }

  // v7 doors land here without a calendar: the leader is contacted, the
  // AI-implementation lead waits for activation. Legacy purposes keep the
  // booking flow below.
  if (searchParams.flow === 'contact' || searchParams.flow === 'account') {
    const contact = searchParams.flow === 'contact';
    return (
      <>
        <Nav />
        <main className="container" style={{ maxWidth: '28rem', textAlign: 'center', paddingTop: '4rem' }}>
          <div style={{ fontSize: '2.5rem', marginBottom: '1.5rem' }}>&#10003;</div>
          <h1 style={{ fontSize: '1.5rem', fontWeight: 700, marginBottom: '0.75rem' }}>Email confirmed</h1>
          <p style={{ color: 'var(--text-secondary)', lineHeight: 1.6 }}>
            {contact
              ? (searchParams.phone
                  ? 'We get in touch by phone and arrange the thirty minutes.'
                  : 'We get in touch by email and arrange the thirty minutes.')
              : (searchParams.phone
                  ? 'We activate your account and get in touch by phone to arrange an online demo.'
                  : 'We activate your account and get in touch by email to arrange an online demo.')}
          </p>
        </main>
      </>
    );
  }

  // Prefill the booking form: Cal.com (and Calendly/zcal alike) read
  // name/email from query params. The values arrive on the verify-email
  // redirect — the registrant already typed them once.
  let bookingUrl = process.env.DEMO_BOOKING_URL;
  if (bookingUrl) {
    try {
      const u = new URL(bookingUrl);
      if (searchParams.name) u.searchParams.set('name', searchParams.name);
      if (searchParams.email) u.searchParams.set('email', searchParams.email);
      bookingUrl = u.toString();
    } catch { /* malformed env URL — embed it verbatim */ }
  }

  return (
    <>
      <Nav />
      <main className="container" style={{ maxWidth: bookingUrl ? '52rem' : '28rem', textAlign: 'center', paddingTop: '4rem' }}>
        <div style={{ fontSize: '2.5rem', marginBottom: '1.5rem' }}>&#10003;</div>
        <h1 style={{ fontSize: '1.5rem', fontWeight: 700, marginBottom: '0.75rem' }}>
          {bookingUrl ? 'Email confirmed — pick your demo slot' : "You're on the list"}
        </h1>
        {bookingUrl ? (
          <>
            <p style={{ color: 'var(--text-secondary)', lineHeight: 1.6, marginBottom: '2rem' }}>
              Choose a time that suits you — the calendar invite lands in your inbox.
            </p>
            <iframe
              src={bookingUrl}
              title="Book your Suveren demo"
              style={{
                width: '100%',
                height: '42rem',
                border: '1px solid var(--border)',
                borderRadius: 'var(--radius)',
                background: 'var(--bg-elevated)',
                marginBottom: '1rem',
              }}
            />
            <p style={{ fontSize: '0.85rem', color: 'var(--text-tertiary)', marginBottom: '2rem' }}>
              Calendar not loading?{' '}
              <a href={bookingUrl} target="_blank" rel="noopener noreferrer">
                Open the booking page in a new tab
              </a>
            </p>
          </>
        ) : (
          <p style={{ color: 'var(--text-secondary)', lineHeight: 1.6, marginBottom: '2rem' }}>
            Your email has been verified. We&apos;ll send you an email when your account is ready.
          </p>
        )}
        <a href="/" className="btn btn-secondary">
          Back to home
        </a>
      </main>
    </>
  );
}
