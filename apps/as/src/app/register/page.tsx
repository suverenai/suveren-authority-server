import { NOINDEX } from '@/shared/seo';
import type { Metadata } from 'next';

// robots.txt already disallows this path, but a disallowed URL can still be
// indexed from an inbound link ("indexed, though blocked by robots.txt"). A
// noindex directive is the one that actually keeps it out.
export const metadata: Metadata = {
  title: 'Suveren - Register',
  robots: NOINDEX,
};

import { cookies } from 'next/headers';
import { redirect } from 'next/navigation';
import { Nav } from '@/components/Nav';
import { RegisterForm } from '@/shared/components/RegisterForm';
import { RegisterSplit } from '@/shared/components/RegisterDoors';
import { ALLOW_REGISTRATION } from '@/lib/config';

export default async function RegisterPage(
  props: {
    searchParams: Promise<{ invite?: string; error?: string }>;
  }
) {
  const searchParams = await props.searchParams;
  // Self-hosted: no public registration — users
  // are admin-created (create-admin.ts, or the admin UI's send-login link).
  // This page has no other purpose, so redirect rather than render a form
  // that would only 409 on submit.
  if (!ALLOW_REGISTRATION) {
    redirect('/login');
  }

  const cookieStore = await cookies();
  if (cookieStore.has('hap-session')) {
    redirect('/dashboard');
  }

  const inviteCode = searchParams.invite;
  const error = searchParams.error;

  const errorMessages: Record<string, string> = {
    'missing-token': 'Verification link is invalid.',
    // Approved 2026-11-30 (used-link text A).
    'invalid-token': 'This link was already used. If that wasn\'t you, your company\'s email security may have opened it, or someone else did. Check the devices on your account, and ask Suveren for a new link.',
    'invite-expired': 'This invite code has expired.',
  };

  const errorBox = error && errorMessages[error] && (
    <div className="alert alert-danger" style={{ marginBottom: '1.5rem' }}>
      {errorMessages[error]}
    </div>
  );

  // Without an invite: the same split as the homepage #waitlist.
  if (!inviteCode) {
    return (
      <>
        <Nav />
        {errorBox && <div className="container" style={{ maxWidth: '28rem', paddingTop: '1.5rem' }}>{errorBox}</div>}
        <RegisterSplit lang="en" allowRegistration={ALLOW_REGISTRATION} />
      </>
    );
  }

  return (
    <>
      <Nav />
      <main className="container" style={{ maxWidth: '28rem' }}>
        <div className="page-header" style={{ textAlign: 'center' }}>
          <h1>Create Account</h1>
          <p>You&apos;ve been invited. Verify your email to get started.</p>
        </div>

        {errorBox}

        <RegisterForm
          allowRegistration={ALLOW_REGISTRATION}
          inviteCode={inviteCode}
          variant="legacy"
        />

        <div style={{ marginTop: '2rem', paddingTop: '1.5rem', borderTop: '1px solid var(--border)', textAlign: 'center' }}>
          <p style={{ fontSize: '0.85rem', color: 'var(--text-secondary)', lineHeight: 1.5 }}>
            Already have an account?{' '}
            <a href="/login">Sign in</a>
          </p>
        </div>
      </main>
    </>
  );
}
