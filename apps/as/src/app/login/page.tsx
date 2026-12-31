import { NOINDEX } from '@/shared/seo';
import type { Metadata } from 'next';

// robots.txt already disallows this path, but a disallowed URL can still be
// indexed from an inbound link ("indexed, though blocked by robots.txt"). A
// noindex directive is the one that actually keeps it out.
export const metadata: Metadata = {
  title: 'Suveren - Sign in',
  robots: NOINDEX,
};

import { Nav } from '@/components/Nav';

import { LoginForm } from './LoginForm';
import { PasskeySignIn } from './PasskeySignIn';
import { deviceKeysEnabled } from '@/lib/device-keys/flag';

// Read per request: the passkey sign-in shows only with SUVEREN_DEVICE_KEYS=on.
export const dynamic = 'force-dynamic';

// A one-time welcome link opened a second time lands here (api/auth/welcome → ?error=link-expired).
// Approved 2026-11-30 (used-link text A): say it, so a link used by email security or someone else is noticed.
const LINK_USED = "This link was already used. If that wasn't you, your company's email security may have opened it, or someone else did. Check the devices on your account, and ask Suveren for a new link.";

export default async function LoginPage(props: { searchParams: Promise<{ error?: string }> }) {
  const searchParams = await props.searchParams;
  return (
    <>
      <Nav />
      <main className="container" style={{ maxWidth: '28rem' }}>
        {searchParams?.error === 'link-expired' && (
          <div className="alert alert-danger" role="alert" data-testid="link-used" style={{ marginBottom: '1.5rem' }}>
            {LINK_USED}
          </div>
        )}
        {deviceKeysEnabled() ? (
          // Passkey first; the API key stays one click away (wording approved 2026-11-27, option A).
          <>
            <div className="page-header">
              <h1>Sign in</h1>
              <p>Sign in with your passkey.</p>
            </div>
            <PasskeySignIn />
            <details data-testid="api-key-signin" style={{ marginTop: '1.25rem' }}>
              <summary className="text-sm" style={{ cursor: 'pointer' }}>Sign in with an API key instead</summary>
              <div style={{ marginTop: '0.75rem' }}><LoginForm /></div>
            </details>
          </>
        ) : (
          <>
            <div className="page-header">
              <h1>Sign in</h1>
              <p>Enter your API key to sign in</p>
            </div>
            <LoginForm />
          </>
        )}
      </main>
    </>
  );
}
