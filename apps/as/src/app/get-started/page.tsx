import { alternates } from '@/shared/seo';
import type { Metadata } from 'next';
import { cookies } from 'next/headers';
import { redirect } from 'next/navigation';
import { Nav } from '@/components/Nav';
import { RegisterForm } from '@/shared/components/RegisterForm';
import { validateSession } from '@/lib/session';
import { getUserById } from '@/lib/users';
import { ALLOW_REGISTRATION, isOneCompany, isProductSite, SITE_URL } from '@/lib/config';
import { GetStartedFlow } from './GetStartedFlow';
import { deviceKeysEnabled } from '@/lib/device-keys/flag';

/**
 * Not a static `export const metadata` (as every other page here uses):
 * the description is suveren.ai's demo-onboarding pitch, which has no
 * business in a self-hosted install's <head> even though the whole app is
 * already noindexed there (middleware) — a meta description is still
 * plainly visible in page source. `generateMetadata` reads `isProductSite`
 * per-request instead of baking one static string in at build time.
 */
export async function generateMetadata(): Promise<Metadata> {
  return {
    title: 'Suveren - Get started',
    description: !isProductSite
      ? 'Set up your Suveren gateway.'
      : 'Access to Suveren starts with a 30-minute conversation. Register, confirm your email and pick a slot.',
    alternates: alternates('/get-started'),
  };
}

export default async function GetStartedPage(
  props: {
    searchParams: Promise<{ invite?: string }>;
  }
) {
  const searchParams = await props.searchParams;
  const cookieStore = await cookies();
  const token = cookieStore.get('hap-session')?.value;

  let user = null;
  if (token) {
    const session = await validateSession(token);
    if (session) {
      user = (await getUserById(session.userId)) ?? null;
    }
  }

  // Self-hosted: the LEFT column of this page is
  // suveren.ai's demo-onboarding flow ("Request a demo", "Access to
  // Suveren starts with a 30-minute demo…", RegisterForm variant="ai") — a
  // self-hosted admin is created by create-admin.ts and signs in directly,
  // never through this, so a logged-OUT visitor here has nothing this
  // edition should show them (same as /register). A logged-IN self-hosted
  // admin, though, reaches this exact page via the nav's own "Gateway
  // setup" link (packages/shared/src/components/NavView.tsx) for Steps 2/3
  // — installing the open-source gateway itself, which is edition-agnostic
  // — so only the logged-out path redirects; the logged-in path renders
  // with the one remaining demo-specific string (the Step 1 heading)
  // swapped out below.
  if (isOneCompany && !user) {
    redirect('/login');
  }

  const allowRegistration = ALLOW_REGISTRATION;

  return (
    <>
      <Nav />
      <GetStartedFlow
        userName={user ? user.name.split(' ')[0] : null}
        hasApiKey={!!user?.apiKeyHash}
        isLoggedIn={!!user}
        {...(isOneCompany ? { oneCompany: true } : {})}
        {...(!isProductSite ? { companySite: true } : {})}
        // Not on Suveren's product site (the gateway's built-in address), so its page (including the props sent to the
        // browser) stays byte-identical.
        {...(!isProductSite ? { asUrl: SITE_URL } : {})}
        connectFlow={deviceKeysEnabled()}
        userEmail={user?.email ?? null}
        allowRegistration={allowRegistration}
        registrationForm={
          <RegisterForm
            variant="ai"
            allowRegistration={allowRegistration}
            inviteCode={searchParams.invite}
          />
        }
      />
    </>
  );
}
