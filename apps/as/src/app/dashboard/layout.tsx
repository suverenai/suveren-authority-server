import { NOINDEX } from '@/shared/seo';
import type { Metadata } from 'next';
import { cookies } from 'next/headers';
import { redirect } from 'next/navigation';
import Link from 'next/link';
import { Nav } from '@/components/Nav';
import { ensureInit } from '@/lib/init';
import { validateSession } from '@/lib/session';
import { getUserById } from '@/lib/users';
import { getActiveTeamMembership } from '@/lib/groups-store';
import { deviceKeysEnabled } from '@/lib/device-keys/flag';
import { rootDidOf } from '@/lib/device-keys/team-trust';

/**
 * MUST be dynamic. This layout validates the session against Postgres
 * (lib/db.ts) on every request — without this, `next build` prerenders it
 * as a static response (see api/as/pubkey/route.ts for the canonical
 * example of the failure mode: a build-time snapshot served forever
 * instead of a live answer), and a `next build` run with no reachable
 * database (Docker image build, a Vercel preview build) fails outright
 * trying to connect.
 */
export const dynamic = 'force-dynamic';

// robots.txt already disallows this path, but a disallowed URL can still be
// indexed from an inbound link ("indexed, though blocked by robots.txt"). A
// noindex directive is the one that actually keeps it out.
export const metadata: Metadata = {
  title: 'Suveren - Dashboard',
  robots: NOINDEX,
};

export default async function DashboardLayout({
  children,
}: {
  children: React.ReactNode;
}) {
  await ensureInit();

  const cookieStore = cookies();
  const token = cookieStore.get('hap-session')?.value;

  if (!token) {
    redirect('/login');
  }

  const session = await validateSession(token);
  if (!session) {
    redirect('/login');
  }

  const user = await getUserById(session.userId);
  if (!user) {
    redirect('/login');
  }

  const adminIds = (process.env.ADMIN_USER_IDS ?? '').split(',').map(s => s.trim()).filter(Boolean);
  const isAdmin = adminIds.includes(user.id);

  // Singleton: at most one active team membership. Link the Team nav item
  // straight to the team page when the user is in one; otherwise fall back
  // to the index where they can create/join.
  const activeTeam = await getActiveTeamMembership(user.id);
  const teamHref = activeTeam ? `/dashboard/groups/${activeTeam.group.id}` : '/dashboard/groups';

  // A dashboard passkey is approved by one of the person's devices, so the menu offers it only to an account with a
  // device chain (users.root_did; the registration itself checks the full chain). One query, only with device keys on.
  const showPasskeys = deviceKeysEnabled() && (await rootDidOf(user.id)) !== null;

  return (
    <>
      <Nav context="dashboard" />
      <div className="container">
        <div className="dashboard">
          <aside className="sidebar">
            <ul className="sidebar-nav">
              <li><Link href="/dashboard">Overview</Link></li>
              <li><Link href="/dashboard/mandates">Mandates</Link></li>
              <li><Link href="/dashboard/activity">Tickets</Link></li>
              <li><Link href={teamHref}>Team</Link></li>
              {/* The passkeys page exists only with SUVEREN_DEVICE_KEYS=on (404 otherwise), and needs a device chain. */}
              {showPasskeys && <li><Link href="/dashboard/passkeys">Passkeys</Link></li>}
              <li><Link href="/dashboard/api-key">API Key</Link></li>
            </ul>
            <details style={{ marginTop: '1.5rem' }}>
              <summary style={{ padding: '0 1rem', marginBottom: '0.25rem', fontSize: '0.65rem', color: 'var(--text-tertiary)', letterSpacing: '0.04em', textTransform: 'uppercase', cursor: 'pointer' }}>
                Developers
              </summary>
              <ul className="sidebar-nav">
                <li><Link href="/api-docs">API Docs</Link></li>
                <li><a href="https://humanagencyprotocol.org" target="_blank" rel="noopener noreferrer">Protocol <span style={{ fontSize: '0.75em' }}>&#8599;</span></a></li>
              </ul>
            </details>
            {isAdmin && (
              <>
                <p style={{ padding: '0 1rem', marginTop: '1.5rem', marginBottom: '0.25rem', fontSize: '0.65rem', color: 'var(--text-tertiary)', letterSpacing: '0.04em', textTransform: 'uppercase' }}>
                  Admin
                </p>
                <ul className="sidebar-nav">
                  <li><Link href="/admin/users">Users</Link></li>
                  <li><Link href="/admin/waitlist">Waitlist</Link></li>
                </ul>
              </>
            )}
          </aside>
          <div className="dashboard-content">
            {children}
          </div>
        </div>
      </div>
    </>
  );
}
