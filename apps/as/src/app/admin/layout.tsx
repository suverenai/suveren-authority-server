import { NOINDEX } from '@/shared/seo';
import type { Metadata } from 'next';

// robots.txt already disallows this path, but a disallowed URL can still be
// indexed from an inbound link ("indexed, though blocked by robots.txt"). A
// noindex directive is the one that actually keeps it out.
export const metadata: Metadata = {
  title: 'Suveren - Admin',
  robots: NOINDEX,
};

import { cookies } from 'next/headers';
import { redirect } from 'next/navigation';
import Link from 'next/link';
import { Nav } from '@/components/Nav';
import { ensureInit } from '@/lib/init';
import { validateSession } from '@/lib/session';
import { getUserById } from '@/lib/users';
import { isServerAdmin } from '@/lib/server-admins';
import { adminGate } from '@/lib/admin-passkey';
import { isOneCompany } from '@/lib/config';
import { AdminPasskeyGate } from './AdminPasskeyGate';

export default async function AdminLayout({
  children,
}: {
  children: React.ReactNode;
}) {
  await ensureInit();

  const cookieStore = await cookies();
  const token = cookieStore.get('hap-session')?.value;

  if (!token) redirect('/login');

  const session = await validateSession(token);
  if (!session) redirect('/login');

  const user = await getUserById(session.userId);
  if (!user) redirect('/login');

  if (!(await isServerAdmin(user.id))) redirect('/dashboard');

  // Administrators act only after a passkey sign-in (lib/admin-passkey.ts). A session opened with the API key or an
  // email link sees one thing here: register a passkey (none yet) or sign in with it.
  const gate = await adminGate(user.id, session.openedBy);

  return (
    <>
      <Nav />
      <div className="container">
        <div className="dashboard">
          <aside className="sidebar">
            <p style={{ padding: '0 1rem', marginBottom: '0.25rem', fontSize: '0.65rem', color: 'var(--text-tertiary)', letterSpacing: '0.04em', textTransform: 'uppercase' }}>
              Admin
            </p>
            <ul className="sidebar-nav">
              <li><Link href="/admin/users">Users</Link></li>
              <li><Link href="/admin/waitlist">Waitlist</Link></li>
              <li><Link href="/admin/profiles">Profiles</Link></li>
            </ul>
            <p style={{ padding: '0 1rem', marginTop: '1.5rem', marginBottom: '0.25rem', fontSize: '0.65rem', color: 'var(--text-tertiary)', letterSpacing: '0.04em', textTransform: 'uppercase' }}>
              Dashboard
            </p>
            <ul className="sidebar-nav">
              <li><Link href="/dashboard">Overview</Link></li>
            </ul>
          </aside>
          <div className="dashboard-content">
            {gate === 'ok' ? children : <AdminPasskeyGate gate={gate} selfHosted={isOneCompany} />}
          </div>
        </div>
      </div>
    </>
  );
}
