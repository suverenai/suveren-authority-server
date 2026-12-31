import Link from 'next/link';
import { cookies } from 'next/headers';
import { ensureInit } from '@/lib/init';
import { validateSession } from '@/lib/session';
import { getUserById } from '@/lib/users';
import { getUserAuthorizationIds } from '@/lib/authz-store';
import { getUserReceiptPage } from '@/lib/receipts-store';

export const dynamic = 'force-dynamic';

export default async function DashboardPage() {
  await ensureInit();

  const token = (await cookies()).get('hap-session')!.value;
  const session = (await validateSession(token))!;
  const user = (await getUserById(session.userId))!;

  const authorizationIds = await getUserAuthorizationIds(user.id);
  // Windowed walk (last 30 days), newest 10 — not the old today-only default.
  // The walk returns whole days so it can overshoot; slice to the intended 10.
  const recentReceipts = (await getUserReceiptPage(user.id, { limit: 10 })).receipts.slice(0, 10);

  return (
    <>
      <div className="page-header">
        <h1>Dashboard</h1>
      </div>

      <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(14rem, 1fr))', gap: '1rem' }}>
        <div className="card">
          <p className="text-secondary text-sm">Name</p>
          <p style={{ fontSize: '1.25rem', fontWeight: 600 }}>{user.name}</p>
        </div>
        <div className="card">
          <p className="text-secondary text-sm">DID</p>
          <p className="mono" style={{ fontSize: '0.85rem' }}>{user.did}</p>
        </div>
        <div className="card">
          <p className="text-secondary text-sm">Mandates</p>
          <p style={{ fontSize: '1.25rem', fontWeight: 600 }}>{authorizationIds.length}</p>
        </div>
        <Link href="/dashboard/activity" style={{ textDecoration: 'none', color: 'inherit' }}>
          <div className="card" style={{ cursor: 'pointer' }}>
            <p className="text-secondary text-sm">Recent Activity</p>
            <p style={{ fontSize: '1.25rem', fontWeight: 600 }}>{recentReceipts.length} receipts today</p>
          </div>
        </Link>
      </div>

      <div className="card mt-2">
        <h3 style={{ marginBottom: '0.5rem' }}>Account Details</h3>
        <div className="table-wrap">
          <table>
            <tbody>
              <tr><td className="text-secondary">ID</td><td className="mono">{user.id}</td></tr>
              <tr><td className="text-secondary">Email</td><td>{user.email}</td></tr>
              <tr><td className="text-secondary">DID</td><td className="mono">{user.did}</td></tr>
            </tbody>
          </table>
        </div>
      </div>
    </>
  );
}
