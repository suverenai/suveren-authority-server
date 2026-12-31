import Link from 'next/link';
import { cookies } from 'next/headers';
import { ensureInit } from '@/lib/init';
import { validateSession } from '@/lib/session';
import { getUserById } from '@/lib/users';
import { getUserReceipts, getUserReceiptPage, type ExecutionReceipt } from '@/lib/receipts-store';

export const dynamic = 'force-dynamic';

export default async function ActivityPage(
  props: {
    searchParams: Promise<{ profile?: string; date?: string; before?: string }>;
  }
) {
  const searchParams = await props.searchParams;
  await ensureInit();

  const token = (await cookies()).get('hap-session')!.value;
  const session = (await validateSession(token))!;
  const user = (await getUserById(session.userId))!;

  // Explicit ?date= stays an exact-day lookup; otherwise walk a 30-day window
  // backward from ?before= and expose a cursor. The old no-date default read
  // only today's UTC bucket, so every prior-day receipt showed as "none".
  const { receipts, nextBefore } = searchParams.date
    ? {
        receipts: await getUserReceipts(user.id, {
          profile: searchParams.profile,
          date: searchParams.date,
          limit: 100,
        }),
        nextBefore: null as string | null,
      }
    : await getUserReceiptPage(user.id, {
        before: searchParams.before,
        profile: searchParams.profile,
        limit: 100,
      });

  const olderHref = nextBefore
    ? `/dashboard/activity?before=${nextBefore}${searchParams.profile ? `&profile=${searchParams.profile}` : ''}`
    : null;

  return (
    <>
      <div className="page-header">
        <h1>Tickets</h1>
        <p>Your mandate tickets across all teams</p>
      </div>

      {searchParams.before && (
        <p className="text-secondary text-sm" style={{ marginBottom: '0.75rem' }}>
          Showing receipts on or before {searchParams.before}.{' '}
          <Link href={`/dashboard/activity${searchParams.profile ? `?profile=${searchParams.profile}` : ''}`}>
            Back to recent
          </Link>
        </p>
      )}

      {receipts.length === 0 ? (
        <p className="text-secondary">
          {searchParams.before || searchParams.date
            ? 'No mandate tickets in this range.'
            : 'No mandate tickets in the last 30 days.'}
        </p>
      ) : (
        <div className="card">
          <div className="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>Time</th>
                  <th>Profile</th>
                  <th>Path</th>
                  <th>Action</th>
                  <th>Team</th>
                  <th>Ticket</th>
                </tr>
              </thead>
              <tbody>
                {receipts.map((r: ExecutionReceipt) => {
                  const time = new Date(r.timestamp * 1000);
                  const dateStr = time.toLocaleDateString('en-US', { month: 'short', day: 'numeric' });
                  const timeStr = time.toLocaleTimeString('en-US', { hour: '2-digit', minute: '2-digit' });

                  return (
                    <tr key={r.id}>
                      <td className="text-sm">{dateStr} {timeStr}</td>
                      <td><code className="mono">{r.profileId}</code></td>
                      <td><code className="mono">{r.path}</code></td>
                      <td>{r.action}</td>
                      <td>
                        <Link href={`/dashboard/groups/${r.groupId}?tab=activity`}>
                          {r.groupId}
                        </Link>
                      </td>
                      <td>
                        <Link href={`/api/tickets/${r.id}`} className="btn btn-sm btn-secondary">
                          View
                        </Link>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        </div>
      )}

      {olderHref && (
        <div style={{ textAlign: 'center', marginTop: '1rem' }}>
          <Link href={olderHref} className="btn btn-sm btn-secondary">
            Load older
          </Link>
        </div>
      )}
    </>
  );
}
