import Link from 'next/link';
import { getGroupReceiptPage, getCumulativeState, getCumulativeStateByBound, type CumulativeState, type ExecutionReceipt } from '@/lib/receipts-store';
import { getGroupLimits, type ProfileLimits } from '@/lib/limits-store';
import { resolveProfile } from '@/lib/profiles-store';
import { UsageSummaryCards } from './UsageSummary';

export async function ActivityTab({ groupId }: { groupId: string }) {
  // Windowed walk (last 30 days) — not the old today-only default, which hid
  // every receipt from a prior UTC day.
  const { receipts } = await getGroupReceiptPage(groupId, { limit: 50 });
  const limits = await getGroupLimits(groupId);

  // Get the first profile for summary cards
  const profileIds = Object.keys(limits);
  let summaryLimits: ProfileLimits = {};
  let cumulativeState: CumulativeState = { daily_amount: 0, daily_count: 0, weekly_amount: 0, weekly_count: 0, monthly_amount: 0, monthly_count: 0, daily_reset: '', monthly_reset: '' };
  let byBound: Record<string, CumulativeState> = {};

  if (profileIds.length > 0) {
    const firstProfile = profileIds[0];
    summaryLimits = limits[firstProfile] ?? {};
    // Every action type of the profile (null): the receipt's `action` is a tool
    // name, not an action type, and which receipts a limit counts is that
    // bound's own business, below.
    cumulativeState = await getCumulativeState(groupId, firstProfile, '', null);
    // Each cumulative limit shows what the ticket route checks it against: the
    // receipts of every action type that bound governs. Without the profile a
    // limit falls back to the profile-wide figure above.
    const profile = await resolveProfile(firstProfile);
    if (profile?.boundsSchema?.fields) {
      byBound = await getCumulativeStateByBound(groupId, firstProfile, profile.boundsSchema.fields);
    }
  }

  return (
    <>
      {profileIds.length > 0 && (
        <UsageSummaryCards cumulative={cumulativeState} byBound={byBound} limits={summaryLimits} />
      )}

      <div className="card">
        <h3 style={{ marginBottom: '0.75rem' }}>Recent Tickets</h3>

        {receipts.length === 0 ? (
          <p className="text-secondary">No mandate tickets yet.</p>
        ) : (
          <div className="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>Time</th>
                  <th>Profile</th>
                  <th>Action</th>
                  <th>Amount</th>
                  <th>Ticket</th>
                </tr>
              </thead>
              <tbody>
                {receipts.map((r: ExecutionReceipt) => {
                  const time = new Date(r.timestamp * 1000);
                  const timeStr = time.toLocaleTimeString('en-US', { hour: '2-digit', minute: '2-digit' });
                  const amount = r.executionContext?.amount;

                  return (
                    <tr key={r.id}>
                      <td className="text-sm">{timeStr}</td>
                      <td><code className="mono">{r.profileId}</code></td>
                      <td>{r.action}</td>
                      <td>{typeof amount === 'number' ? `$${amount}` : '\u2014'}</td>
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
        )}
      </div>
    </>
  );
}
