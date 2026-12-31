import Link from 'next/link';
import { cookies } from 'next/headers';
import { ensureInit } from '@/lib/init';
import { validateSession } from '@/lib/session';
import { getUserById } from '@/lib/users';
import {
  getUserAuthorizationIds,
  getAuthorization,
  getAttestedDomains,
  getAuthzAttestations,
  getAuthzRevocation,
} from '@/lib/authz-store';
import { getAttestationReceipts } from '@/lib/receipts-store';
import { computeAttestationStatus } from '@/lib/auth-status';
import { RevokeButton } from './RevokeButton';
import { DeleteButton } from './DeleteButton';

export const dynamic = 'force-dynamic';

export default async function MandatesPage(
  props: {
    searchParams: Promise<{ status?: string }>;
  }
) {
  const searchParams = await props.searchParams;
  await ensureInit();

  const token = (await cookies()).get('hap-session')!.value;
  const session = (await validateSession(token))!;
  const user = (await getUserById(session.userId))!;

  const ids = await getUserAuthorizationIds(user.id);
  const now = Math.floor(Date.now() / 1000);

  const enriched = (
    await Promise.all(
      ids.map(async (authorizationId) => {
        // Hard-deleted grants keep their id in the user index but have no
        // record — skip them (the rev: tombstone still blocks reuse).
        const record = await getAuthorization(authorizationId);
        if (!record) return null;

        const attestations = await getAuthzAttestations(authorizationId);
        const attestedDomains = await getAttestedDomains(authorizationId);
        const receipts = await getAttestationReceipts(authorizationId);
        const isComplete = record.requiredDomains.every(d => attestedDomains.includes(d));
        const revoked = (await getAuthzRevocation(authorizationId)) !== null;
        const status = computeAttestationStatus({ revoked, attestations, isComplete }, now);

        const deletable = status === 'revoked' && receipts.length === 0;

        return {
          authorizationId,
          profileId: record.profileId,
          title: record.title ?? null,
          commitmentMode: record.commitmentMode ?? 'automatic',
          createdAt: record.createdAt,
          attestedDomains,
          requiredDomains: record.requiredDomains,
          status,
          attestationCount: attestations.length,
          executionCount: receipts.length,
          deletable,
        };
      }),
    )
  )
    .filter((a): a is NonNullable<typeof a> => a !== null)
    .sort((a, b) => b.createdAt - a.createdAt);

  const statusFilter = searchParams.status;
  const filtered = statusFilter ? enriched.filter(a => a.status === statusFilter) : enriched;

  return (
    <>
      <div className="page-header">
        <h1>Mandates</h1>
      </div>

      <div className="tabs">
        <Link href="/dashboard/mandates" className={`tab ${!statusFilter ? 'active' : ''}`}>
          All ({enriched.length})
        </Link>
        <Link href="/dashboard/mandates?status=active" className={`tab ${statusFilter === 'active' ? 'active' : ''}`}>
          Active ({enriched.filter(a => a.status === 'active').length})
        </Link>
        <Link href="/dashboard/mandates?status=pending" className={`tab ${statusFilter === 'pending' ? 'active' : ''}`}>
          Pending ({enriched.filter(a => a.status === 'pending').length})
        </Link>
        <Link href="/dashboard/mandates?status=expired" className={`tab ${statusFilter === 'expired' ? 'active' : ''}`}>
          Expired ({enriched.filter(a => a.status === 'expired').length})
        </Link>
        <Link href="/dashboard/mandates?status=revoked" className={`tab ${statusFilter === 'revoked' ? 'active' : ''}`}>
          Revoked ({enriched.filter(a => a.status === 'revoked').length})
        </Link>
      </div>

      {filtered.length === 0 ? (
        <p className="text-secondary">No mandates found.</p>
      ) : (
        <div className="table-wrap">
          <table>
            <thead>
              <tr>
                <th>Profile</th>
                <th>Title</th>
                <th>Status</th>
                <th>Domains</th>
                <th>Executions</th>
                <th>Mode</th>
                <th>Actions</th>
              </tr>
            </thead>
            <tbody>
              {filtered.map((a) => (
                <tr key={a.authorizationId}>
                  <td><code className="mono">{a.profileId}</code></td>
                  <td>{a.title ?? <span className="text-tertiary">—</span>}</td>
                  <td>
                    <span className={`badge ${a.status === 'active' ? 'badge-success' : a.status === 'expired' || a.status === 'revoked' ? 'badge-danger' : ''}`}>
                      {a.status}
                    </span>
                  </td>
                  <td>
                    {a.attestedDomains.join(', ')} / {a.requiredDomains.join(', ')}
                  </td>
                  <td>
                    {a.executionCount > 0 ? (
                      <Link href={`/dashboard/activity`}>
                        {a.executionCount}
                      </Link>
                    ) : (
                      <span className="text-tertiary">0</span>
                    )}
                  </td>
                  <td>{a.commitmentMode}</td>
                  <td>
                    {(a.status === 'active' || a.status === 'pending') && (
                      <RevokeButton authorizationId={a.authorizationId} />
                    )}
                    {a.deletable && (
                      <DeleteButton authorizationId={a.authorizationId} />
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </>
  );
}
