import { ensureInit } from '@/lib/init';
import { getWaitlist, getAllInviteCodes, getPendingRegistrations, type PurposeKey, type RegistrationDetails } from '@/lib/registration-store';
import { ApproveButton, RejectButton, DeleteWaitlistButton, CreateInviteButton, ClearPendingButton } from './WaitlistActions';

export const dynamic = 'force-dynamic';

const PENDING_TTL_MS = 24 * 60 * 60 * 1000;

/** Display labels for the stored purpose keys (see registration-store). */
const PURPOSE_LABELS: Record<PurposeKey, string> = {
  private: 'Private use',
  testing: 'Testing & exploring',
  evaluating: 'Evaluating for company',
  organization: 'Organization — deploying',
  institution: 'Institution / public sector',
  research: 'Research & education',
  leader_conversation: 'Runs a company — thirty minutes',
  ai_implementation: 'AI implementation — demo account',
};

const SIZE_LABELS: Record<NonNullable<RegistrationDetails['companySize']>, string> = {
  lt50: 'under 50',
  '50-199': '50–199',
  '200-999': '200–999',
  '1000plus': '1,000+',
};

function PurposeCell({ purpose, note, details }: { purpose?: PurposeKey; note?: string; details?: RegistrationDetails }) {
  if (!purpose && !note && !details) return <span className="text-tertiary">—</span>;
  const facts = [
    details?.company,
    details?.companySize ? `${SIZE_LABELS[details.companySize]} people` : undefined,
    details?.phone ? `call back: ${details.phone}` : undefined,
  ].filter(Boolean);
  return (
    <>
      {purpose ? PURPOSE_LABELS[purpose] ?? purpose : ''}
      {facts.length > 0 && (
        <div className="text-sm text-secondary">{facts.join(' · ')}</div>
      )}
      {note && (
        <div className="text-sm text-tertiary" style={{ maxWidth: '18rem', whiteSpace: 'pre-wrap' }}>
          “{note}”
        </div>
      )}
    </>
  );
}

export default async function AdminWaitlistPage() {
  await ensureInit();

  const entries = await getWaitlist();
  const invites = await getAllInviteCodes();
  const pendingRegs = await getPendingRegistrations();

  const pending = entries.filter(e => e.status === 'pending');
  const approved = entries.filter(e => e.status === 'approved');
  const rejected = entries.filter(e => e.status === 'rejected');

  return (
    <>
      <div className="page-header">
        <h1>Waitlist</h1>
        <p>{pending.length} pending, {approved.length} approved, {rejected.length} rejected</p>
      </div>

      {/* Pending email verifications — registered but not yet clicked the verify
          link. Invisible in users/waitlist, but block re-registration for 24h. */}
      <div className="card" style={{ marginBottom: '1.5rem' }}>
        <h3 style={{ marginBottom: '0.75rem' }}>Awaiting email verification ({pendingRegs.length})</h3>
        {pendingRegs.length === 0 ? (
          <p className="text-secondary text-sm">No pending email verifications.</p>
        ) : (
          <div className="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>Name</th>
                  <th>Email</th>
                  <th>Requested</th>
                  <th>Expires</th>
                  <th>Actions</th>
                </tr>
              </thead>
              <tbody>
                {pendingRegs.map(p => (
                  <tr key={p.token}>
                    <td>{p.name}</td>
                    <td><code className="mono" style={{ fontSize: '0.8rem' }}>{p.email}</code></td>
                    <td className="text-sm text-secondary">{new Date(p.createdAt).toLocaleString()}</td>
                    <td className="text-sm text-secondary">{new Date(p.createdAt + PENDING_TTL_MS).toLocaleString()}</td>
                    <td><ClearPendingButton email={p.email} /></td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>

      {/* Pending */}
      <div className="card" style={{ marginBottom: '1.5rem' }}>
        <h3 style={{ marginBottom: '0.75rem' }}>Pending ({pending.length})</h3>
        {pending.length === 0 ? (
          <p className="text-secondary text-sm">No pending registrations.</p>
        ) : (
          <div className="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>Name</th>
                  <th>Email</th>
                  <th>Purpose</th>
                  <th>Verified</th>
                  <th>Actions</th>
                </tr>
              </thead>
              <tbody>
                {pending.map(e => (
                  <tr key={e.email}>
                    <td>{e.name}</td>
                    <td><code className="mono" style={{ fontSize: '0.8rem' }}>{e.email}</code></td>
                    <td className="text-sm"><PurposeCell purpose={e.purpose} note={e.purposeNote} details={e.details} /></td>
                    <td className="text-sm text-secondary">{new Date(e.emailVerifiedAt).toLocaleDateString()}</td>
                    <td>
                      <div style={{ display: 'flex', gap: '0.375rem' }}>
                        <ApproveButton email={e.email} />
                        <RejectButton email={e.email} />
                      </div>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>

      {/* Invite Codes */}
      <div className="card" style={{ marginBottom: '1.5rem' }}>
        <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: '0.75rem' }}>
          <h3>Invite Codes</h3>
          <CreateInviteButton />
        </div>
        {invites.length === 0 ? (
          <p className="text-secondary text-sm">No invite codes created.</p>
        ) : (
          <div className="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>Code</th>
                  <th>Uses</th>
                  <th>Created</th>
                  <th>Expires</th>
                </tr>
              </thead>
              <tbody>
                {invites.map(i => (
                  <tr key={i.code}>
                    <td><code className="mono" style={{ fontSize: '0.8rem' }}>{i.code}</code></td>
                    <td>{i.usedCount}{i.maxUses !== null ? `/${i.maxUses}` : ''}</td>
                    <td className="text-sm text-secondary">{new Date(i.createdAt).toLocaleDateString()}</td>
                    <td className="text-sm text-secondary">{i.expiresAt ? new Date(i.expiresAt).toLocaleDateString() : 'Never'}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>

      {/* Approved / Rejected */}
      {(approved.length > 0 || rejected.length > 0) && (
        <div className="card">
          <h3 style={{ marginBottom: '0.75rem' }}>History ({approved.length + rejected.length})</h3>
          <div className="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>Name</th>
                  <th>Email</th>
                  <th>Purpose</th>
                  <th>Status</th>
                  <th>Date</th>
                  <th>Actions</th>
                </tr>
              </thead>
              <tbody>
                {[...approved, ...rejected].map(e => (
                  <tr key={e.email}>
                    <td>{e.name}</td>
                    <td><code className="mono" style={{ fontSize: '0.8rem' }}>{e.email}</code></td>
                    <td className="text-sm"><PurposeCell purpose={e.purpose} note={e.purposeNote} details={e.details} /></td>
                    <td>
                      <span className={`badge ${e.status === 'approved' ? 'badge-success' : ''}`}>
                        {e.status}
                      </span>
                    </td>
                    <td className="text-sm text-secondary">
                      {e.approvedAt ? new Date(e.approvedAt).toLocaleDateString() : ''}
                    </td>
                    <td>
                      <DeleteWaitlistButton email={e.email} />
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}
    </>
  );
}
