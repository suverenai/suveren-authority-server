import { ensureInit } from '@/lib/init';
import { getAllUsers } from '@/lib/users';
import { SendLoginButton, SuspendButton, DeleteUserButton, VerifyButton } from './UserActions';
import { AddMemberForm, SigninCodeControl } from './MemberActions';
import { isSelfHosted } from '@/lib/config';
import { deviceKeysEnabled } from '@/lib/device-keys/flag';
import { openMemberSigninCodes } from '@/lib/member-signin-code';

export const dynamic = 'force-dynamic';

export default async function AdminUsersPage() {
  await ensureInit();

  const adminIds = (process.env.ADMIN_USER_IDS ?? '').split(',').map(s => s.trim()).filter(Boolean);
  const users = await getAllUsers();
  const sorted = users.sort((a, b) => (b.createdAt ?? 0) - (a.createdAt ?? 0));
  // Self-hosted: add a person; with Connect on, the one-time sign-in code. suveren.ai renders neither.
  const codes = isSelfHosted && deviceKeysEnabled() ? await openMemberSigninCodes() : null;

  return (
    <>
      <div className="page-header">
        <h1>Users</h1>
        <p>{users.length} registered</p>
      </div>

      {isSelfHosted && <AddMemberForm />}

      <div className="card">
        <div className="table-wrap">
          <table>
            <thead>
              <tr>
                <th>Name</th>
                <th>Email</th>
                <th>Status</th>
                <th>Identity</th>
                <th>Created</th>
                <th>Actions</th>
              </tr>
            </thead>
            <tbody>
              {sorted.map(u => (
                <tr key={u.id}>
                  <td>
                    {u.name}
                    {adminIds.includes(u.id) && (
                      <span className="badge" style={{ marginLeft: '0.5rem', fontSize: '0.65rem' }}>admin</span>
                    )}
                  </td>
                  <td><code className="mono" style={{ fontSize: '0.8rem' }}>{u.email}</code></td>
                  <td>
                    <span className={`badge ${u.status === 'suspended' ? '' : 'badge-success'}`}>
                      {u.status ?? 'active'}
                    </span>
                  </td>
                  <td className="text-sm">
                    {u.identity?.verified_name ? (
                      <span className="badge badge-success" title={`verified by ${u.identity.verifier} (operator-asserted)`}>
                        ✓ {u.identity.verified_name}
                      </span>
                    ) : (
                      <span className="text-secondary">—</span>
                    )}
                  </td>
                  <td className="text-sm text-secondary">
                    {u.createdAt ? new Date(u.createdAt).toLocaleDateString() : '-'}
                  </td>
                  <td>
                    <div style={{ display: 'flex', gap: '0.375rem', flexWrap: 'wrap' }}>
                      <SendLoginButton userId={u.id} email={u.email} />
                      {codes && <SigninCodeControl userId={u.id} openUntil={codes.get(u.id)?.expiresAt} />}
                      <VerifyButton userId={u.id} defaultName={u.name} verifiedName={u.identity?.verified_name} />
                      {!adminIds.includes(u.id) && (
                        <>
                          <SuspendButton userId={u.id} currentStatus={u.status} />
                          <DeleteUserButton userId={u.id} email={u.email} />
                        </>
                      )}
                    </div>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>
    </>
  );
}
