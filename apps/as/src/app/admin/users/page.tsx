import { ensureInit } from '@/lib/init';
import { getAllUsers } from '@/lib/users';
import { SendLoginButton, SuspendButton, DeleteUserButton, VerifyButton } from './UserActions';
import { AddMemberForm, AdminRoleControl, SigninCodeControl } from './MemberActions';
import { adminSources, isAdminIn, recentAdminEvents } from '@/lib/server-admins';
import { ADMIN_UI } from '@/lib/member-texts';
import { isSelfHosted } from '@/lib/config';
import { deviceKeysEnabled } from '@/lib/device-keys/flag';
import { openMemberSigninCodes } from '@/lib/member-signin-code';

export const dynamic = 'force-dynamic';

export default async function AdminUsersPage() {
  await ensureInit();

  // ADMIN_USER_IDS; self-hosted also the administrators granted in the database (lib/server-admins.ts).
  const admins = await adminSources();
  const events = isSelfHosted ? await recentAdminEvents() : [];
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
                    {isAdminIn(admins, u.id) && (
                      <span className="badge" style={{ marginLeft: '0.5rem', fontSize: '0.65rem' }}>
                        {isSelfHosted && admins.env.has(u.id) ? ADMIN_UI.badgeSetting : 'admin'}
                      </span>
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
                      {isSelfHosted && (
                        <AdminRoleControl userId={u.id} name={u.name} granted={admins.db.has(u.id)} viaSetting={admins.env.has(u.id)} />
                      )}
                      <VerifyButton userId={u.id} defaultName={u.name} verifiedName={u.identity?.verified_name} />
                      {!isAdminIn(admins, u.id) && (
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

      {isSelfHosted && (
        <div className="card" style={{ marginTop: '1rem' }}>
          <p style={{ fontWeight: 600, marginBottom: '0.5rem' }}>{ADMIN_UI.logTitle}</p>
          {events.length === 0 ? (
            <p className="text-sm text-secondary">{ADMIN_UI.logEmpty}</p>
          ) : (
            <div className="table-wrap">
              <table>
                <thead>
                  <tr>
                    <th>{ADMIN_UI.logWhen}</th>
                    <th>{ADMIN_UI.logChange}</th>
                  </tr>
                </thead>
                <tbody>
                  {events.map((e, i) => (
                    <tr key={i}>
                      <td className="text-sm text-secondary">{new Date(e.at * 1000).toLocaleString()}</td>
                      <td className="text-sm">
                        {e.action === 'grant'
                          ? ADMIN_UI.logGrant(e.userEmail, e.byEmail ?? ADMIN_UI.byCommand)
                          : ADMIN_UI.logRemove(e.userEmail, e.byEmail ?? ADMIN_UI.byCommand)}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </div>
      )}
    </>
  );
}
