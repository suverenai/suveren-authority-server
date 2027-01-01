import { ensureInit } from '@/lib/init';
import { getAllUsers } from '@/lib/users';
import { SendLoginButton, SuspendButton, DeleteUserButton, VerifyButton } from './UserActions';
import { AddMemberForm, AdminRoleControl, PasskeyResetControl, SigninCodeControl } from './MemberActions';
import { adminSources, isAdminIn, recentAdminEvents } from '@/lib/server-admins';
import { ADMIN_UI, ADMIN_PASSKEY, ADMIN_KEY_UI } from '@/lib/member-texts';
import { usersWithSignInPasskey } from '@/lib/admin-passkey';
import { cookies } from 'next/headers';
import { validateSession } from '@/lib/session';
import { isOneCompany } from '@/lib/config';
import { deviceKeysEnabled } from '@/lib/device-keys/flag';
import { openMemberSigninCodes } from '@/lib/member-signin-code';
import { recoveryByAdminCode, waitingRecoveries } from '@/lib/device-keys/recovery-admin-code';
import { confirmCodeOf } from '@/lib/device-keys/recovery';
import { changeShort, changeText, RECOVERY_CODE_UI } from '@/lib/device-keys/recovery-code-texts';
import { WaitingRecoveries } from './WaitingRecoveries';

export const dynamic = 'force-dynamic';

export default async function AdminUsersPage() {
  await ensureInit();

  // ADMIN_USER_IDS; self-hosted also the administrators granted in the database (lib/server-admins.ts).
  const admins = await adminSources();
  const events = isOneCompany ? await recentAdminEvents() : [];
  const users = await getAllUsers();
  const sorted = users.sort((a, b) => (b.createdAt ?? 0) - (a.createdAt ?? 0));
  // Self-hosted: add a person; with Connect on, the one-time sign-in code. suveren.ai renders neither.
  const codes = isOneCompany && deviceKeysEnabled() ? await openMemberSigninCodes() : null;
  // Self-hosted without email: the changes made with a master code that wait for the administrator's code.
  const waiting = deviceKeysEnabled() && recoveryByAdminCode() ? await waitingRecoveries() : null;
  // Break-glass: "Remove passkeys" on another administrator who has one (the admin layout already let only a passkey
  // session of an administrator in).
  const withPasskey = await usersWithSignInPasskey();
  const token = cookies().get('hap-session')?.value;
  const me = token ? (await validateSession(token))?.userId : undefined;

  return (
    <>
      <div className="page-header">
        <h1>Users</h1>
        <p>{users.length} registered</p>
      </div>

      {waiting && (
        <WaitingRecoveries
          items={waiting.map((w) => ({
            userId: w.userId, name: w.name, email: w.email, entryHash: w.entryHash, startedAt: w.startedAt, codeMade: w.codeMade, again: w.replacedAnother, number: confirmCodeOf(w.entryHash),
            change: changeText(w.kind, w.givesMandates),
          }))}
        />
      )}

      {isOneCompany && <AddMemberForm />}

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
                        {isOneCompany && admins.env.has(u.id) ? ADMIN_UI.badgeSetting : 'admin'}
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
                      {isOneCompany && (
                        <AdminRoleControl userId={u.id} name={u.name} granted={admins.db.has(u.id)} viaSetting={admins.env.has(u.id)} />
                      )}
                      {isAdminIn(admins, u.id) && u.id !== me && withPasskey.has(u.id) && (
                        <PasskeyResetControl userId={u.id} name={u.name} />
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

      {isOneCompany && (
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
                        {e.action === 'recovery-code'
                          ? RECOVERY_CODE_UI.logMade(e.byEmail ?? ADMIN_UI.byCommand, e.userEmail, changeShort(e.detail))
                          : e.action === 'recovery-code-failed'
                          ? RECOVERY_CODE_UI.logFailed(e.userEmail, changeShort(e.detail))
                          : e.action === 'recovery-code-used'
                          ? RECOVERY_CODE_UI.logUsed(e.userEmail, changeShort(e.detail))
                          : e.action === 'grant'
                          ? ADMIN_UI.logGrant(e.userEmail, e.byEmail ?? ADMIN_UI.byCommand)
                          : e.action === 'remove'
                            ? ADMIN_UI.logRemove(e.userEmail, e.byEmail ?? ADMIN_UI.byCommand)
                            : e.action === 'passkey-add'
                              ? ADMIN_PASSKEY.logAdd(e.userEmail)
                              : e.action === 'key-rotate'
                                ? ADMIN_KEY_UI.logRotate(e.userEmail, e.byEmail ?? ADMIN_UI.byCommand)
                                : ADMIN_PASSKEY.logReset(e.userEmail, e.byEmail ?? ADMIN_UI.byCommand)}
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
