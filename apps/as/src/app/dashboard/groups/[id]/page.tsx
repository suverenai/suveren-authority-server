import Link from 'next/link';
import { cookies } from 'next/headers';
import { notFound } from 'next/navigation';
import { ensureInit } from '@/lib/init';
import { validateSession } from '@/lib/session';
import { getUserById } from '@/lib/users';
import { getGroup, getGroupMembers, getGroupMember, memberStatus, getActiveTeamMembership } from '@/lib/groups-store';
import { GroupActions } from './GroupActions';
import { ProfileConfigTab } from './ProfileConfigTab';
import { ActivityTab } from './ActivityTab';
import { DeleteGroupForm } from './DeleteGroupForm';
import { JoinRequests } from './JoinRequests';
import { LeaveGroupForm } from './LeaveGroupForm';
import { isOneCompany } from '@/lib/config';
import { LEFT_TEAM_TEXT } from '@/lib/left-team-text';
import { deviceKeysEnabled } from '@/lib/device-keys/flag';
import { memberIsListed, teamHasList } from '@/lib/device-keys/team-trust';

// Self-hosted: the tab keeps only the admin hand-over (approved 2026-12-10).
const TEAM_ONLY_ADMIN_TAB = 'Hand over admin';

export const dynamic = 'force-dynamic';

export default async function GroupDetailPage({
  params,
  searchParams,
}: {
  params: { id: string };
  searchParams: { tab?: string };
}) {
  await ensureInit();

  const token = cookies().get('hap-session')!.value;
  const session = (await validateSession(token))!;
  const user = (await getUserById(session.userId))!;

  const group = await getGroup(params.id);
  if (!group) notFound();

  const membership = await getGroupMember(params.id, user.id);
  if (!membership) notFound();
  // Text round 2026-12-31, item 72 (decided A): after leaving (or being disabled) the team's page and its data are refused:
  // no name, no members, no email addresses, no invite code.
  if (memberStatus(membership) === 'disabled' && group.createdBy !== user.id) {
    return (
      <div className="card" data-testid="team-page-refused">
        <p>{LEFT_TEAM_TEXT.pageRefused}</p>
        <Link href="/dashboard/groups">My Teams</Link>
      </div>
    );
  }

  const isAdmin = group.createdBy === user.id;
  const activeTab = searchParams.tab || 'members';

  // Personal is paused while the account is active in a team: show why,
  // right where the person would otherwise expect to use/create personal mandates.
  const activeTeamElsewhere = group.isPersonal ? await getActiveTeamMembership(user.id) : null;

  // Sole-admin banner: admin is sole admin if no other active member exists
  // (only relevant for non-personal teams)
  let isSoleAdmin = false;
  if (isAdmin && !group.isPersonal) {
    const allMembers = await getGroupMembers(params.id);
    const otherActiveMembers = allMembers.filter(
      (m) => m.userId !== user.id && memberStatus(m) === 'active',
    );
    isSoleAdmin = otherActiveMembers.length === 0;
  }

  return (
    <>
      <div className="page-header">
        <h1>
          {group.isPersonal ? 'Personal Workspace' : 'Team'}
          {group.isPersonal && <span className="badge badge-success" style={{ marginLeft: '0.5rem', verticalAlign: 'middle' }}>personal</span>}
          {isAdmin && !group.isPersonal && <span className="badge" style={{ marginLeft: '0.5rem', verticalAlign: 'middle' }}>admin</span>}
        </h1>
        <p style={{ fontSize: '1.05rem', fontWeight: 600, marginTop: '0.25rem', marginBottom: '0.25rem' }}>
          {group.name}
        </p>
        <p>
          Team ID: <code className="mono">{group.id}</code>
        </p>
      </div>

      {/* Personal-paused notice: no new personal mandates/proposals/tickets while in a team */}
      {activeTeamElsewhere && (
        <div className="alert alert-warning" style={{ marginBottom: '1rem' }}>
          Personal is paused while you&apos;re in{' '}
          <Link href={`/dashboard/groups/${activeTeamElsewhere.group.id}`} style={{ fontWeight: 600 }}>
            {activeTeamElsewhere.group.name}
          </Link>
          . No new personal mandates, proposals, or tickets until you leave the team.
        </div>
      )}

      {/* Sole-admin banner (not self-hosted: nobody leaves the team there) */}
      {isSoleAdmin && !isOneCompany && (
        <div className="alert alert-warning" style={{ marginBottom: '1rem' }}>
          You are the sole admin. To leave the team, first{' '}
          <Link href={`/dashboard/groups/${group.id}?tab=delete`} style={{ fontWeight: 600 }}>
            transfer admin
          </Link>{' '}
          to another member.
        </div>
      )}

      <div className="tabs">
        <Link href={`/dashboard/groups/${group.id}`} className={`tab ${activeTab === 'members' ? 'active' : ''}`}>
          Members
        </Link>
        <Link href={`/dashboard/groups/${group.id}?tab=profiles`} className={`tab ${activeTab === 'profiles' ? 'active' : ''}`}>
          Profiles
        </Link>
        <Link href={`/dashboard/groups/${group.id}?tab=activity`} className={`tab ${activeTab === 'activity' ? 'active' : ''}`}>
          Activity
        </Link>
        {isAdmin && !group.isPersonal && (
          <Link
            href={`/dashboard/groups/${group.id}?tab=delete`}
            className={`tab ${activeTab === 'delete' ? 'active' : ''}`}
            style={activeTab === 'delete' ? { color: 'var(--text-danger, #dc2626)' } : {}}
          >
            {isOneCompany ? TEAM_ONLY_ADMIN_TAB : 'Delete Team'}
          </Link>
        )}
      </div>

      {activeTab === 'members' && (
        <MembersTab
          groupId={group.id}
          group={group}
          isAdmin={isAdmin}
          currentUserId={user.id}
          currentMemberStatus={memberStatus(membership)}
        />
      )}

      {activeTab === 'profiles' && (
        <ProfilesTabWrapper groupId={group.id} isAdmin={isAdmin} />
      )}

      {activeTab === 'activity' && (
        <ActivityTab groupId={group.id} />
      )}

      {activeTab === 'delete' && isAdmin && !group.isPersonal && (
        <DeleteTabWrapper groupId={group.id} groupName={group.name} currentUserId={user.id} allowDelete={!isOneCompany} />
      )}
    </>
  );
}

// ─── MembersTab ───────────────────────────────────────────────────────────────

async function MembersTab({
  groupId,
  group,
  isAdmin,
  currentUserId,
  currentMemberStatus,
}: {
  groupId: string;
  group: { name: string; inviteCode: string; createdBy: string; isPersonal?: boolean };
  isAdmin: boolean;
  currentUserId: string;
  currentMemberStatus: 'active' | 'disabled';
}) {
  const members = await getGroupMembers(groupId);

  const enrichedMembers = await Promise.all(
    members.map(async (m) => {
      const memberUser = await getUserById(m.userId);
      const isOrphan = !memberUser;
      return {
        ...m,
        name: isOrphan ? '(account removed)' : memberUser.name,
        email: isOrphan ? '' : memberUser.email,
        effectiveStatus: memberStatus(m),
        isOrphan,
        // The team's signed member list names this person: only a new signed list (the admin's gateway) removes them.
        // An active person the list names, or a removed person in a team that has a list (re-added only by a list the admin signs).
        listed: !isOrphan && !group.isPersonal && deviceKeysEnabled() && (memberStatus(m) === 'active' ? await memberIsListed(groupId, m.userId) : await teamHasList(groupId)),
      };
    }),
  );

  return (
    <>
      {isAdmin && !group.isPersonal && <JoinRequests groupId={groupId} />}

      {/* Self-hosted: accounts are team only — no leaving; the administrator removes the account. */}
      {!isAdmin && !group.isPersonal && currentMemberStatus === 'active' && !isOneCompany && (
        <LeaveGroupForm groupId={groupId} groupName={group.name} />
      )}

      {/* Self-hosted: nobody joins with a code — every account is already in the team. */}
      {isAdmin && !group.isPersonal && !isOneCompany && (
        <div className="card mb-2">
          <h3 style={{ marginBottom: '0.5rem' }}>Invite Code</h3>
          <div className="flex items-center gap-1">
            <code className="mono" style={{ fontSize: '1.1rem' }}>{group.inviteCode}</code>
          </div>
          <p className="text-secondary text-sm mt-1">
            Share this code with team members to let them join.
          </p>
        </div>
      )}

      <div className="card">
        <h3 style={{ marginBottom: '0.75rem' }}>Members ({enrichedMembers.length})</h3>
        <div className="table-wrap">
          <table>
            <thead>
              <tr>
                <th>Name</th>
                {!group.isPersonal && <th>Status</th>}
                {isAdmin && !group.isPersonal && <th>Actions</th>}
              </tr>
            </thead>
            <tbody>
              {enrichedMembers.map((m) => (
                <tr
                  key={m.userId}
                  style={m.effectiveStatus === 'disabled' ? { opacity: 0.5 } : undefined}
                >
                  <td>
                    {m.isOrphan ? (
                      <span className="text-tertiary" style={{ fontStyle: 'italic' }}>{m.name}</span>
                    ) : (
                      m.name
                    )}
                    {m.userId === group.createdBy && (
                      <span className="badge" style={{ marginLeft: '0.5rem' }}>admin</span>
                    )}
                  </td>
                  {!group.isPersonal && (
                    <td>
                      <span
                        className={`badge ${m.effectiveStatus === 'disabled' ? 'badge-danger' : 'badge-success'}`}
                        style={{ textTransform: 'capitalize' }}
                      >
                        {m.effectiveStatus}
                      </span>
                    </td>
                  )}
                  {isAdmin && !group.isPersonal && (
                    <td>
                      <GroupActions
                        groupId={groupId}
                        userId={m.userId}
                        isAdmin={m.userId === group.createdBy}
                        memberStatus={m.effectiveStatus}
                        isSelf={m.userId === currentUserId}
                        isOrphan={m.isOrphan}
                        listed={m.listed}
                      />
                    </td>
                  )}
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>
    </>
  );
}

// ─── DeleteTabWrapper ─────────────────────────────────────────────────────────
// Resolves eligible transfer members server-side before rendering DeleteGroupForm.

async function DeleteTabWrapper({
  groupId,
  groupName,
  currentUserId,
  allowDelete,
}: {
  groupId: string;
  groupName: string;
  currentUserId: string;
  allowDelete: boolean;
}) {
  const members = await getGroupMembers(groupId);
  const eligible = await Promise.all(
    members
      .filter((m) => m.userId !== currentUserId && memberStatus(m) === 'active')
      .map(async (m) => {
        const u = await getUserById(m.userId);
        return { userId: m.userId, name: u?.name ?? m.userId };
      }),
  );

  return (
    <DeleteGroupForm
      groupId={groupId}
      groupName={groupName}
      eligibleTransferMembers={eligible}
      allowDelete={allowDelete}
    />
  );
}

// ─── ProfilesTabWrapper ───────────────────────────────────────────────────────
// Server component that resolves member names, then renders the client tab.

async function ProfilesTabWrapper({ groupId, isAdmin }: { groupId: string; isAdmin: boolean }) {
  const members = await getGroupMembers(groupId);
  const enrichedMembers = await Promise.all(
    members.map(async (m) => {
      const u = await getUserById(m.userId);
      return { userId: m.userId, name: u?.name ?? m.userId };
    }),
  );

  return (
    <ProfileConfigTab
      groupId={groupId}
      isAdmin={isAdmin}
      members={enrichedMembers}
    />
  );
}
