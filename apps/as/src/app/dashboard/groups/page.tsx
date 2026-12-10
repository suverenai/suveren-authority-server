import Link from 'next/link';
import { cookies } from 'next/headers';
import { ensureInit } from '@/lib/init';
import { validateSession } from '@/lib/session';
import { getUserById } from '@/lib/users';
import { getUserGroups, getGroupMember, getActiveTeamMembership } from '@/lib/groups-store';
import { isSelfHosted } from '@/lib/config';

// DRAFT(team-only) T8: wording awaiting owner approval (temp/open-items-2026-12-10/selfhost-team-only-design.md).
const TEAM_ONLY_NO_TEAM = 'You are not in the team. Your administrator adds you.';

export const dynamic = 'force-dynamic';

export default async function GroupsPage() {
  await ensureInit();

  const token = cookies().get('hap-session')!.value;
  const session = (await validateSession(token))!;
  const user = (await getUserById(session.userId))!;

  const groups = await getUserGroups(user.id);
  const enriched = await Promise.all(
    groups.map(async (g) => {
      const member = await getGroupMember(g.id, user.id);
      return {
        ...g,
        myDomains: member?.domains ?? [],
        isAdmin: g.createdBy === user.id,
      };
    }),
  );

  // Personal workspaces first, then sorted by creation date
  const sorted = enriched.sort((a, b) => {
    if (a.isPersonal && !b.isPersonal) return -1;
    if (!a.isPersonal && b.isPersonal) return 1;
    return b.createdAt - a.createdAt;
  });

  // Singleton: check if user already has an active team membership
  const activeTeam = await getActiveTeamMembership(user.id);

  return (
    <>
      <div className="page-header">
        <div className="flex items-center" style={{ justifyContent: 'space-between' }}>
          <h1>My Teams</h1>
          {/* Self-hosted: accounts are team only — no creating or joining a team. */}
          {!activeTeam && !isSelfHosted && (
            <div className="flex gap-1">
              <Link href="/dashboard/groups/join" className="btn btn-secondary btn-sm">
                Join Team
              </Link>
              <Link href="/dashboard/groups/new" className="btn btn-primary btn-sm">
                Create Team
              </Link>
            </div>
          )}
        </div>
      </div>

      {/* Singleton notice (not self-hosted: there is no other team and no leaving) */}
      {activeTeam && !isSelfHosted && (
        <div className="alert alert-warning" style={{ marginBottom: '1rem' }}>
          You are in{' '}
          <Link href={`/dashboard/groups/${activeTeam.group.id}`} style={{ fontWeight: 600 }}>
            {activeTeam.group.name}
          </Link>
          . Leave that team first to create or join another.
        </div>
      )}

      {sorted.length === 0 && isSelfHosted ? (
        <p className="text-secondary">{TEAM_ONLY_NO_TEAM}</p>
      ) : sorted.length === 0 ? (
        <p className="text-secondary">
          You are not a member of any teams.{' '}
          <Link href="/dashboard/groups/new">Create one</Link> or{' '}
          <Link href="/dashboard/groups/join">join with an invite code</Link>.
        </p>
      ) : (
        sorted.map((g) => (
          <Link key={g.id} href={`/dashboard/groups/${g.id}`} style={{ textDecoration: 'none', color: 'inherit' }}>
            <div className="card" style={{ cursor: 'pointer' }}>
              <div className="flex items-center gap-1">
                <h3 style={{ fontSize: '1rem' }}>{g.name}</h3>
                {g.isPersonal && <span className="badge badge-success">personal</span>}
                {g.isAdmin && !g.isPersonal && <span className="badge">admin</span>}
              </div>
              <div className="mt-1">
                {g.myDomains.length > 0 ? (
                  g.myDomains.map(d => (
                    <span key={d} className="badge" style={{ marginRight: '0.375rem' }}>{d}</span>
                  ))
                ) : (
                  <span className="text-secondary text-sm">No domains assigned</span>
                )}
              </div>
            </div>
          </Link>
        ))
      )}
    </>
  );
}
