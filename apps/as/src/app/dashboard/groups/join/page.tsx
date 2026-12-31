import Link from 'next/link';
import { cookies } from 'next/headers';
import { notFound } from 'next/navigation';
import { isOneCompany } from '@/lib/config';
import { ensureInit } from '@/lib/init';
import { validateSession } from '@/lib/session';
import { getUserById } from '@/lib/users';
import { getActiveTeamMembership } from '@/lib/groups-store';
import { JoinGroupForm } from './JoinGroupForm';

export const dynamic = 'force-dynamic';

export default async function JoinGroupPage() {
  // Self-hosted: accounts are team only — nobody creates or joins a team here.
  if (isOneCompany) notFound();
  await ensureInit();

  const token = (await cookies()).get('hap-session')!.value;
  const session = (await validateSession(token))!;
  const user = (await getUserById(session.userId))!;

  const activeTeam = await getActiveTeamMembership(user.id);

  if (activeTeam) {
    return (
      <>
        <div className="page-header">
          <h1>Join Team</h1>
        </div>
        <div className="card">
          <p className="text-secondary" style={{ marginBottom: '0.75rem' }}>
            You are already a member of{' '}
            <strong>{activeTeam.group.name}</strong>. Leave that team first to
            join a different one.
          </p>
          <Link href={`/dashboard/groups/${activeTeam.group.id}`} className="btn btn-secondary">
            Go to {activeTeam.group.name}
          </Link>
        </div>
      </>
    );
  }

  return (
    <>
      <div className="page-header">
        <h1>Join Team</h1>
        <p>Enter an invite code to join an existing team</p>
      </div>
      <JoinGroupForm />
    </>
  );
}
