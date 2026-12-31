import Link from 'next/link';
import { cookies } from 'next/headers';
import { notFound } from 'next/navigation';
import { isOneCompany } from '@/lib/config';
import { ensureInit } from '@/lib/init';
import { validateSession } from '@/lib/session';
import { getUserById } from '@/lib/users';
import { getActiveTeamMembership } from '@/lib/groups-store';
import { CreateGroupForm } from './CreateGroupForm';

export const dynamic = 'force-dynamic';

export default async function NewGroupPage() {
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
          <h1>Create Team</h1>
        </div>
        <div className="card">
          <p className="text-secondary" style={{ marginBottom: '0.75rem' }}>
            You are already a member of{' '}
            <strong>{activeTeam.group.name}</strong>. Leave that team first to
            create a new one.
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
        <h1>Create Team</h1>
        <p>Create a team to manage role authority for authorizations</p>
      </div>
      <CreateGroupForm />
    </>
  );
}
