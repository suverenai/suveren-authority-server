import Link from 'next/link';
import { cookies } from 'next/headers';
import { ensureInit } from '@/lib/init';
import { validateSession } from '@/lib/session';
import { getUserById } from '@/lib/users';
import { listAllProfiles } from '@/lib/profiles-store';

export const dynamic = 'force-dynamic';

export default async function MyProfilesPage() {
  await ensureInit();

  const token = cookies().get('hap-session')!.value;
  const session = (await validateSession(token))!;
  const user = (await getUserById(session.userId))!;

  const profiles = await listAllProfiles({ type: 'community', author: user.id });

  return (
    <>
      <div className="page-header">
        <div className="flex items-center" style={{ justifyContent: 'space-between' }}>
          <h1>My Profiles</h1>
          <Link href="/dashboard/profiles/new" className="btn btn-primary btn-sm">
            Create Profile
          </Link>
        </div>
        <p>Community profiles you have published</p>
      </div>

      {profiles.length === 0 ? (
        <p className="text-secondary">
          No community profiles yet.{' '}
          <Link href="/dashboard/profiles/new">Create your first profile.</Link>
        </p>
      ) : (
        profiles.map((p) => (
          <div key={p.id} className="card">
            <h3 style={{ fontSize: '1rem' }}>
              <Link href={`/profiles/${encodeURIComponent(p.id)}`}>{p.id}</Link>
            </h3>
            <p className="text-secondary text-sm mt-1">{p.description}</p>
          </div>
        ))
      )}
    </>
  );
}
