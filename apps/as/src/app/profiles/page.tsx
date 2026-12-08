import { alternates } from '@/shared/seo';
import type { Metadata } from 'next';

export const metadata: Metadata = {
  title: 'Suveren - Authority profiles',
  description:
    'The catalogue of authority profiles: what each kind of delegated authority means, which bounds it declares, and which human checkpoints it requires.',
  alternates: alternates('/profiles'),
};

import Link from 'next/link';
import { Nav } from '@/components/Nav';
import { ensureInit } from '@/lib/init';
import { listAllProfiles } from '@/lib/profiles-store';
import { latestVersionPerProfile } from '@/lib/profile-versions';
import { VersionFilter } from '@/components/VersionFilter';

/** `/profiles` with the given filters; empty ones dropped so the default stays the bare path. */
function profilesHref(params: { type?: string; q?: string; versions?: string }): string {
  const qs = new URLSearchParams();
  for (const [k, v] of Object.entries(params)) if (v) qs.set(k, v);
  const s = qs.toString();
  return s ? `/profiles?${s}` : '/profiles';
}

export const dynamic = 'force-dynamic';

export default async function ProfilesPage({
  searchParams,
}: {
  searchParams: { type?: string; q?: string; versions?: string };
}) {
  await ensureInit();

  const allProfiles = await listAllProfiles({
    type: searchParams.type as 'protocol' | 'community' | undefined,
    q: searchParams.q,
  });
  // Default: only the newest version of each profile. `?versions=all` shows every version.
  const showAll = searchParams.versions === 'all';
  const versions = showAll ? 'all' : undefined;
  const profiles = showAll ? allProfiles : latestVersionPerProfile(allProfiles);

  return (
    <>
      <Nav />
      <main className="container">
        <div className="page-header">
          <h1>Profiles</h1>
          <p>A profile is a reusable authorization template. It defines what an agent is allowed to do — which actions, through which execution paths, under which domain authority — before any attestation is issued. Profiles turn authorization policy into structured, machine-verifiable configuration.</p>
        </div>

        <div className="flex gap-2 mb-2">
          <Link
            href={profilesHref({ q: searchParams.q, versions })}
            className={`btn btn-sm ${!searchParams.type ? 'btn-primary' : 'btn-secondary'}`}
          >
            All
          </Link>
          <Link
            href={profilesHref({ type: 'protocol', q: searchParams.q, versions })}
            className={`btn btn-sm ${searchParams.type === 'protocol' ? 'btn-primary' : 'btn-secondary'}`}
          >
            Protocol
          </Link>
          <Link
            href={profilesHref({ type: 'community', q: searchParams.q, versions })}
            className={`btn btn-sm ${searchParams.type === 'community' ? 'btn-primary' : 'btn-secondary'}`}
          >
            Community
          </Link>
        </div>

        <VersionFilter
          showAll={showAll}
          total={allProfiles.length}
          hrefs={{
            latest: profilesHref({ type: searchParams.type, q: searchParams.q }),
            all: profilesHref({ type: searchParams.type, q: searchParams.q, versions: 'all' }),
          }}
        />

        {profiles.length === 0 ? (
          <p className="text-secondary">No profiles found.</p>
        ) : (
          profiles.map((p) => (
            <div key={p.id} className="card">
              <div className="flex items-center gap-1">
                <h3 style={{ fontSize: '1rem' }}>
                  <Link href={`/profiles/${encodeURIComponent(p.id)}`}>{p.id}</Link>
                </h3>
                <span className="badge">v{p.version}</span>
              </div>
              <p className="text-secondary text-sm mt-1">{p.description}</p>
            </div>
          ))
        )}
      </main>
    </>
  );
}
