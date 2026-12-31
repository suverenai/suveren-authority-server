import { ensureInit } from '@/lib/init';
import { loadAllProfiles } from '@/lib/profile-fetcher';
import { RefetchButton } from './RefetchButton';
import { latestVersionPerProfile } from '@/lib/profile-versions';
import { VersionFilter } from '@/components/VersionFilter';

export const dynamic = 'force-dynamic';

export default async function AdminProfilesPage(
  props: {
    searchParams: Promise<{ versions?: string }>;
  }
) {
  const searchParams = await props.searchParams;
  await ensureInit();

  const profiles = await loadAllProfiles();
  const all = Object.values(profiles).sort((a, b) => a.id.localeCompare(b.id));
  // Default: only the newest version of each profile. `?versions=all` shows every version.
  const showAll = searchParams.versions === 'all';
  const entries = showAll ? all : latestVersionPerProfile(all);

  return (
    <>
      <div className="page-header" style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
        <div>
          <h1>Profiles</h1>
          <p>{all.length} loaded from GitHub</p>
        </div>
        <RefetchButton />
      </div>

      <VersionFilter
        showAll={showAll}
        total={all.length}
        hrefs={{ latest: '/admin/profiles', all: '/admin/profiles?versions=all' }}
      />

      <div className="card">
        <div className="table-wrap">
          <table>
            <thead>
              <tr>
                <th>Name</th>
                <th>ID</th>
                <th>Version</th>
                <th>Bounds Fields</th>
              </tr>
            </thead>
            <tbody>
              {entries.map(p => {
                // v0.3's frameSchema is retired (no field, no fallback) --
                // boundsSchema (v0.4+) is the only bounds declaration now.
                const schema = p.boundsSchema;
                const fields = schema
                  ? Object.keys(schema.fields).filter(k => k !== 'profile' && k !== 'path')
                  : [];
                return (
                  <tr key={p.id}>
                    <td style={{ fontWeight: 600 }}>{p.name ?? p.id.split('/').pop()?.replace(/@.*$/, '')}</td>
                    <td style={{ fontSize: '0.75rem', color: 'var(--text-tertiary)', fontFamily: 'monospace' }}>{p.id}</td>
                    <td>{p.version}</td>
                    <td style={{ fontSize: '0.8rem' }}>{fields.join(', ') || '—'}</td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      </div>
    </>
  );
}
