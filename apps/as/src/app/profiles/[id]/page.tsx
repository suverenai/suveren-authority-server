import { notFound } from 'next/navigation';
import type { Metadata } from 'next';
import { Nav } from '@/components/Nav';
import { ensureInit } from '@/lib/init';
import { canonicalUrl } from '@/shared/seo';
import { resolveProfile } from '@/lib/profiles-store';

export const dynamic = 'force-dynamic';

// Derived from the route parameter alone — no store lookup, so a metadata pass
// never costs a second read of a profile the page is about to fetch anyway.
export async function generateMetadata(props: { params: Promise<{ id: string }> }): Promise<Metadata> {
  const params = await props.params;
  const id = decodeURIComponent(params.id);
  return {
    title: `Suveren - ${id} authority profile`,
    description: `What the ${id} authority profile declares: the bounds it enforces, the scope that constrains it, and the human checkpoints it requires.`,
    alternates: { canonical: canonicalUrl(`/profiles/${params.id}`) },
  };
}

export default async function ProfileDetailPage(
  props: {
    params: Promise<{ id: string }>;
  }
) {
  const params = await props.params;
  await ensureInit();

  const profileId = decodeURIComponent(params.id);
  const profile = await resolveProfile(profileId);

  if (!profile) {
    notFound();
  }

  return (
    <>
      <Nav />
      <main className="container">
        <div className="page-header">
          <h1>{profile.id}</h1>
          <p>{profile.description}</p>
        </div>

        <div className="card mb-2">
          <h3 style={{ marginBottom: '0.75rem' }}>Bounds Schema</h3>
          <div className="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>Field</th>
                  <th>Type</th>
                  <th>Required</th>
                  <th>Description</th>
                </tr>
              </thead>
              <tbody>
                {profile.boundsSchema && Object.entries(profile.boundsSchema.fields).map(([name, field]) => (
                  <tr key={name}>
                    <td><code className="mono">{name}</code></td>
                    <td>{field.type}</td>
                    <td>{field.required ? 'Yes' : 'No'}</td>
                    <td className="text-secondary">{field.description || '-'}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
          {profile.boundsSchema && (
            <p className="text-sm text-secondary mt-1">
              Key order: {profile.boundsSchema.keyOrder.join(', ')}
            </p>
          )}
        </div>
        {profile.scopeSchema && Object.keys(profile.scopeSchema.fields).length > 0 && (
        <div className="card mb-2">
          <h3 style={{ marginBottom: '0.75rem' }}>Scope Schema <span className="text-sm text-secondary">(local only)</span></h3>
          <div className="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>Field</th>
                  <th>Type</th>
                  <th>Required</th>
                  <th>Description</th>
                </tr>
              </thead>
              <tbody>
                {Object.entries(profile.scopeSchema.fields).map(([name, field]) => (
                  <tr key={name}>
                    <td><code className="mono">{name}</code></td>
                    <td>{field.type}</td>
                    <td>{field.required ? 'Yes' : 'No'}</td>
                    <td className="text-secondary">{field.description || '-'}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
          <p className="text-sm text-secondary mt-1">
            Key order: {profile.scopeSchema.keyOrder.join(', ')}
          </p>
        </div>
        )}

        <div className="card">
          <h3 style={{ marginBottom: '0.75rem' }}>Full Definition</h3>
          <pre>{JSON.stringify(profile, null, 2)}</pre>
        </div>
      </main>
    </>
  );
}
