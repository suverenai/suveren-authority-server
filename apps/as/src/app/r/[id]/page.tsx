import { permanentRedirect } from 'next/navigation';

/**
 * Permanent (308) redirect (v0.7 wire switch, public paths): /r/:id is printed
 * in sent emails, published pages, and held by external verifiers who have
 * no way to update a stored URL -- unlike the internal API (410,
 * no alias), an existing public link here MUST keep working. Moved to
 * /t/:id. `permanentRedirect` (not `redirect`) is what actually emits 308
 * rather than Next's default temporary 307.
 */
export default async function VerifyAlias(props: { params: Promise<{ id: string }> }) {
  const params = await props.params;
  permanentRedirect(`/t/${params.id}`);
}
