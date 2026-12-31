import { permanentRedirect } from 'next/navigation';

// Alias: /verify/:id → the canonical short route /t/:id (v0.7; was /r/:id).
export default async function VerifyAlias(props: { params: Promise<{ id: string }> }) {
  const params = await props.params;
  permanentRedirect(`/t/${params.id}`);
}
