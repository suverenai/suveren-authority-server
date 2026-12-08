import { permanentRedirect } from 'next/navigation';

// Alias: /verify/:id → the canonical short route /t/:id (v0.7; was /r/:id).
export default function VerifyAlias({ params }: { params: { id: string } }) {
  permanentRedirect(`/t/${params.id}`);
}
