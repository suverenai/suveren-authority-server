'use client';

/** Dashboard sign-in by passkey. Shown only with SUVEREN_DEVICE_KEYS=on. Texts: DRAFT. */
import { useState } from 'react';
import { useRouter } from 'next/navigation';
import { PASSKEY_TEXTS as T } from '@/lib/device-keys/passkey-texts';

const toB64u = (b: ArrayBuffer): string => btoa(String.fromCharCode(...new Uint8Array(b))).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
const fromB64u = (s: string): Uint8Array<ArrayBuffer> => Uint8Array.from(atob(s.replace(/-/g, '+').replace(/_/g, '/') + '='.repeat((4 - (s.length % 4)) % 4)), (c) => c.charCodeAt(0));

export function PasskeySignIn({ next = '/dashboard' }: { next?: string } = {}) {
  const [error, setError] = useState('');
  const [busy, setBusy] = useState(false);
  const router = useRouter();

  async function signIn() {
    setError('');
    if (typeof window === 'undefined' || !window.PublicKeyCredential) { setError(T.signInUnsupported); return; }
    setBusy(true);
    try {
      const o = await fetch('/api/passkeys/login/options', { method: 'POST' });
      if (!o.ok) { setError(T.signInFailed); return; }
      const opts = await o.json();
      const cred = (await navigator.credentials.get({
        publicKey: { challenge: fromB64u(opts.challenge), rpId: opts.rpId, userVerification: 'required', timeout: opts.timeout },
      })) as PublicKeyCredential | null;
      if (!cred) { setError(T.signInFailed); return; }
      const r = cred.response as AuthenticatorAssertionResponse;
      const res = await fetch('/api/passkeys/login', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({
          challenge: opts.challenge, cred_id: toB64u(cred.rawId), authenticator_data: toB64u(r.authenticatorData),
          client_data_json: toB64u(r.clientDataJSON), signature: toB64u(r.signature),
          user_handle: r.userHandle ? toB64u(r.userHandle) : '',
        }),
      });
      if (!res.ok) { setError(T.signInFailed); return; }
      router.push(next);
      router.refresh();
    } catch {
      setError(T.signInFailed);
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="card" data-testid="passkey-signin">
      {error && <div className="alert alert-danger">{error}</div>}
      <button type="button" className="btn btn-primary" onClick={signIn} disabled={busy}>
        {busy ? T.signInWorking : T.signInButton}
      </button>
    </div>
  );
}
