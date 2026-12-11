'use client';

/**
 * What the admin pages show to an administrator whose session was not opened with a passkey (lib/admin-passkey.ts
 * `adminGate`): register a passkey (the bootstrap, right after the first sign-in with the API key), or sign in with
 * the passkey the account has. Texts: lib/member-texts.ts ADMIN_PASSKEY (approved by the owner 2026-12-11).
 */
import { useState } from 'react';
import { ADMIN_PASSKEY as T, ADMIN_KEY_UI } from '@/lib/member-texts';
import { PasskeySignIn } from '../login/PasskeySignIn';
import { toB64u, fromB64u, coseFromAttestation } from '../dashboard/passkeys/PasskeyRegister';

export function AdminPasskeyGate({ gate, selfHosted = false }: { gate: 'register' | 'signin' | 'unavailable'; selfHosted?: boolean }) {
  const [registered, setRegistered] = useState(false);
  if (gate === 'unavailable') {
    return (
      <div className="card" data-testid="admin-passkey-unavailable">
        <p>{T.unavailable}</p>
      </div>
    );
  }
  if (gate === 'signin' || registered) {
    return (
      <div data-testid="admin-passkey-signin">
        <div className="page-header">
          <h1>{T.signinTitle}</h1>
          <p>{registered ? T.registered : T.signinLead}</p>
          {registered && selfHosted && <p className="text-sm text-secondary" data-testid="admin-key-file-hint">{ADMIN_KEY_UI.removeKeyFile}</p>}
        </div>
        <PasskeySignIn next="/admin/users" />
      </div>
    );
  }
  return <RegisterAdminPasskey onDone={() => setRegistered(true)} />;
}

function RegisterAdminPasskey({ onDone }: { onDone: () => void }) {
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');

  async function register() {
    setError('');
    setBusy(true);
    try {
      const o = await fetch('/api/admin/passkey/options', { method: 'POST' });
      const opts = await o.json();
      if (!o.ok) { setError(opts?.errors?.[0]?.message ?? T.registerFailed); return; }
      const pk = opts.publicKey;
      const cred = (await navigator.credentials.create({
        publicKey: {
          challenge: fromB64u(pk.challenge), rp: pk.rp, user: { ...pk.user, id: fromB64u(pk.user.id) },
          pubKeyCredParams: pk.pubKeyCredParams, authenticatorSelection: pk.authenticatorSelection, attestation: 'none', timeout: pk.timeout,
          excludeCredentials: pk.excludeCredentials.map((c: { id: string }) => ({ type: 'public-key', id: fromB64u(c.id) })),
        },
      })) as PublicKeyCredential | null;
      if (!cred) { setError(T.registerFailed); return; }
      const r = cred.response as AuthenticatorAttestationResponse;
      const res = await fetch('/api/admin/passkey/credential', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({
          request_id: opts.request_id,
          registration: {
            cred_id: toB64u(cred.rawId), pub: coseFromAttestation(new Uint8Array(r.attestationObject)) ?? '', rp_id: pk.rp.id,
            client_data_json: toB64u(r.clientDataJSON), attestation_object: toB64u(r.attestationObject),
          },
        }),
      });
      const out = await res.json();
      if (!res.ok) { setError(out?.errors?.[0]?.message ?? T.registerFailed); return; }
      onDone();
    } catch {
      setError(T.registerFailed);
    } finally {
      setBusy(false);
    }
  }

  return (
    <div data-testid="admin-passkey-register">
      <div className="page-header">
        <h1>{T.registerTitle}</h1>
        <p>{T.registerLead}</p>
      </div>
      <div className="card">
        {error && <div className="alert alert-danger" role="alert">{error}</div>}
        <button type="button" className="btn btn-primary" onClick={register} disabled={busy}>
          {busy ? T.registering : T.registerButton}
        </button>
      </div>
    </div>
  );
}
