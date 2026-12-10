'use client';

/**
 * Create a dashboard passkey (device-keys plan 6.4; step 17): steps 1 and 2 here, step 3 on a granting device.
 * Functional only; texts DRAFT. The device lists the waiting request itself and shows the same six-digit code (no QR: no QR library on the AS, DEC-30); the values
 * are shown as text for now.
 */
import { useState } from 'react';
import { PASSKEY_TEXTS as T } from '@/lib/device-keys/passkey-texts';

const toB64u = (b: ArrayBuffer): string => btoa(String.fromCharCode(...new Uint8Array(b))).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
const fromB64u = (s: string): Uint8Array<ArrayBuffer> => Uint8Array.from(atob(s.replace(/-/g, '+').replace(/_/g, '/') + '='.repeat((4 - (s.length % 4)) % 4)), (c) => c.charCodeAt(0));

interface Pending { request_id: string; cred_id: string; rp_id: string; expires_at: number; code: string }

/** `isSelfHosted` (from the server page; client code cannot read the edition) only picks the intro sentence. Default false = hosted, unchanged. */
export function PasskeyRegister({ isSelfHosted = false }: { isSelfHosted?: boolean }) {
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');
  const [pending, setPending] = useState<Pending | null>(null);

  async function create() {
    setError('');
    setBusy(true);
    try {
      const o = await fetch('/api/passkeys/register/options', { method: 'POST' });
      const opts = await o.json();
      if (!o.ok) { setError(opts?.errors?.[0]?.message ?? T.failed); return; }
      const pk = opts.publicKey;
      const cred = (await navigator.credentials.create({
        publicKey: {
          challenge: fromB64u(pk.challenge), rp: pk.rp, user: { ...pk.user, id: fromB64u(pk.user.id) },
          pubKeyCredParams: pk.pubKeyCredParams, authenticatorSelection: pk.authenticatorSelection, attestation: 'none', timeout: pk.timeout,
          excludeCredentials: pk.excludeCredentials.map((c: { id: string }) => ({ type: 'public-key', id: fromB64u(c.id) })),
        },
      })) as PublicKeyCredential | null;
      if (!cred) { setError(T.failed); return; }
      const r = cred.response as AuthenticatorAttestationResponse;
      // `pub` is the COSE key inside the attestation object (the AS checks they are the same).
      const res = await fetch('/api/passkeys/register/credential', {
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
      if (!res.ok) { setError(out?.errors?.[0]?.message ?? T.failed); return; }
      setPending(out);
    } catch {
      setError(T.failed);
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="card" data-testid="passkey-register">
      <p className="text-secondary text-sm mb-2">{isSelfHosted ? T.pageIntroSelfHosted : T.pageIntro}</p>
      {error && <div className="alert alert-danger">{error}</div>}
      {!pending && (
        <button type="button" className="btn btn-primary" onClick={create} disabled={busy}>{busy ? T.creating : T.createButton}</button>
      )}
      {pending && (
        <div data-testid="passkey-pending">
          <p>{T.approveOnDevice}</p>
          <p className="text-2xl font-mono tracking-widest" data-testid="passkey-code">{pending.code.slice(0, 3)} {pending.code.slice(3)}</p>
          <dl>
            <dt>{T.expiresLabel}</dt><dd>{new Date(pending.expires_at * 1000).toLocaleTimeString()}</dd>
          </dl>
          <details className="text-secondary text-sm">
            <summary>{T.detailsLabel}</summary>
            <dl>
              <dt>{T.requestLabel}</dt><dd><code data-testid="passkey-request-id">{pending.request_id}</code></dd>
              <dt>{T.passkeyLabel}</dt><dd><code data-testid="passkey-cred-id">{pending.cred_id}</code></dd>
            </dl>
          </details>
        </div>
      )}
    </div>
  );
}

/**
 * The credential's COSE key, cut out of the authenticator data inside the attestation object (fmt "none"): the
 * bytes after rpIdHash(32) flags(1) signCount(4) aaguid(16) credIdLen(2) credId. Read with a minimal CBOR walk of
 * the top-level map; the AS verifies all of it again.
 */
function coseFromAttestation(att: Uint8Array): string | null {
  try {
    const authData = findAuthData(att);
    if (!authData) return null;
    const idLen = (authData[53] << 8) | authData[54];
    const start = 55 + idLen;
    const end = start + cborItemLength(authData, start);
    return toB64u(authData.slice(start, end).buffer);
  } catch {
    return null;
  }
}

function readHead(b: Uint8Array, at: number): { major: number; arg: number; next: number } {
  const major = b[at] >> 5;
  const info = b[at] & 31;
  if (info < 24) return { major, arg: info, next: at + 1 };
  if (info === 24) return { major, arg: b[at + 1], next: at + 2 };
  if (info === 25) return { major, arg: (b[at + 1] << 8) | b[at + 2], next: at + 3 };
  if (info === 26) return { major, arg: ((b[at + 1] << 24) >>> 0) + (b[at + 2] << 16) + (b[at + 3] << 8) + b[at + 4], next: at + 5 };
  throw new Error('cbor');
}

function cborItemLength(b: Uint8Array, at: number): number {
  const h = readHead(b, at);
  let p = h.next;
  if (h.major === 0 || h.major === 1 || h.major === 7) return p - at;
  if (h.major === 2 || h.major === 3) return p + h.arg - at;
  if (h.major === 4) { for (let i = 0; i < h.arg; i++) p += cborItemLength(b, p); return p - at; }
  if (h.major === 5) { for (let i = 0; i < h.arg * 2; i++) p += cborItemLength(b, p); return p - at; }
  throw new Error('cbor');
}

function findAuthData(att: Uint8Array): Uint8Array | null {
  const top = readHead(att, 0);
  if (top.major !== 5) return null;
  let p = top.next;
  for (let i = 0; i < top.arg; i++) {
    const k = readHead(att, p);
    const key = k.major === 3 ? new TextDecoder().decode(att.slice(k.next, k.next + k.arg)) : null;
    p += cborItemLength(att, p);
    if (key === 'authData') {
      const v = readHead(att, p);
      return att.slice(v.next, v.next + v.arg);
    }
    p += cborItemLength(att, p);
  }
  return null;
}
