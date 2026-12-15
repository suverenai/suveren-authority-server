'use client';

/**
 * One company only (the Users page renders these only with SUVEREN_MULTI_COMPANY off, the default): add a person to the company
 * team, and the administrator's one-time sign-in code (lib/member-signin-code.ts). Texts: lib/member-texts.ts.
 * The code is shown on this page only, once, from the answer of the route that made it.
 */
import { useState } from 'react';
import { useRouter } from 'next/navigation';
import { MEMBER_UI as T, ADMIN_UI as A, ADMIN_PASSKEY as P } from '@/lib/member-texts';

function until(expiresAtSec: number): string {
  return new Date(expiresAtSec * 1000).toLocaleString();
}

async function call(url: string, method: 'POST' | 'DELETE', body?: unknown): Promise<{ ok: boolean; data: Record<string, unknown> }> {
  const res = await fetch(url, {
    method,
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(body ?? {}),
  });
  const data = (await res.json().catch(() => ({}))) as Record<string, unknown>;
  return { ok: res.ok, data };
}

function CodePanel({ code, expiresAt, onClose }: { code: string; expiresAt: number; onClose: () => void }) {
  return (
    <div className="card" role="status" style={{ marginTop: '0.75rem' }}>
      <p style={{ fontWeight: 600, marginBottom: '0.5rem' }}>{T.codeTitle}</p>
      <p className="mono" style={{ fontSize: '1.75rem', letterSpacing: '0.25em', margin: '0.25rem 0 0.75rem' }}>{code}</p>
      <p className="text-sm">{T.codeHowTo}</p>
      <p className="text-sm text-secondary">{T.codeRules(until(expiresAt))}</p>
      <button className="btn btn-secondary btn-sm" onClick={onClose}>{T.close}</button>
    </div>
  );
}

/** "Sign-in code" for one account, and "Cancel code" while one is open. */
export function SigninCodeControl({ userId, openUntil }: { userId: string; openUntil?: number }) {
  const [loading, setLoading] = useState(false);
  const [shown, setShown] = useState<{ code: string; expiresAt: number } | null>(null);
  const router = useRouter();

  async function make() {
    if (openUntil && !confirm(T.codeReplaceConfirm)) return;
    setLoading(true);
    try {
      const r = await call(`/api/admin/users/${userId}/signin-code`, 'POST');
      if (!r.ok || typeof r.data.code !== 'string') alert(typeof r.data.error === 'string' ? r.data.error : T.failed);
      else setShown({ code: r.data.code, expiresAt: Number(r.data.expires_at) });
      router.refresh();
    } catch {
      alert(T.failed);
    } finally {
      setLoading(false);
    }
  }

  async function cancel() {
    if (!confirm(T.cancelConfirm)) return;
    setLoading(true);
    try {
      const r = await call(`/api/admin/users/${userId}/signin-code`, 'DELETE');
      if (!r.ok) alert(typeof r.data.error === 'string' ? r.data.error : T.failed);
      setShown(null);
      router.refresh();
    } catch {
      alert(T.failed);
    } finally {
      setLoading(false);
    }
  }

  return (
    <span style={{ display: 'inline-flex', flexDirection: 'column', gap: '0.25rem' }}>
      <span style={{ display: 'inline-flex', gap: '0.375rem', flexWrap: 'wrap', alignItems: 'center' }}>
        <button className="btn btn-secondary btn-sm" onClick={make} disabled={loading}>{loading ? '...' : T.codeButton}</button>
        {openUntil && (
          <>
            <span className="text-sm text-secondary">{T.codeOpen(until(openUntil))}</span>
            <button className="btn btn-sm" onClick={cancel} disabled={loading}>{T.cancelCode}</button>
          </>
        )}
      </span>
      {shown && <CodePanel code={shown.code} expiresAt={shown.expiresAt} onClose={() => setShown(null)} />}
    </span>
  );
}

interface Added {
  user: { id: string; name: string; email: string };
  team: { name: string };
  email_delivers: boolean;
  signin_code_available: boolean;
  admin: boolean;
}

/** "Add a person": name and email; administrator only when ticked and confirmed. */
export function AddMemberForm() {
  const [name, setName] = useState('');
  const [email, setEmail] = useState('');
  const [admin, setAdmin] = useState(false);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState('');
  const [added, setAdded] = useState<Added | null>(null);
  const [sent, setSent] = useState(false);
  const [shown, setShown] = useState<{ code: string; expiresAt: number } | null>(null);
  const router = useRouter();

  async function add(e: React.FormEvent) {
    e.preventDefault();
    setError('');
    if (admin && !confirm(T.adminConfirm)) return;
    setLoading(true);
    try {
      const r = await call('/api/admin/members', 'POST', { name, email, admin });
      if (!r.ok) {
        setError(typeof r.data.error === 'string' ? r.data.error : T.failed);
        return;
      }
      setAdded(r.data as unknown as Added);
      setSent(false);
      setShown(null);
      setName('');
      setEmail('');
      setAdmin(false);
      router.refresh();
    } catch {
      setError(T.failed);
    } finally {
      setLoading(false);
    }
  }

  async function sendEmail() {
    if (!added) return;
    setLoading(true);
    try {
      const res = await fetch(`/api/admin/users/${added.user.id}/send-login`, { method: 'POST' });
      if (!res.ok) {
        const data = await res.json().catch(() => ({}));
        alert(data.error || T.failed);
      } else setSent(true);
    } catch {
      alert(T.failed);
    } finally {
      setLoading(false);
    }
  }

  async function showCode() {
    if (!added) return;
    setLoading(true);
    try {
      const r = await call(`/api/admin/users/${added.user.id}/signin-code`, 'POST');
      if (!r.ok || typeof r.data.code !== 'string') alert(typeof r.data.error === 'string' ? r.data.error : T.failed);
      else setShown({ code: r.data.code, expiresAt: Number(r.data.expires_at) });
      router.refresh();
    } catch {
      alert(T.failed);
    } finally {
      setLoading(false);
    }
  }

  return (
    <div className="card" style={{ marginBottom: '1rem' }}>
      <p style={{ fontWeight: 600, marginBottom: '0.25rem' }}>{T.addTitle}</p>
      <p className="text-sm text-secondary" style={{ marginBottom: '0.75rem' }}>{T.addLead}</p>
      <form onSubmit={add} style={{ display: 'flex', flexDirection: 'column', gap: '0.5rem', maxWidth: '28rem' }}>
        <label className="text-sm" htmlFor="member-name">{T.nameLabel}</label>
        <input id="member-name" className="form-input" value={name} maxLength={80} required onChange={(e) => setName(e.target.value)} />
        <label className="text-sm" htmlFor="member-email">{T.emailLabel}</label>
        <input id="member-email" className="form-input" type="email" value={email} maxLength={254} required onChange={(e) => setEmail(e.target.value)} />
        <label className="text-sm" style={{ display: 'flex', gap: '0.5rem', alignItems: 'flex-start' }}>
          <input type="checkbox" checked={admin} onChange={(e) => setAdmin(e.target.checked)} />
          <span>
            {T.adminLabel}
            <br />
            <span className="text-secondary">{T.adminHint}</span>
          </span>
        </label>
        {error && <p className="text-sm" role="alert" style={{ color: 'var(--text-danger, #dc2626)' }}>{error}</p>}
        <div>
          <button className="btn btn-primary btn-sm" type="submit" disabled={loading}>{loading ? '...' : T.addButton}</button>
        </div>
      </form>
      {added && (
        <div role="status" style={{ marginTop: '1rem' }}>
          <p>{T.added(added.user.name, added.team.name)}</p>
          {added.admin && <p className="text-sm">{A.addedAdmin}</p>}
          <div style={{ display: 'flex', gap: '0.375rem', flexWrap: 'wrap', marginTop: '0.5rem' }}>
            {added.email_delivers && (
              <button className="btn btn-secondary btn-sm" onClick={sendEmail} disabled={loading || sent}>{sent ? T.sent : T.sendEmail}</button>
            )}
            {added.signin_code_available && (
              <button className="btn btn-secondary btn-sm" onClick={showCode} disabled={loading}>{T.showCode}</button>
            )}
          </div>
          {shown && <CodePanel code={shown.code} expiresAt={shown.expiresAt} onClose={() => setShown(null)} />}
        </div>
      )}
    </div>
  );
}

/**
 * "Make administrator" / "Remove administrator" for one account, with a confirm. An administrator through the server
 * setting ADMIN_USER_IDS gets no button: only that setting can change it.
 */
export function AdminRoleControl({ userId, name, granted, viaSetting }: { userId: string; name: string; granted: boolean; viaSetting: boolean }) {
  const [loading, setLoading] = useState(false);
  const router = useRouter();
  if (viaSetting) return null;

  async function change() {
    if (!confirm(granted ? A.removeAdminConfirm(name) : A.makeAdminConfirm(name))) return;
    setLoading(true);
    try {
      const r = await call(`/api/admin/users/${userId}/admin`, granted ? 'DELETE' : 'POST');
      if (!r.ok) alert(typeof r.data.error === 'string' ? r.data.error : T.failed);
      router.refresh();
    } catch {
      alert(T.failed);
    } finally {
      setLoading(false);
    }
  }

  return (
    <button className="btn btn-secondary btn-sm" onClick={change} disabled={loading}>
      {loading ? '...' : granted ? A.removeAdmin : A.makeAdmin}
    </button>
  );
}

/**
 * Break-glass, both editions: "Remove passkeys" for another administrator who lost theirs (lib/admin-passkey.ts
 * `resetAdminPasskeys`). They then sign in once with their API key and register a new passkey.
 */
export function PasskeyResetControl({ userId, name }: { userId: string; name: string }) {
  const [loading, setLoading] = useState(false);
  const router = useRouter();

  async function reset() {
    if (!confirm(P.resetConfirm(name))) return;
    setLoading(true);
    try {
      const r = await call(`/api/admin/users/${userId}/passkeys`, 'DELETE');
      if (!r.ok) alert(typeof r.data.error === 'string' ? r.data.error : T.failed);
      router.refresh();
    } catch {
      alert(T.failed);
    } finally {
      setLoading(false);
    }
  }

  return (
    <button className="btn btn-secondary btn-sm" onClick={reset} disabled={loading}>
      {loading ? '...' : P.resetButton}
    </button>
  );
}
