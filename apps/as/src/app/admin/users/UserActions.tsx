'use client';

import { useState } from 'react';
import { useRouter } from 'next/navigation';

export function SendLoginButton({ userId, email }: { userId: string; email: string }) {
  const [loading, setLoading] = useState(false);
  const [sent, setSent] = useState(false);
  const router = useRouter();

  async function handle() {
    setLoading(true);
    try {
      const res = await fetch(`/api/admin/users/${userId}/send-login`, { method: 'POST' });
      const data = await res.json();
      if (!res.ok) {
        alert(data.error || 'Failed');
      } else {
        // No email delivery configured (EMAIL_TRANSPORT=none, or console-only
        // dev) — the link never reaches an inbox, so hand it to the operator
        // directly instead of reporting a false "Sent".
        if (data.loginUrl) {
          window.prompt('Email is not configured to deliver. Copy this login link:', data.loginUrl);
        }
        setSent(true);
        setTimeout(() => setSent(false), 3000);
      }
    } catch {
      alert('Network error');
    } finally {
      setLoading(false);
    }
  }

  return (
    <button className="btn btn-secondary btn-sm" onClick={handle} disabled={loading || sent}>
      {sent ? 'Sent' : loading ? '...' : 'Send Login'}
    </button>
  );
}

export function SuspendButton({ userId, currentStatus }: { userId: string; currentStatus?: string }) {
  const [loading, setLoading] = useState(false);
  const router = useRouter();
  const isSuspended = currentStatus === 'suspended';

  async function handle() {
    setLoading(true);
    try {
      const res = await fetch(`/api/admin/users/${userId}/${isSuspended ? 'activate' : 'suspend'}`, { method: 'POST' });
      if (!res.ok) {
        const data = await res.json();
        alert(data.error || 'Failed');
      }
      router.refresh();
    } catch {
      alert('Network error');
    } finally {
      setLoading(false);
    }
  }

  return (
    <button className="btn btn-secondary btn-sm" onClick={handle} disabled={loading}>
      {loading ? '...' : isSuspended ? 'Activate' : 'Suspend'}
    </button>
  );
}

/**
 * DRAFT (the owner chooses the words; options in the pull request): the account is gone, but the team's signed member list still names
 * the person until the team's admin signs the removal on their gateway.
 */
export const DELETED_BUT_LISTED_TEXT = (teams: string[]): string =>
  `The account is deleted. ${teams.length === 1 ? 'The signed member list of the team' : 'The signed member lists of the teams'} ${teams.join(', ')} still ${teams.length === 1 ? 'names' : 'name'} this person until the team's admin removes them on their Suveren Gateway (Team page).`;

export function DeleteUserButton({ userId, email }: { userId: string; email: string }) {
  const [loading, setLoading] = useState(false);
  const router = useRouter();

  async function handle() {
    if (!confirm(`Delete user ${email}? This cannot be undone.`)) return;
    setLoading(true);
    try {
      const res = await fetch(`/api/admin/users/${userId}`, { method: 'DELETE' });
      const data = await res.json().catch(() => ({})) as { error?: string; listed?: { id: string; name: string }[] };
      if (!res.ok) {
        alert(data.error || 'Failed');
      } else if (data.listed && data.listed.length > 0) {
        alert(DELETED_BUT_LISTED_TEXT(data.listed.map((t) => t.name)));
      }
      router.refresh();
    } catch {
      alert('Network error');
    } finally {
      setLoading(false);
    }
  }

  return (
    <button className="btn btn-sm" onClick={handle} disabled={loading} style={{ color: 'var(--text-danger, #dc2626)' }}>
      {loading ? '...' : 'Delete'}
    </button>
  );
}

/**
 * Operator verification (v0.6 Identity Assurance, `as_vouched`). The operator
 * vouches for the account — no ID check; it's "operator-asserted." Once verified,
 * the user MAY disclose their name on actions (footer: "verified by Suveren").
 */
export function VerifyButton({
  userId,
  defaultName,
  verifiedName,
}: {
  userId: string;
  defaultName: string;
  verifiedName?: string;
}) {
  const [loading, setLoading] = useState(false);
  const [editing, setEditing] = useState(false);
  const [name, setName] = useState(verifiedName || defaultName || '');
  const router = useRouter();

  async function verify() {
    const value = name.trim();
    if (!value) {
      alert('Enter the verified name.');
      return;
    }
    setLoading(true);
    try {
      const res = await fetch(`/api/admin/users/${userId}/verify`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ name: value }),
      });
      if (!res.ok) {
        const data = await res.json().catch(() => ({}));
        alert(data.error || 'Failed');
      } else {
        setEditing(false);
        router.refresh();
      }
    } catch {
      alert('Network error');
    } finally {
      setLoading(false);
    }
  }

  async function unverify() {
    if (!confirm('Remove verification? The user reverts to pseudonymous (no name shown).')) return;
    setLoading(true);
    try {
      const res = await fetch(`/api/admin/users/${userId}/verify`, { method: 'DELETE' });
      if (!res.ok) {
        const data = await res.json().catch(() => ({}));
        alert(data.error || 'Failed');
      }
      router.refresh();
    } catch {
      alert('Network error');
    } finally {
      setLoading(false);
    }
  }

  if (verifiedName && !editing) {
    return (
      <span style={{ display: 'inline-flex', alignItems: 'center', gap: '0.4rem' }}>
        <button className="btn btn-secondary btn-sm" onClick={() => setEditing(true)} disabled={loading} title="Change the verified name">
          Edit name
        </button>
        <button className="btn btn-sm" onClick={unverify} disabled={loading} style={{ color: 'var(--text-danger, #dc2626)' }}>
          {loading ? '...' : 'Un-verify'}
        </button>
      </span>
    );
  }

  if (editing || !verifiedName) {
    // Show the inline field when verifying for the first time, or editing a name.
    if (!editing && !verifiedName) {
      return (
        <button className="btn btn-secondary btn-sm" onClick={() => setEditing(true)} disabled={loading}>
          Verify identity
        </button>
      );
    }
    return (
      <span style={{ display: 'inline-flex', alignItems: 'center', gap: '0.4rem' }}>
        <input
          className="input input-sm"
          value={name}
          onChange={e => setName(e.target.value)}
          placeholder="Verified legal name"
          style={{ width: '12rem', fontSize: '0.85rem', padding: '0.2rem 0.4rem' }}
          onKeyDown={e => { if (e.key === 'Enter') verify(); if (e.key === 'Escape') setEditing(false); }}
          autoFocus
        />
        <button className="btn btn-primary btn-sm" onClick={verify} disabled={loading}>
          {loading ? '...' : verifiedName ? 'Save' : 'Verify'}
        </button>
        <button className="btn btn-sm" onClick={() => setEditing(false)} disabled={loading}>
          Cancel
        </button>
      </span>
    );
  }

  return null;
}
