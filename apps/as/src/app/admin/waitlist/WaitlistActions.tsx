'use client';

import { useState } from 'react';
import { useRouter } from 'next/navigation';

export function ApproveButton({ email }: { email: string }) {
  const [loading, setLoading] = useState(false);
  const router = useRouter();

  async function handleApprove() {
    setLoading(true);
    try {
      const res = await fetch(`/api/admin/waitlist/${encodeURIComponent(email)}/approve`, {
        method: 'POST',
      });
      if (!res.ok) {
        const data = await res.json();
        alert(data.error || 'Failed to approve');
      }
      router.refresh();
    } catch {
      alert('Network error');
    } finally {
      setLoading(false);
    }
  }

  return (
    <button className="btn btn-primary btn-sm" onClick={handleApprove} disabled={loading}>
      {loading ? 'Approving...' : 'Approve'}
    </button>
  );
}

export function RejectButton({ email }: { email: string }) {
  const [loading, setLoading] = useState(false);
  const router = useRouter();

  async function handleReject() {
    if (!confirm(`Reject ${email}?`)) return;
    setLoading(true);
    try {
      const res = await fetch(`/api/admin/waitlist/${encodeURIComponent(email)}/reject`, {
        method: 'POST',
      });
      if (!res.ok) {
        const data = await res.json();
        alert(data.error || 'Failed to reject');
      }
      router.refresh();
    } catch {
      alert('Network error');
    } finally {
      setLoading(false);
    }
  }

  return (
    <button className="btn btn-secondary btn-sm" onClick={handleReject} disabled={loading}>
      {loading ? '...' : 'Reject'}
    </button>
  );
}

export function DeleteWaitlistButton({ email }: { email: string }) {
  const [loading, setLoading] = useState(false);
  const router = useRouter();

  async function handleDelete() {
    if (!confirm(`Remove ${email} from waitlist?`)) return;
    setLoading(true);
    try {
      const res = await fetch(`/api/admin/waitlist/${encodeURIComponent(email)}`, {
        method: 'DELETE',
      });
      if (!res.ok) {
        const data = await res.json();
        alert(data.error || 'Failed to delete');
      }
      router.refresh();
    } catch {
      alert('Network error');
    } finally {
      setLoading(false);
    }
  }

  return (
    <button className="btn btn-sm" onClick={handleDelete} disabled={loading} style={{ color: 'var(--text-danger, #dc2626)' }}>
      {loading ? '...' : 'Delete'}
    </button>
  );
}

export function ClearPendingButton({ email }: { email: string }) {
  const [loading, setLoading] = useState(false);
  const router = useRouter();

  async function handleClear() {
    if (!confirm(`Clear the pending registration for ${email}? They'll be able to register again.`)) return;
    setLoading(true);
    try {
      const res = await fetch(`/api/admin/pending/${encodeURIComponent(email)}`, {
        method: 'DELETE',
      });
      if (!res.ok) {
        const data = await res.json();
        alert(data.error || 'Failed to clear');
      }
      router.refresh();
    } catch {
      alert('Network error');
    } finally {
      setLoading(false);
    }
  }

  return (
    <button className="btn btn-sm" onClick={handleClear} disabled={loading} style={{ color: 'var(--text-danger, #dc2626)' }}>
      {loading ? '...' : 'Clear'}
    </button>
  );
}

export function CreateInviteButton() {
  const [loading, setLoading] = useState(false);
  const [inviteUrl, setInviteUrl] = useState('');

  async function handleCreate() {
    setLoading(true);
    try {
      const res = await fetch('/api/admin/invites', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ maxUses: 1 }),
      });
      const data = await res.json();
      if (res.ok) {
        setInviteUrl(data.inviteUrl);
      } else {
        alert(data.error || 'Failed to create invite');
      }
    } catch {
      alert('Network error');
    } finally {
      setLoading(false);
    }
  }

  return (
    <div>
      <button className="btn btn-secondary btn-sm" onClick={handleCreate} disabled={loading}>
        {loading ? 'Creating...' : 'Create Invite Link'}
      </button>
      {inviteUrl && (
        <div style={{ marginTop: '0.5rem', display: 'flex', alignItems: 'center', gap: '0.5rem' }}>
          <input
            className="form-input"
            readOnly
            value={inviteUrl}
            style={{ fontSize: '0.8rem', fontFamily: 'ui-monospace, monospace', flex: 1 }}
            onClick={e => (e.target as HTMLInputElement).select()}
          />
          <button
            className="btn btn-sm btn-secondary"
            onClick={() => { navigator.clipboard.writeText(inviteUrl); }}
          >
            Copy
          </button>
        </div>
      )}
    </div>
  );
}
