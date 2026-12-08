'use client';

import { useEffect, useState, type FormEvent } from 'react';
import { useRouter } from 'next/navigation';

interface PersonalMandateSummary {
  id: string;
  profileId: string;
  title?: string;
  commitmentMode: string;
}

interface JoinPreview {
  groupId: string;
  groupName: string;
  admin: { name: string };
  personalMandates: PersonalMandateSummary[];
  pendingPersonalProposals: number;
}

interface PendingRequest {
  groupId: string;
  groupName: string;
  requestedAt: number;
  /** Only known right after asking (from the preview); not carried by /api/groups/me. */
  adminName?: string;
}

type ViewState =
  | { kind: 'loading' }
  | { kind: 'enter-code' }
  | { kind: 'preview'; preview: JoinPreview; inviteCode: string }
  | { kind: 'pending'; request: PendingRequest };

export function JoinGroupForm() {
  const [view, setView] = useState<ViewState>({ kind: 'loading' });
  const [error, setError] = useState('');
  const [submitting, setSubmitting] = useState(false);
  const router = useRouter();

  // On mount: a pending request already in flight (e.g. a page reload) is
  // the source of truth — never re-show the "enter code" form over it.
  useEffect(() => {
    let cancelled = false;
    (async () => {
      try {
        const res = await fetch('/api/groups/me');
        const data = await res.json().catch(() => ({}));
        if (cancelled) return;
        if (data?.pendingRequest) {
          setView({
            kind: 'pending',
            request: {
              groupId: data.pendingRequest.groupId,
              groupName: data.pendingRequest.groupName,
              requestedAt: data.pendingRequest.requestedAt,
            },
          });
        } else {
          setView({ kind: 'enter-code' });
        }
      } catch {
        if (!cancelled) setView({ kind: 'enter-code' });
      }
    })();
    return () => {
      cancelled = true;
    };
  }, []);

  async function handlePreview(e: FormEvent<HTMLFormElement>) {
    e.preventDefault();
    setError('');
    setSubmitting(true);

    const form = new FormData(e.currentTarget);
    const inviteCode = (form.get('inviteCode') as string).trim();

    try {
      const res = await fetch(`/api/groups/join/preview?inviteCode=${encodeURIComponent(inviteCode)}`);
      const data = await res.json().catch(() => ({}));

      if (!res.ok) {
        setError(data.error || 'Invalid or expired invite code.');
        return;
      }

      setView({ kind: 'preview', preview: data, inviteCode });
    } catch {
      setError('Network error');
    } finally {
      setSubmitting(false);
    }
  }

  async function handleAskToJoin() {
    if (view.kind !== 'preview') return;
    setError('');
    setSubmitting(true);

    try {
      const res = await fetch('/api/groups/join', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ inviteCode: view.inviteCode }),
      });
      const data = await res.json().catch(() => ({}));

      if (!res.ok) {
        setError(data.error || 'Failed to send the request.');
        return;
      }

      setView({
        kind: 'pending',
        request: {
          groupId: data.request.groupId,
          groupName: data.request.groupName,
          requestedAt: data.request.requestedAt,
          adminName: view.preview.admin.name,
        },
      });
    } catch {
      setError('Network error');
    } finally {
      setSubmitting(false);
    }
  }

  async function handleWithdraw() {
    setError('');
    setSubmitting(true);

    try {
      const res = await fetch('/api/groups/join', { method: 'DELETE' });
      const data = await res.json().catch(() => ({}));

      if (!res.ok) {
        setError(data.error || 'Failed to withdraw the request.');
        return;
      }

      setView({ kind: 'enter-code' });
      router.refresh();
    } catch {
      setError('Network error');
    } finally {
      setSubmitting(false);
    }
  }

  if (view.kind === 'loading') {
    return <div className="card text-secondary text-sm">Loading…</div>;
  }

  if (view.kind === 'pending') {
    const { groupName, adminName } = view.request;
    return (
      <div className="card">
        <h3 style={{ marginBottom: '0.5rem' }}>Request sent to team {groupName}</h3>
        <p className="text-secondary" style={{ marginBottom: '1rem' }}>
          {adminName
            ? `Waiting for the team admin (${adminName}) to confirm. `
            : 'Waiting for the team admin to confirm. '}
          Until then your account stays Personal and your mandates keep working.
        </p>
        {error && <div className="alert alert-danger" style={{ marginBottom: '0.75rem' }}>{error}</div>}
        <button className="btn btn-secondary" onClick={handleWithdraw} disabled={submitting}>
          {submitting ? 'Withdrawing…' : 'Withdraw request'}
        </button>
      </div>
    );
  }

  if (view.kind === 'preview') {
    const { preview } = view;
    return (
      <div className="card">
        <h3 style={{ marginBottom: '0.5rem' }}>Join team {preview.groupName}?</h3>
        <p style={{ marginBottom: '1rem' }}>
          Your account <strong>moves to the team</strong>. From then on you work under the team&apos;s
          rules — its approvers and limits.
        </p>

        {preview.personalMandates.length > 0 && (
          <div
            className="form-group"
            style={{ background: 'var(--bg-elevated-2, var(--bg-input))', border: '1px solid var(--border)', borderRadius: 'var(--radius-sm)', padding: '0.75rem 1rem' }}
          >
            <p className="text-sm text-secondary" style={{ fontWeight: 600, marginBottom: '0.5rem' }}>
              Your personal mandates end
            </p>
            <ul style={{ listStyle: 'none', padding: 0, margin: '0 0 0.5rem', fontSize: '0.875rem' }}>
              {preview.personalMandates.map((m) => (
                <li
                  key={m.id}
                  className="flex items-center"
                  style={{ justifyContent: 'space-between', padding: '0.25rem 0', borderBottom: '1px solid var(--border)' }}
                >
                  <span>{m.title || m.profileId}</span>
                  <span className="text-secondary">{m.commitmentMode}</span>
                </li>
              ))}
            </ul>
            <p className="text-secondary text-sm" style={{ margin: 0 }}>
              They stay in your history; their tickets stay verifiable.
              {preview.pendingPersonalProposals > 0 && (
                <>
                  {' '}
                  {preview.pendingPersonalProposals === 1
                    ? '1 personal proposal waiting for approval ends too.'
                    : `${preview.pendingPersonalProposals} personal proposals waiting for approval end too.`}
                </>
              )}
            </p>
          </div>
        )}

        <p className="text-secondary text-sm" style={{ margin: '0.75rem 0' }}>
          The team admin confirms your request. Nothing changes until then.
        </p>

        {error && <div className="alert alert-danger" style={{ marginBottom: '0.75rem' }}>{error}</div>}

        <div className="flex gap-1">
          <button className="btn btn-primary" onClick={handleAskToJoin} disabled={submitting}>
            {submitting ? 'Asking…' : 'Ask to join'}
          </button>
          <button
            className="btn btn-secondary"
            onClick={() => setView({ kind: 'enter-code' })}
            disabled={submitting}
          >
            Cancel
          </button>
        </div>
      </div>
    );
  }

  return (
    <form onSubmit={handlePreview} className="card">
      {error && <div className="alert alert-danger">{error}</div>}
      <div className="form-group">
        <label htmlFor="inviteCode">Invite Code</label>
        <input
          id="inviteCode"
          name="inviteCode"
          className="form-input"
          required
          placeholder="Enter invite code"
          style={{ fontFamily: 'ui-monospace, monospace' }}
        />
      </div>
      <button type="submit" className="btn btn-primary" disabled={submitting}>
        {submitting ? 'Checking…' : 'Continue'}
      </button>
    </form>
  );
}
