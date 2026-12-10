'use client';

import { useEffect, useState, type FormEvent } from 'react';
import { useRouter } from 'next/navigation';

interface PersonalMandateSummary {
  id: string;
  profileId: string;
  title?: string;
  commitmentMode: string;
}

interface CreatePreview {
  personalMandates: PersonalMandateSummary[];
  pendingPersonalProposals: number;
  /** Option B (SUVEREN_GROW_PERSONAL=on): the workspace becomes the team; nothing ends. Absent with the switch off. */
  growsInPlace?: boolean;
  keptMandates?: PersonalMandateSummary[];
}

// Option B texts, approved by the owner 2026-12-10 (A1 (b), A2 (b) in grow-personal-design.md); only the singular
// form is adapted for a count of one.
const GROW_TEXT = {
  before: (n: number) =>
    `Nothing ends: your ${n} mandate${n === 1 ? ' keeps' : 's keep'} working. New mandates need team settings first.`,
  after: (n: number) => `Team created from your workspace. Your ${n} mandate${n === 1 ? ' stays' : 's stay'}.`,
};

export function CreateGroupForm() {
  const [preview, setPreview] = useState<CreatePreview | null>(null);
  const [error, setError] = useState('');
  const [result, setResult] = useState<{ id: string; inviteCode: string; ended?: { mandates: number; proposals: number }; grown?: { keptMandates: number } } | null>(null);
  const [loading, setLoading] = useState(false);
  const router = useRouter();

  useEffect(() => {
    let cancelled = false;
    (async () => {
      try {
        const res = await fetch('/api/groups/create/preview');
        const data = await res.json().catch(() => ({}));
        if (!cancelled && res.ok) setPreview(data);
      } catch {
        // No preview available — the create form still works without it.
      }
    })();
    return () => {
      cancelled = true;
    };
  }, []);

  async function handleSubmit(e: FormEvent<HTMLFormElement>) {
    e.preventDefault();
    setError('');
    setLoading(true);

    const form = new FormData(e.currentTarget);
    const name = form.get('name') as string;

    try {
      const res = await fetch('/api/groups', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ name }),
      });

      const data = await res.json();

      if (!res.ok) {
        setError(data.error || 'Failed to create team');
        return;
      }

      setResult({ id: data.group.id, inviteCode: data.inviteCode, ended: data.ended, grown: data.grown });
    } catch {
      setError('Network error');
    } finally {
      setLoading(false);
    }
  }

  if (result) {
    return (
      <div className="card">
        <div className="alert alert-success">Team created!</div>
        {result.grown && <p className="text-secondary text-sm mb-2">{GROW_TEXT.after(result.grown.keptMandates)}</p>}
        {result.ended && (result.ended.mandates > 0 || result.ended.proposals > 0) && (
          <p className="text-secondary text-sm mb-2">
            Your account moved to the new team.{' '}
            {result.ended.mandates > 0 &&
              `${result.ended.mandates} personal mandate${result.ended.mandates === 1 ? '' : 's'} ended (kept in your history).`}
            {result.ended.proposals > 0 &&
              ` ${result.ended.proposals} personal proposal${result.ended.proposals === 1 ? '' : 's'} ended too.`}
          </p>
        )}
        <div className="form-group">
          <label>Invite Code</label>
          <input
            className="form-input"
            value={result.inviteCode}
            readOnly
            onClick={(e) => (e.target as HTMLInputElement).select()}
            style={{ fontFamily: 'ui-monospace, monospace' }}
          />
        </div>
        <p className="text-secondary text-sm mb-2">
          Share this code with team members so they can join.
        </p>
        <button
          onClick={() => { router.push(`/dashboard/groups/${result.id}`); router.refresh(); }}
          className="btn btn-primary"
        >
          Go to Team
        </button>
      </div>
    );
  }

  const endingCount = preview?.personalMandates.length ?? 0;

  return (
    <form onSubmit={handleSubmit} className="card">
      {error && <div className="alert alert-danger">{error}</div>}
      <div className="form-group">
        <label htmlFor="name">Team Name</label>
        <input id="name" name="name" className="form-input" required placeholder="e.g. Backend Team" />
      </div>

      {preview?.growsInPlace && (
        <div className="alert alert-info" style={{ marginBottom: '1rem' }}>
          {GROW_TEXT.before(preview.keptMandates?.length ?? 0)}
        </div>
      )}

      {endingCount > 0 && (
        <div className="alert alert-warning" style={{ marginBottom: '1rem' }}>
          Your account moves to the new team. Your {endingCount} personal mandate{endingCount === 1 ? '' : 's'}{' '}
          end{endingCount === 1 ? 's' : ''} (kept in your history).
          {preview && preview.pendingPersonalProposals > 0 && (
            <>
              {' '}
              {preview.pendingPersonalProposals === 1
                ? '1 personal proposal waiting for approval ends too.'
                : `${preview.pendingPersonalProposals} personal proposals waiting for approval end too.`}
            </>
          )}
        </div>
      )}

      <button type="submit" className="btn btn-primary" disabled={loading}>
        {loading ? 'Creating…' : endingCount > 0 ? 'Create team and move my account' : 'Create Team'}
      </button>
    </form>
  );
}
