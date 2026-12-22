'use client';

import { useState } from 'react';
import { useRouter } from 'next/navigation';

/**
 * Self-service "Leave team" for a non-admin active member. The backend route
 * (`POST /api/groups/:id/leave`) already exists and is unchanged by this
 * work — this adds the UI trigger and the "back to Personal" wording.
 */
/** DRAFT (words are the owner's; options in the pull request): this team has a signed member list, so a leave is signed on the person's own gateway. */
export const LEAVE_LIST_REQUIRED_TEXT = 'This team works with a signed member list. Leave on your Suveren Gateway, on the Team page. Nothing was changed here.';

export function LeaveGroupForm({ groupId, groupName }: { groupId: string; groupName: string }) {
  const [confirming, setConfirming] = useState(false);
  const [leaving, setLeaving] = useState(false);
  const [error, setError] = useState('');
  const router = useRouter();

  async function handleLeave() {
    setError('');
    setLeaving(true);
    try {
      const res = await fetch(`/api/groups/${groupId}/leave`, { method: 'POST' });
      const data = await res.json().catch(() => ({}));

      if (!res.ok) {
        setError(data.code === 'LIST_REQUIRED' ? LEAVE_LIST_REQUIRED_TEXT : data.error || 'Failed to leave the team.');
        return;
      }

      router.push('/dashboard/groups');
      router.refresh();
    } catch {
      setError('Network error');
    } finally {
      setLeaving(false);
    }
  }

  if (!confirming) {
    return (
      <div className="card mb-2">
        <button className="btn btn-sm btn-danger" onClick={() => setConfirming(true)}>
          Leave team
        </button>
      </div>
    );
  }

  return (
    <div className="card mb-2" style={{ borderColor: 'var(--text-danger, #dc2626)' }}>
      <h3 style={{ marginBottom: '0.5rem' }}>Leave the team?</h3>
      <p style={{ marginBottom: '1rem' }}>
        Your account goes <strong>back to Personal</strong>.
      </p>
      <p className="text-secondary text-sm" style={{ marginBottom: '1rem' }}>
        Your team mandates in {groupName} end — kept in the team&apos;s history. Your open proposals in the
        team end too.
      </p>

      {error && <div className="alert alert-danger" style={{ marginBottom: '0.75rem' }}>{error}</div>}

      <div className="flex gap-1">
        <button className="btn btn-danger" onClick={handleLeave} disabled={leaving}>
          {leaving ? 'Leaving…' : 'Leave team'}
        </button>
        <button className="btn btn-secondary" onClick={() => setConfirming(false)} disabled={leaving}>
          Cancel
        </button>
      </div>
    </div>
  );
}
