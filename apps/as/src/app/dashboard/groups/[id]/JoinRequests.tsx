'use client';

import { useEffect, useState } from 'react';
import { useRouter } from 'next/navigation';

interface JoinRequest {
  userId: string;
  name: string;
  email: string;
  requestedAt: number;
}

/**
 * Admin-only "Requests to join" panel on the team's Members page.
 * The invite code alone no longer makes someone a member — it creates a
 * request that the admin confirms or declines here.
 */
export function JoinRequests({ groupId }: { groupId: string }) {
  const [requests, setRequests] = useState<JoinRequest[] | null>(null);
  const [actingOn, setActingOn] = useState<string | null>(null);
  const [error, setError] = useState('');
  const router = useRouter();

  useEffect(() => {
    let cancelled = false;
    (async () => {
      try {
        const res = await fetch(`/api/groups/${groupId}/requests`);
        const data = await res.json().catch(() => ({}));
        if (!cancelled) setRequests(res.ok ? data.requests ?? [] : []);
      } catch {
        if (!cancelled) setRequests([]);
      }
    })();
    return () => {
      cancelled = true;
    };
  }, [groupId]);

  async function act(userId: string, action: 'confirm' | 'decline') {
    setError('');
    setActingOn(userId);
    try {
      const res = await fetch(`/api/groups/${groupId}/requests/${userId}`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ action }),
      });
      const data = await res.json().catch(() => ({}));

      if (!res.ok) {
        setError(data.error || `Failed to ${action} the request.`);
        return;
      }

      setRequests((prev) => (prev ?? []).filter((r) => r.userId !== userId));
      router.refresh();
    } catch {
      setError('Network error');
    } finally {
      setActingOn(null);
    }
  }

  if (!requests || requests.length === 0) return null;

  return (
    <div className="card mb-2">
      <h3 className="flex items-center gap-1" style={{ marginBottom: '0.75rem' }}>
        Requests to join
        <span className="badge badge-danger">{requests.length}</span>
      </h3>

      {error && <div className="alert alert-danger" style={{ marginBottom: '0.75rem' }}>{error}</div>}

      <ul style={{ listStyle: 'none', padding: 0, margin: 0 }}>
        {requests.map((r) => (
          <li
            key={r.userId}
            className="flex items-center"
            style={{ justifyContent: 'space-between', gap: '1rem', padding: '0.5rem 0', borderBottom: '1px solid var(--border)' }}
          >
            <span>
              <strong>{r.name}</strong> · {r.email}
              <br />
              <span className="text-secondary text-sm">
                asked {new Date(r.requestedAt * 1000).toLocaleString()} with the invite code
              </span>
            </span>
            <span className="flex gap-1" style={{ flexShrink: 0 }}>
              <button
                className="btn btn-sm btn-primary"
                onClick={() => act(r.userId, 'confirm')}
                disabled={actingOn === r.userId}
              >
                Confirm
              </button>
              <button
                className="btn btn-sm btn-secondary"
                onClick={() => act(r.userId, 'decline')}
                disabled={actingOn === r.userId}
              >
                Decline
              </button>
            </span>
          </li>
        ))}
      </ul>

      <p className="text-secondary text-sm" style={{ margin: '0.75rem 0 0' }}>
        On <strong>Confirm</strong>: the account moves to the team and its personal mandates end (kept).
        On <strong>Decline</strong>: nothing changes for them.
      </p>
    </div>
  );
}
