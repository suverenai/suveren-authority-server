'use client';

import { useState, useTransition } from 'react';
import { useRouter } from 'next/navigation';

export function RevokeButton({ authorizationId }: { authorizationId: string }) {
  const [submitting, setSubmitting] = useState(false);
  const [refreshing, startTransition] = useTransition();
  const router = useRouter();
  const busy = submitting || refreshing;

  async function handleRevoke() {
    if (!confirm('Revoke this mandate? The agent will no longer be able to execute actions under it.')) {
      return;
    }

    setSubmitting(true);
    try {
      const res = await fetch(`/api/authorizations/${authorizationId}/revoke`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ reason: 'Revoked by user' }),
      });

      if (res.ok) {
        startTransition(() => router.refresh());
      } else {
        const data = await res.json().catch(() => ({}));
        alert(data.error ?? 'Failed to revoke mandate');
      }
    } finally {
      setSubmitting(false);
    }
  }

  return (
    <button
      onClick={handleRevoke}
      className="btn btn-sm btn-danger"
      disabled={busy}
    >
      {busy ? 'Revoking…' : 'Revoke'}
    </button>
  );
}
