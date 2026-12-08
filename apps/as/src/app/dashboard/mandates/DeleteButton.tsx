'use client';

import { useState, useTransition } from 'react';
import { useRouter } from 'next/navigation';

export function DeleteButton({ authorizationId }: { authorizationId: string }) {
  const [submitting, setSubmitting] = useState(false);
  const [refreshing, startTransition] = useTransition();
  const router = useRouter();
  const busy = submitting || refreshing;

  async function handleDelete() {
    if (!confirm('Permanently delete this revoked mandate? This cannot be undone.')) {
      return;
    }

    setSubmitting(true);
    try {
      const res = await fetch(`/api/authorizations/${authorizationId}/delete`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
      });

      if (res.ok) {
        startTransition(() => router.refresh());
      } else {
        const data = await res.json().catch(() => ({}));
        alert(data.error ?? 'Failed to delete mandate');
      }
    } finally {
      setSubmitting(false);
    }
  }

  return (
    <button
      onClick={handleDelete}
      className="btn btn-sm btn-danger"
      disabled={busy}
    >
      {busy ? 'Deleting…' : 'Delete'}
    </button>
  );
}
