'use client';

import { useState } from 'react';
import { useRouter } from 'next/navigation';

export function RefetchButton() {
  const [loading, setLoading] = useState(false);
  const [result, setResult] = useState<string | null>(null);
  const router = useRouter();

  const handleRefetch = async () => {
    setLoading(true);
    setResult(null);
    try {
      const res = await fetch('/api/admin/profiles', { method: 'POST' });
      if (!res.ok) {
        const data = await res.json().catch(() => ({ error: 'Failed' }));
        setResult(`Error: ${data.error}`);
        return;
      }
      const data = await res.json();
      setResult(`Refetched ${data.profileCount} profiles`);
      router.refresh();
    } catch {
      setResult('Error: network failure');
    } finally {
      setLoading(false);
    }
  };

  return (
    <div style={{ display: 'flex', alignItems: 'center', gap: '0.75rem' }}>
      {result && (
        <span style={{ fontSize: '0.8rem', color: result.startsWith('Error') ? 'var(--danger)' : 'var(--success)' }}>
          {result}
        </span>
      )}
      <button
        className="btn btn-primary btn-sm"
        onClick={handleRefetch}
        disabled={loading}
      >
        {loading ? 'Refetching...' : 'Refetch from GitHub'}
      </button>
    </div>
  );
}
