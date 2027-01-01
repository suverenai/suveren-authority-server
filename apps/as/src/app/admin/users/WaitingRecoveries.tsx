'use client';

/**
 * Self-hosted without email (the Users page renders it only there): the changes people started with their master code, and the
 * administrator's one-time code for one of them (lib/device-keys/recovery-admin-code.ts). Texts: recovery-code-texts.ts.
 * The code is shown on this page only, once, from the answer of the route that made it.
 */
import { useEffect, useState } from 'react';
import { useRouter } from 'next/navigation';
import { RECOVERY_CODE_UI as T, spacedCode } from '@/lib/device-keys/recovery-code-texts';

interface Item { userId: string; name: string; email: string; entryHash: string; startedAt: number; codeMade: boolean; change: string; number: string; again: boolean }

const time = (sec: number): string => new Date(sec * 1000).toLocaleTimeString();

export function WaitingRecoveries({ items }: { items: Item[] }) {
  const router = useRouter();
  const [loading, setLoading] = useState(false);
  const [shown, setShown] = useState<{ name: string; code: string; expiresAt: number } | null>(null);

  // The person starts while the administrator has this page open: the list follows by itself.
  useEffect(() => {
    const t = setInterval(() => router.refresh(), 5000);
    return () => clearInterval(t);
  }, [router]);

  async function make(w: Item) {
    setLoading(true);
    setShown(null);
    try {
      const res = await fetch(`/api/admin/users/${w.userId}/recovery-code`, {
        method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ entry_hash: w.entryHash }),
      });
      const data = (await res.json().catch(() => ({}))) as { code?: unknown; expires_at?: unknown; error?: unknown };
      if (!res.ok || typeof data.code !== 'string') alert(typeof data.error === 'string' ? data.error : T.failed);
      else setShown({ name: w.name, code: data.code, expiresAt: Number(data.expires_at) });
      router.refresh();
    } catch {
      alert(T.failed);
    } finally {
      setLoading(false);
    }
  }

  return (
    <div className="card" style={{ marginBottom: '1rem' }} data-testid="waiting-recoveries">
      <p style={{ fontWeight: 600, marginBottom: '0.25rem' }}>{T.title}</p>
      <p className="text-sm text-secondary" style={{ marginBottom: '0.75rem' }}>{T.lead}</p>
      {items.length === 0 ? (
        <p className="text-sm text-secondary">{T.empty}</p>
      ) : (
        <>
        <p className="text-sm" style={{ fontWeight: 600, marginBottom: '0.5rem' }}>{T.check}</p>
        <div className="table-wrap">
          <table>
            <thead><tr><th>{T.who}</th><th>{T.number}</th><th>{T.what}</th><th>{T.when}</th><th /></tr></thead>
            <tbody>
              {items.map((w) => (
                <tr key={w.entryHash}>
                  <td>{w.name}<br /><code className="mono" style={{ fontSize: '0.8rem' }}>{w.email}</code></td>
                  <td className="mono" data-testid="recovery-number">{w.number}</td>
                  <td className="text-sm">{w.change}{w.again && <><br /><strong data-testid="recovery-again">{T.startedAgain}</strong></>}</td>
                  <td className="text-sm">{time(w.startedAt)}</td>
                  <td><button className="btn btn-primary btn-sm" onClick={() => make(w)} disabled={loading}>{loading ? '...' : w.codeMade ? T.again : T.button}</button></td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
        </>
      )}
      {shown && (
        <div className="card" role="status" style={{ marginTop: '0.75rem' }}>
          <p style={{ fontWeight: 600, marginBottom: '0.5rem' }}>{T.codeTitle(shown.name)}</p>
          <p className="mono" data-testid="recovery-admin-code" style={{ fontSize: '1.75rem', letterSpacing: '0.15em', margin: '0.25rem 0 0.75rem' }}>{spacedCode(shown.code)}</p>
          <p className="text-sm">{T.howTo(shown.name)}</p>
          <p className="text-sm text-secondary">{T.rules(time(shown.expiresAt))}</p>
          <button className="btn btn-secondary btn-sm" onClick={() => setShown(null)}>{T.close}</button>
        </div>
      )}
    </div>
  );
}
