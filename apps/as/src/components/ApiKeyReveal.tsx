'use client';

import { useState, useEffect, useRef } from 'react';

const CHARS = 'abcdef0123456789-';
const SHUFFLE_DURATION = 2500; // ms
const SHUFFLE_INTERVAL = 50; // ms

function randomKey(): string {
  const seg = (n: number) => Array.from({ length: n }, () => CHARS[Math.floor(Math.random() * (CHARS.length - 1))]).join('');
  return `${seg(8)}-${seg(4)}-${seg(4)}-${seg(4)}-${seg(12)}`;
}

export function ApiKeyReveal({ hasKey, onConfirmed, contactAdmin = false }: { hasKey: boolean; onConfirmed?: () => void; contactAdmin?: boolean }) {
  const [state, setState] = useState<'generating' | 'revealed' | 'confirmed'>('generating');
  const [displayKey, setDisplayKey] = useState('');
  const [realKey, setRealKey] = useState('');
  const [copied, setCopied] = useState(false);
  const [error, setError] = useState('');
  const intervalRef = useRef<ReturnType<typeof setInterval> | null>(null);
  const startedRef = useRef(false);

  // Auto-start generation on mount
  useEffect(() => {
    if (startedRef.current || hasKey) return;
    startedRef.current = true;

    // Start shuffle animation
    intervalRef.current = setInterval(() => {
      setDisplayKey(randomKey());
    }, SHUFFLE_INTERVAL);

    // Call API
    fetch('/api/auth/generate-key', { method: 'POST' })
      .then(res => res.json())
      .then(data => {
        if (data.error) {
          clearInterval(intervalRef.current!);
          setError(data.error);
          return;
        }
        setTimeout(() => {
          clearInterval(intervalRef.current!);
          setRealKey(data.apiKey);
          setDisplayKey(data.apiKey);
          setState('revealed');
        }, SHUFFLE_DURATION);
      })
      .catch(() => {
        clearInterval(intervalRef.current!);
        setError('Network error');
      });

    return () => {
      if (intervalRef.current) clearInterval(intervalRef.current);
    };
  }, [hasKey]);

  // After the hook, not before it: hooks must run on every render.
  if (hasKey) {
    return (
      <div style={{
        background: 'var(--bg-elevated)',
        border: '1px solid var(--border)',
        borderRadius: 'var(--radius)',
        padding: '1rem',
        fontSize: '0.85rem',
        color: 'var(--text-secondary)',
      }}>
        {contactAdmin
          // Self-hosted (approved 2026-12-10): the renew-key route's wording, no hosted pricing language.
          ? <>API key already generated. Key rotation is not available here. Contact your administrator if you have lost your key.</>
          // Hosted: the same two text pieces as before, so the rendered HTML stays byte-identical.
          : <>API key already generated. Key rotation is an enterprise feature — if you&apos;ve lost your key, {'contact us at service@suveren.ai.'}</>}
      </div>
    );
  }

  if (error) {
    return <div className="alert alert-danger">{error}</div>;
  }

  if (state === 'generating') {
    return (
      <div>
        <p style={{ fontSize: '0.85rem', color: 'var(--text-secondary)', marginBottom: '0.75rem' }}>
          Generating your API key...
        </p>
        <div style={{
          fontFamily: 'ui-monospace, monospace',
          fontSize: '0.9rem',
          padding: '1rem',
          background: 'var(--bg-elevated)',
          border: '1px solid var(--border)',
          borderRadius: 'var(--radius)',
          textAlign: 'center',
          letterSpacing: '0.05em',
          color: 'var(--text-tertiary)',
        }}>
          {displayKey || randomKey()}
        </div>
      </div>
    );
  }

  // revealed or confirmed
  return (
    <div>
      <div style={{
        background: 'var(--accent-subtle)',
        border: '2px solid var(--accent)',
        borderRadius: 'var(--radius)',
        padding: '1.25rem',
        marginBottom: '0.75rem',
      }}>
        <p style={{ fontSize: '0.85rem', fontWeight: 600, marginBottom: '0.75rem', color: 'var(--text-primary)' }}>
          Your API Key
        </p>
        <div style={{ display: 'flex', gap: '0.5rem', alignItems: 'stretch' }}>
          <input
            readOnly
            value={realKey}
            onClick={(e) => (e.target as HTMLInputElement).select()}
            className="form-input"
            style={{ fontFamily: 'ui-monospace, monospace', flex: 1, fontSize: '0.85rem' }}
          />
          <button
            className="btn btn-primary"
            onClick={() => { navigator.clipboard.writeText(realKey); setCopied(true); setTimeout(() => setCopied(false), 2000); }}
            style={{ padding: '0 1rem', whiteSpace: 'nowrap' }}
          >
            {copied ? 'Copied!' : 'Copy'}
          </button>
        </div>
      </div>

      {state === 'revealed' && (
        <>
          <div style={{
            background: 'rgba(220, 38, 38, 0.08)',
            border: '1px solid rgba(220, 38, 38, 0.2)',
            borderRadius: 'var(--radius)',
            padding: '0.75rem 1rem',
            fontSize: '0.8rem',
            color: 'var(--text-secondary)',
            lineHeight: 1.5,
            marginBottom: '1rem',
          }}>
            Save this key now. It will <strong>not</strong> be shown again. You need it to connect your gateway.
          </div>
          <button
            className="btn btn-primary"
            onClick={() => { setState('confirmed'); onConfirmed?.(); }}
            style={{ width: '100%', justifyContent: 'center', padding: '0.75rem' }}
          >
            I have saved my API key
          </button>
        </>
      )}

      {state === 'confirmed' && (
        <div style={{
          fontSize: '0.8rem',
          color: 'var(--text-tertiary)',
          marginTop: '0.5rem',
          lineHeight: 1.5,
        }}>
          Save a copy somewhere safe — this key cannot be shown again. Key rotation is an enterprise feature.
        </div>
      )}
    </div>
  );
}
