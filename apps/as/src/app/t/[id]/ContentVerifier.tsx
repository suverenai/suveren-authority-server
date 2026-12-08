'use client';

import { useState } from 'react';
import { textForHash } from './verify-content';

/**
 * In-browser content verifier for `kind:"text"` receipts.
 *
 * Paste the delivered text → strip the Suveren footer → canonicalize EXACTLY as
 * hap-core's `canonicalizeText` (NFC, LF, strip trailing per-line whitespace,
 * drop trailing blank lines) → SHA-256 → compare to the receipt's contentHash.
 *
 * Everything runs client-side: the pasted text never leaves the browser. This
 * confirms the content matches the fingerprint the page shows — it does not, on
 * its own, re-verify the AS signature (that needs the full signed receipt).
 */


async function sha256Hex(text: string): Promise<string> {
  const bytes = new TextEncoder().encode(text);
  const digest = await crypto.subtle.digest('SHA-256', bytes);
  return Array.from(new Uint8Array(digest))
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('');
}

type Result = { kind: 'match' } | { kind: 'mismatch' } | { kind: 'empty' };

/**
 * `label` describes what this receipt actually bound. A v1 `text` binding is not
 * always prose: `deploy` binds a commit sha, and telling that reader to "paste
 * the email or post text — footer and all" is nonsense that makes a working
 * verifier look broken. Footer stripping stays unconditional because it is a
 * no-op on anything without one.
 */
export function ContentVerifier({
  contentHash,
  label = 'content',
  placeholder = 'Paste the content here…',
  mentionsFooter = false,
  ticketId,
}: {
  contentHash: string;
  /** This page's ticket: only a footer naming it is removed before hashing. */
  ticketId?: string;
  label?: string;
  placeholder?: string;
  mentionsFooter?: boolean;
}) {
  const [text, setText] = useState('');
  const [result, setResult] = useState<Result | null>(null);
  const [busy, setBusy] = useState(false);

  const expected = contentHash.replace(/^sha256:/, '');

  async function verify() {
    if (!text.trim()) { setResult({ kind: 'empty' }); return; }
    setBusy(true);
    try {
      const hex = await sha256Hex(textForHash(text, ticketId));
      setResult({ kind: hex === expected ? 'match' : 'mismatch' });
    } finally {
      setBusy(false);
    }
  }

  return (
    <div style={{ marginTop: '1rem' }}>
      <div style={{ fontSize: '0.85rem', fontWeight: 600, color: '#333', marginBottom: '0.4rem' }}>
        Check the content yourself
      </div>
      <p style={{ fontSize: '0.8rem', color: '#666', lineHeight: 1.55, margin: '0 0 0.5rem' }}>
        Paste the exact {label} that was authorized{mentionsFooter ? ' — footer and all' : ''}. Your
        browser {mentionsFooter ? 'strips the footer, ' : ''}hashes it and compares it to the
        fingerprint above.{' '}
        <strong>Nothing you paste leaves this page.</strong>
      </p>
      <textarea
        value={text}
        onChange={(e) => { setText(e.target.value); setResult(null); }}
        placeholder={placeholder}
        style={{
          width: '100%', minHeight: 90, padding: '0.6rem', fontSize: '0.82rem',
          fontFamily: 'inherit', border: '1px solid #ddd', borderRadius: 8, resize: 'vertical',
          boxSizing: 'border-box',
        }}
      />
      <div style={{ display: 'flex', alignItems: 'center', gap: '0.75rem', marginTop: '0.5rem', flexWrap: 'wrap' }}>
        <button
          type="button"
          onClick={verify}
          disabled={busy}
          style={{
            padding: '0.45rem 0.9rem', fontSize: '0.82rem', fontWeight: 600, cursor: 'pointer',
            background: '#111', color: '#fff', border: 'none', borderRadius: 8,
            opacity: busy ? 0.6 : 1,
          }}
        >
          {busy ? 'Checking…' : 'Verify'}
        </button>
        {result?.kind === 'match' && (
          <span style={{ fontSize: '0.82rem', fontWeight: 600, color: '#16a34a' }}>
            ✓ Matches — this is exactly the text that was authorized.
          </span>
        )}
        {result?.kind === 'mismatch' && (
          <span style={{ fontSize: '0.82rem', fontWeight: 600, color: '#b42318' }}>
            ✗ No match. Check you pasted the full text (expand “…see more” on a long post).
          </span>
        )}
        {result?.kind === 'empty' && (
          <span style={{ fontSize: '0.82rem', color: '#666' }}>Paste the text first.</span>
        )}
      </div>
    </div>
  );
}
