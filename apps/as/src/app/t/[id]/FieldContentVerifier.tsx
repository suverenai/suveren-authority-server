'use client';

import { useMemo, useState } from 'react';
import { buildBoundObject, canonicalize } from './verify-content';

/**
 * In-browser content verifier for `version:"2"` receipts — bindings over a
 * DECLARED FIELD SUBSET (hap-core `selectBoundFields` + `canonicalize`).
 *
 * A v1 `text` receipt binds one field, so pasting one blob is enough. A v2
 * receipt binds several — an email's recipients as well as its prose — so the
 * verifier must rebuild the same object the Gatekeeper hashed. The receipt
 * names the bound fields; this form collects them.
 *
 * Everything runs client-side: nothing typed here leaves the browser.
 *
 * ── The one thing the receipt does NOT record ──────────────────────────────
 * `fields` names the bound keys but not their JSON types, and a form has only
 * strings. `to: ["a@x.com"]` and `to: "a@x.com"` are different bytes, so the
 * type has to come from the person verifying. Rather than guess silently, each
 * field carries a Text/List switch (defaulted from whether the value contains a
 * comma) AND the exact canonical bytes are shown live — so a wrong guess is
 * visible and fixable instead of surfacing as an unexplained mismatch.
 */




async function sha256Hex(text: string): Promise<string> {
  const digest = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(text));
  return Array.from(new Uint8Array(digest))
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('');
}


type Result = { kind: 'match' } | { kind: 'mismatch' } | { kind: 'empty' };

const LIST_HINT = /^(to|cc|bcc|recipients|attendees|tags|labels)$/i;

export function FieldContentVerifier({
  contentHash,
  fields,
  ticketId,
}: {
  contentHash: string;
  fields: string[];
  /** This page's ticket: only a footer naming it is removed before hashing. */
  ticketId?: string;
}) {
  const [values, setValues] = useState<Record<string, string>>({});
  const [lists, setLists] = useState<Record<string, boolean>>(() =>
    Object.fromEntries(fields.map((f) => [f, LIST_HINT.test(f)])),
  );
  const [result, setResult] = useState<Result | null>(null);
  const [busy, setBusy] = useState(false);

  const expected = contentHash.replace(/^sha256:/, '');
  const bound = useMemo(() => buildBoundObject(fields, values, lists, ticketId), [fields, values, lists, ticketId]);
  const canonicalBytes = canonicalize(bound);

  const setValue = (field: string, value: string) => {
    setValues((prev) => ({ ...prev, [field]: value }));
    // A comma appearing in a field usually means a list. Only nudge the default
    // while the user hasn't overridden it — never fight an explicit choice.
    setResult(null);
  };

  const toggleList = (field: string) => {
    setLists((prev) => ({ ...prev, [field]: !prev[field] }));
    setResult(null);
  };

  async function verify() {
    if (Object.keys(bound).length === 0) {
      setResult({ kind: 'empty' });
      return;
    }
    setBusy(true);
    try {
      const hex = await sha256Hex(canonicalBytes);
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
      <p style={{ fontSize: '0.8rem', color: '#666', lineHeight: 1.55, margin: '0 0 0.6rem' }}>
        This receipt binds <strong>{fields.join(', ')}</strong>. Fill in what you actually received —
        the footer is stripped for you. <strong>Nothing you type leaves this page.</strong>
      </p>

      {fields.map((field) => (
        <div key={field} style={{ marginBottom: '0.55rem' }}>
          <div style={{ display: 'flex', alignItems: 'baseline', gap: '0.5rem', marginBottom: '0.2rem' }}>
            <label
              htmlFor={`cb-${field}`}
              style={{ fontSize: '0.78rem', fontWeight: 600, color: '#444' }}
            >
              {field}
            </label>
            <button
              type="button"
              onClick={() => toggleList(field)}
              style={{
                fontSize: '0.7rem', padding: '0.1rem 0.4rem', borderRadius: 5,
                border: '1px solid #ddd', background: lists[field] ? '#eef2ff' : '#fafafa',
                color: '#555', cursor: 'pointer',
              }}
              title="Whether this field was sent as a list of values or as a single piece of text"
            >
              {lists[field] ? 'list (comma-separated)' : 'text'}
            </button>
          </div>
          <textarea
            id={`cb-${field}`}
            value={values[field] ?? ''}
            onChange={(e) => setValue(field, e.target.value)}
            rows={lists[field] ? 1 : 3}
            style={{
              width: '100%', padding: '0.45rem 0.6rem', fontSize: '0.82rem',
              fontFamily: 'inherit', border: '1px solid #ddd', borderRadius: 8,
              resize: 'vertical', boxSizing: 'border-box',
            }}
          />
        </div>
      ))}

      <details style={{ margin: '0.4rem 0 0.6rem' }}>
        <summary style={{ cursor: 'pointer', fontSize: '0.76rem', color: '#666' }}>
          Exact bytes being hashed
        </summary>
        <pre
          style={{
            margin: '0.4rem 0 0', padding: '0.5rem', background: '#fafafa',
            border: '1px solid #eee', borderRadius: 6, fontSize: '0.72rem',
            overflowX: 'auto', whiteSpace: 'pre-wrap', wordBreak: 'break-all', color: '#444',
          }}
        >
          {canonicalBytes}
        </pre>
      </details>

      <div style={{ display: 'flex', alignItems: 'center', gap: '0.75rem', flexWrap: 'wrap' }}>
        <button
          onClick={verify}
          disabled={busy}
          style={{
            padding: '0.4rem 0.9rem', fontSize: '0.82rem', fontWeight: 600,
            borderRadius: 8, border: '1px solid #333', background: '#333',
            color: '#fff', cursor: busy ? 'default' : 'pointer',
          }}
        >
          {busy ? 'Checking…' : 'Check content'}
        </button>
        {result?.kind === 'match' && (
          <span style={{ fontSize: '0.82rem', color: '#16a34a', fontWeight: 600 }}>
            ✓ Matches — this exact content, to these exact recipients, was authorized.
          </span>
        )}
        {result?.kind === 'mismatch' && (
          <span style={{ fontSize: '0.82rem', color: '#dc2626', fontWeight: 600 }}>
            ✗ Does not match the fingerprint on this receipt.
          </span>
        )}
        {result?.kind === 'empty' && (
          <span style={{ fontSize: '0.82rem', color: '#666' }}>Fill in at least one field first.</span>
        )}
      </div>

      {result?.kind === 'mismatch' && (
        <p style={{ fontSize: '0.76rem', color: '#666', lineHeight: 1.55, margin: '0.5rem 0 0' }}>
          Before concluding anything: check the text/list switch on each field against
          &ldquo;Exact bytes being hashed&rdquo; above. A recipient list entered as text, or a field
          left blank that was actually sent, changes the bytes and so changes the hash.
        </p>
      )}
    </div>
  );
}
