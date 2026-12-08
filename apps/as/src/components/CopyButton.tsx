'use client';

import { useState } from 'react';

export function CopyButton({ text, variant = 'secondary' }: { text: string; variant?: 'primary' | 'secondary' }) {
  const [copied, setCopied] = useState(false);

  async function handleCopy() {
    await navigator.clipboard.writeText(text);
    setCopied(true);
    setTimeout(() => setCopied(false), 2000);
  }

  return (
    <button type="button" className={`btn btn-sm btn-${variant}`} onClick={handleCopy}>
      {copied ? 'Copied!' : 'Copy'}
    </button>
  );
}
