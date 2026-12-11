'use client';

import { useState, useEffect } from 'react';
import { QRCodeSVG } from 'qrcode.react';

/**
 * Mobile-only share button. Opens a popup with a QR code that links to the
 * page currently open, with the page title shown above the code.
 */
export function ShareButton({ isSelfHosted = false }: { isSelfHosted?: boolean }) {
  const [open, setOpen] = useState(false);
  const [url, setUrl] = useState('');
  const [title, setTitle] = useState('');

  function openShare() {
    setUrl(window.location.href);
    // document.title is "Suveren - <page>"; drop the brand prefix for a clean label.
    setTitle(document.title.replace(/^Suveren\s*[-–]\s*/, ''));
    setOpen(true);
  }

  useEffect(() => {
    if (!open) return;
    const onKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape') setOpen(false);
    };
    document.addEventListener('keydown', onKey);
    return () => document.removeEventListener('keydown', onKey);
  }, [open]);

  return (
    <>
      <button
        type="button"
        className="nav-share"
        onClick={openShare}
        aria-label="Share this page"
      >
        <svg
          width="18"
          height="18"
          viewBox="0 0 24 24"
          fill="none"
          stroke="currentColor"
          strokeWidth="2"
          strokeLinecap="round"
          strokeLinejoin="round"
          aria-hidden="true"
        >
          <circle cx="18" cy="5" r="3" />
          <circle cx="6" cy="12" r="3" />
          <circle cx="18" cy="19" r="3" />
          <line x1="8.59" y1="13.51" x2="15.42" y2="17.49" />
          <line x1="15.41" y1="6.51" x2="8.59" y2="10.49" />
        </svg>
      </button>

      {open && (
        <div
          className="share-overlay"
          role="dialog"
          aria-modal="true"
          aria-label="Share this page"
          onClick={() => setOpen(false)}
        >
          <div className="share-modal" onClick={(e) => e.stopPropagation()}>
            <button
              type="button"
              className="share-close"
              onClick={() => setOpen(false)}
              aria-label="Close"
            >
              ×
            </button>
            {/* A company's own server is not at suveren.ai: the product name only (approved 2026-12-10). Hosted: unchanged. */}
            <div className="share-brand">{isSelfHosted ? 'Suveren' : 'Suveren.ai'}</div>
            {title && <div className="share-title">{title}</div>}
            <div className="share-qr">
              {url && (
                <QRCodeSVG value={url} size={200} level="M" marginSize={2} fgColor="#111111" bgColor="#ffffff" />
              )}
            </div>
            <div className="share-url">{url}</div>
          </div>
        </div>
      )}
    </>
  );
}
