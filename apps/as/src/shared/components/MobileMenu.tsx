'use client';

import { useState, useEffect } from 'react';

export function MobileMenu({ children }: { children: React.ReactNode }) {
  const [open, setOpen] = useState(false);

  useEffect(() => {
    if (open) {
      const onKey = (e: KeyboardEvent) => { if (e.key === 'Escape') setOpen(false); };
      document.addEventListener('keydown', onKey);
      return () => document.removeEventListener('keydown', onKey);
    }
  }, [open]);

  return (
    <>
      <button
        className="burger"
        onClick={() => setOpen(o => !o)}
        aria-label={open ? 'Close menu' : 'Open menu'}
        aria-expanded={open}
      >
        <span className={`burger-line ${open ? 'burger-open' : ''}`} />
        <span className={`burger-line ${open ? 'burger-open' : ''}`} />
        <span className={`burger-line ${open ? 'burger-open' : ''}`} />
      </button>
      {open && (
        <>
          <div className="mobile-menu-backdrop" onClick={() => setOpen(false)} aria-hidden="true" />
          <div className="mobile-menu" onClick={(e) => {
            if ((e.target as HTMLElement).closest('.mobile-menu-tools')) return;
            setOpen(false);
          }}>
            {children}
          </div>
        </>
      )}
    </>
  );
}
