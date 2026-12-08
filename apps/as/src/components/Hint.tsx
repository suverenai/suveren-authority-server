import type { ReactNode } from 'react';

/** Reusable info-hint box. Used to call out side-information and caveats
 *  next to forms (e.g. "this change applies to new records only"). */
export function Hint({
  children,
  tone = 'neutral',
}: {
  children: ReactNode;
  tone?: 'neutral' | 'warning';
}) {
  return (
    <div className={`hint-box hint-${tone}`} role="note">
      <span className="hint-icon" aria-hidden="true">i</span>
      <div className="hint-body">{children}</div>
    </div>
  );
}
