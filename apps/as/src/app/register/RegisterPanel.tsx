import type { ReactNode } from 'react';

/**
 * Shared registration block used by the homepage close section and the
 * /get-started step 1. Renders an optional badge + heading, a description,
 * the (shared) RegisterForm, and a divided "Already have an account?" footer.
 * Styling mirrors the original get-started left pane so both render identically.
 * Copy is passed in so each surface can localise / vary the wording.
 */
export function RegisterPanel({
  badge,
  heading,
  description,
  registrationForm,
  footText,
  signInText,
}: {
  badge?: ReactNode;
  heading: string;
  description: string;
  registrationForm: ReactNode;
  footText: string;
  signInText: string;
}) {
  return (
    <div style={{ width: '100%', maxWidth: '24rem', margin: '0 auto', textAlign: 'left' }}>
      <div style={{ display: 'flex', alignItems: 'center', gap: '0.75rem', marginBottom: '1.5rem' }}>
        {badge}
        <h2 style={{ fontSize: '1.5rem', fontWeight: 700, letterSpacing: '-0.02em', color: 'var(--text-primary)' }}>
          {heading}
        </h2>
      </div>
      <p style={{ fontSize: '0.9rem', color: 'var(--text-secondary)', lineHeight: 1.55, marginBottom: '1.5rem' }}>
        {description}
      </p>
      {registrationForm}
      <div style={{ marginTop: '1.5rem', paddingTop: '1.25rem', borderTop: '1px solid var(--border)', textAlign: 'center' }}>
        <p style={{ fontSize: '0.85rem', color: 'var(--text-secondary)', lineHeight: 1.5 }}>
          {footText}{' '}
          <a href="/login">{signInText}</a>
        </p>
      </div>
    </div>
  );
}
