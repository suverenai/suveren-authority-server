'use client';

import React, { useState, type FormEvent } from 'react';
import { t, type Lang } from '../i18n';

export type RegisterVariant = 'leader' | 'ai' | 'legacy';

export function RegisterForm({
  allowRegistration = true,
  inviteCode,
  lang = 'en',
  idSuffix = '',
  variant = 'legacy',
  onPhoneChange,
  apiBase = process.env.NEXT_PUBLIC_AS_ORIGIN ?? '',
}: {
  allowRegistration?: boolean;
  inviteCode?: string;
  lang?: Lang;
  idSuffix?: string;
  /** v7 doors: 'leader' (thirty minutes) or 'ai' (demo account). 'legacy' keeps the purpose dropdown for invite links. */
  variant?: RegisterVariant;
  /** Lets the surrounding block say "by phone" once a number is typed. */
  onPhoneChange?: (hasPhone: boolean) => void;
  /**
   * Prefix for the register POST URL. Empty (same-origin) while web and AS
   * are one app; once split, the web app sets this to the AS origin so the
   * form still posts to `/api/auth/register` on the AS (split-plan §3/§4).
   */
  apiBase?: string;
}) {
  const [error, setError] = useState('');
  const [loading, setLoading] = useState(false);
  const [submitted, setSubmitted] = useState(false);

  const nameId = `name${idSuffix}`;
  const emailId = `email${idSuffix}`;
  const purposeId = `purpose${idSuffix}`;
  const purposeNoteId = `purposeNote${idSuffix}`;
  const companyId = `company${idSuffix}`;
  const sizeId = `companySize${idSuffix}`;
  const phoneId = `phone${idSuffix}`;
  const v7 = variant !== 'legacy';
  const onPhoneInput = (e: React.FormEvent<HTMLInputElement>) =>
    onPhoneChange?.(e.currentTarget.value.replace(/\D/g, '').length >= 6);

  if (!allowRegistration && !inviteCode) {
    return (
      <div style={{ padding: '1.5rem', background: 'var(--accent-subtle)', borderRadius: 'var(--radius)', border: '1px solid var(--border)', textAlign: 'center' }}>
        <p style={{ fontSize: '0.95rem', fontWeight: 600, marginBottom: '0.5rem' }}>{t('form.invite_only_title', lang)}</p>
        <p style={{ fontSize: '0.875rem', color: 'var(--text-secondary)', lineHeight: 1.6 }}>
          {t('form.invite_only_body', lang)}
        </p>
      </div>
    );
  }

  if (submitted) {
    return (
      <div style={{ padding: '1.5rem', background: 'var(--accent-subtle)', borderRadius: 'var(--radius)', border: '1px solid var(--accent)', textAlign: 'center' }}>
        <div style={{ fontSize: '1.5rem', marginBottom: '0.75rem' }}>&#9993;</div>
        <p style={{ fontSize: '0.95rem', fontWeight: 600, marginBottom: '0.5rem' }}>{t('form.check_email_title', lang)}</p>
        <p style={{ fontSize: '0.875rem', color: 'var(--text-secondary)', lineHeight: 1.6 }}>
          {t('form.check_email_body', lang)}
          {!inviteCode && ` ${v7 ? t(variant === 'leader' ? 'reg.after_leader' : 'reg.after_ai', lang) : t('form.check_email_waitlist', lang)}`}
        </p>
      </div>
    );
  }

  async function handleSubmit(e: FormEvent<HTMLFormElement>) {
    e.preventDefault();
    setError('');
    setLoading(true);

    const form = new FormData(e.currentTarget);
    const name = form.get('name') as string;
    const email = form.get('email') as string;
    const purpose = v7 ? (variant === 'leader' ? 'leader_conversation' : 'ai_implementation') : (form.get('purpose') as string);
    const purposeNote = (form.get('purposeNote') as string | null)?.trim();
    const company = (form.get('company') as string | null)?.trim();
    const companySize = form.get('companySize') as string | null;
    const phone = (form.get('phone') as string | null)?.trim();

    try {
      const res = await fetch(`${apiBase}/api/auth/register`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          name,
          email,
          ...(purpose ? { purpose } : {}),
          ...(purposeNote ? { purposeNote } : {}),
          ...(company ? { company } : {}),
          ...(companySize ? { companySize } : {}),
          ...(phone ? { phone } : {}),
          ...(inviteCode ? { inviteCode } : {}),
        }),
      });

      const data = await res.json();

      if (!res.ok) {
        setError(data.error || 'Registration failed');
        return;
      }

      setSubmitted(true);
    } catch {
      setError(t('form.network_error', lang));
    } finally {
      setLoading(false);
    }
  }

  return (
    <form onSubmit={handleSubmit}>
      {error && <div className="alert alert-danger">{error}</div>}
      <div className="form-group" style={{ marginBottom: '1.25rem' }}>
        <label htmlFor={nameId}>{t('close.name', lang)}</label>
        <input id={nameId} name="name" className="form-input" required style={{ padding: '0.75rem' }} />
      </div>
      <div className="form-group" style={{ marginBottom: '1.25rem' }}>
        <label htmlFor={emailId}>{t('close.email', lang)}</label>
        <input id={emailId} name="email" type="email" className="form-input" required style={{ padding: '0.75rem' }} />
      </div>
      {v7 && (
        <>
          <div className="form-group" style={{ marginBottom: '1.25rem' }}>
            <label htmlFor={companyId}>{t('reg.company', lang)}</label>
            <input id={companyId} name="company" className="form-input" required maxLength={120} style={{ padding: '0.75rem' }} />
          </div>
          <div className="form-group" style={{ marginBottom: '1.25rem' }}>
            <label htmlFor={sizeId}>{t('reg.size', lang)}</label>
            <select id={sizeId} name="companySize" className="form-input" required defaultValue="" style={{ padding: '0.75rem' }}>
              <option value="" disabled>{t('reg.size_sel', lang)}</option>
              <option value="lt50">{t('reg.size_lt50', lang)}</option>
              <option value="50-199">{t('reg.size_50', lang)}</option>
              <option value="200-999">{t('reg.size_200', lang)}</option>
              <option value="1000plus">{t('reg.size_1000', lang)}</option>
            </select>
          </div>
          <div className="form-group" style={{ marginBottom: '1.5rem' }}>
            <label htmlFor={phoneId}>{t('reg.phone', lang)}</label>
            <input id={phoneId} name="phone" type="tel" className="form-input" maxLength={40} style={{ padding: '0.75rem' }} onInput={onPhoneInput} />
          </div>
        </>
      )}
      {!v7 && (
      <div className="form-group" style={{ marginBottom: '1.25rem' }}>
        <label htmlFor={purposeId}>{t('form.purpose_label', lang)}</label>
        <select id={purposeId} name="purpose" className="form-input" required defaultValue="" style={{ padding: '0.75rem' }}>
          <option value="" disabled>{t('form.purpose_placeholder', lang)}</option>
          <option value="private">{t('form.purpose.private', lang)}</option>
          <option value="testing">{t('form.purpose.testing', lang)}</option>
          <option value="evaluating">{t('form.purpose.evaluating', lang)}</option>
          <option value="organization">{t('form.purpose.organization', lang)}</option>
          <option value="institution">{t('form.purpose.institution', lang)}</option>
          <option value="research">{t('form.purpose.research', lang)}</option>
        </select>
      </div>
      )}
      {!v7 && (
      <div className="form-group" style={{ marginBottom: '1.5rem' }}>
        <label htmlFor={purposeNoteId}>{t('form.purpose_note_label', lang)}</label>
        <input id={purposeNoteId} name="purposeNote" className="form-input" maxLength={300} style={{ padding: '0.75rem' }} />
      </div>
      )}
      <p style={{ fontSize: '0.75rem', color: 'var(--text-tertiary)', lineHeight: 1.5, marginBottom: '1rem' }}>
        {t('form.terms', lang)}{' '}
        <a href={lang === 'de' ? '/de/terms' : '/terms'} target="_blank">{t('form.terms_link', lang)}</a>
        {t('form.terms_and', lang)}{' '}
        <a href={lang === 'de' ? '/de/privacy' : '/privacy'} target="_blank">{t('form.privacy_link', lang)}</a>
        {t('form.terms_suffix', lang)}
      </p>
      <button type="submit" className="btn btn-primary" disabled={loading} style={{ width: '100%', justifyContent: 'center', padding: '0.75rem' }}>
        {loading
          ? t('form.submitting', lang)
          : inviteCode
            ? t('form.create_account', lang)
            : v7
              ? t(variant === 'leader' ? 'reg.btn_leader' : 'reg.btn_ai', lang)
              : t('form.join_waitlist', lang)}
      </button>
    </form>
  );
}
