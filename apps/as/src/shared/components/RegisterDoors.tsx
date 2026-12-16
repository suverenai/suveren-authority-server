'use client';

import { useState, type ReactNode } from 'react';
import { RegisterForm, type RegisterVariant } from './RegisterForm';
import { t, type Lang } from '../i18n';

/*
 * The register split — homepage #waitlist (apps/web) and /register (apps/as).
 * Moved here from apps/web/src/components/RegisterDoors.tsx on 2026-10-07 so
 * both surfaces render the same thing.
 */

type Door = Exclude<RegisterVariant, 'legacy'>;

/** The booking page for the thirty minutes. A leader books directly; the form below it is the fallback. */
export const BOOKING_URL = 'https://cal.eu/suveren/30min';

/** The latest gateway release: the unsigned .msi, the signing kit and SHA256SUMS. IT signs before rollout. */
export const GATEWAY_RELEASES_URL = 'https://github.com/suverenai/suveren-gateway/releases/latest';

/** The page that explains what the Gateway is, for the people who run it. Absolute: /register is served by the AS app. */
/** The public setup page for a company's IT (the GitHub organisation page). */
export const IT_SETUP_URL = 'https://github.com/suverenai';

export function itPageUrl(lang: Lang): string {
  return `https://www.suveren.ai${lang === 'de' ? '/de/it' : '/it'}`;
}

/** The two door buttons: "I run a company" / "I'm in charge of the AI implementation". */
export function DoorButtons({ door, setDoor, lang }: { door: Door; setDoor: (d: Door) => void; lang: Lang }) {
  return (
    <div className="reg-doors" role="tablist">
      {(['leader', 'ai'] as Door[]).map((d) => (
        <button
          key={d}
          type="button"
          role="tab"
          aria-selected={door === d}
          className={`reg-door${door === d ? ' is-on' : ''}`}
          onClick={() => setDoor(d)}
        >
          {t(d === 'leader' ? 'reg.door_leader' : 'reg.door_ai', lang)}
        </button>
      ))}
    </div>
  );
}

function LeaderBook({ lang }: { lang: Lang }) {
  return (
    <div className="reg-book">
      <a href={BOOKING_URL} className="btn btn-primary reg-book-btn" target="_blank" rel="noopener noreferrer">{t('reg.book_btn', lang)}</a>
      <p className="reg-book-or"><span>{t('reg.book_or', lang)}</span></p>
    </div>
  );
}

/** Doors + form only (homepage hero rail). */
export function RegisterDoors({ lang, allowRegistration, idSuffix }: { lang: Lang; allowRegistration: boolean; idSuffix: string }) {
  const [door, setDoor] = useState<Door>('leader');
  return (
    <div className="reg-block">
      <DoorButtons door={door} setDoor={setDoor} lang={lang} />
      <p className="reg-sub">{t(door === 'leader' ? 'reg.sub_leader' : 'reg.sub_ai', lang)}</p>
      {door === 'leader' && <LeaderBook lang={lang} />}
      <RegisterForm key={door} variant={door} allowRegistration={allowRegistration} lang={lang} idSuffix={`${idSuffix}-${door}`} />
      <p className="reg-foot">
        {t('close.foot', lang)}{' '}
        <a href="/login">{t('close.signin', lang)}</a>
      </p>
    </div>
  );
}

export function StepBadge({ n, locked }: { n: number; locked?: boolean }) {
  return <span className={`reg-step-n${locked ? ' is-locked' : ''}`}>{n}</span>;
}

export type InstallMethod = 'windows' | 'npm' | 'docker';

function WindowsIcon() {
  return (
    <svg viewBox="0 0 24 24" fill="currentColor" aria-hidden="true">
      <path d="M3 5.5 10.5 4.5v7H3zM11.5 4.35 21 3v8.5h-9.5zM3 12.5h7.5v7L3 18.5zM11.5 12.5H21V21l-9.5-1.35z" />
    </svg>
  );
}

function AppleIcon() {
  return (
    <svg viewBox="0 0 24 24" fill="currentColor" aria-hidden="true">
      <path d="M16.4 12.6c0-2.4 2-3.5 2-3.6-1.1-1.6-2.8-1.8-3.4-1.8-1.4-.2-2.8.8-3.5.8-.7 0-1.8-.8-3-.8-1.5 0-3 .9-3.8 2.3-1.6 2.8-.4 7 1.2 9.3.8 1.1 1.7 2.4 2.9 2.3 1.2 0 1.6-.7 3-.7s1.8.7 3 .7c1.3 0 2.1-1.1 2.8-2.3.9-1.3 1.3-2.6 1.3-2.6s-2.5-1-2.5-3.6zM14.1 5.6c.6-.8 1.1-1.9 1-3-1 0-2.1.7-2.8 1.5-.6.7-1.1 1.8-1 2.9 1 .1 2.1-.6 2.8-1.4z" />
    </svg>
  );
}

/** The npm / Docker pair as selectable method cards (they drive /get-started). */
function DevMethods({ lang, selected, onPick }: {
  lang: Lang;
  selected?: InstallMethod | null;
  onPick?: (m: InstallMethod) => void;
}) {
  const items: { m: 'npm' | 'docker'; title: string; sub: string }[] = [
    { m: 'npm', title: 'npm', sub: t('reg.npm_sub', lang) },
    { m: 'docker', title: 'Docker', sub: t('reg.docker_sub', lang) },
  ];
  return (
    <div className="method-picker" style={{ marginBottom: 0 }}>
      {items.map((i) => (
        <button
          key={i.m}
          type="button"
          className={`method-card${selected === i.m ? ' is-selected' : ''}`}
          onClick={() => onPick?.(i.m)}
        >
          <span className="method-card-bullet" aria-hidden="true" />
          <span className="method-card-text">
            <span className="method-card-title">{i.title}</span>
            <span className="method-card-sub">{i.sub}</span>
          </span>
        </button>
      ))}
    </div>
  );
}

/**
 * Install the Gateway: the Windows installer first, Mac (installer coming
 * soon; opens npm/Docker), and npm/Docker behind "Other ways to install".
 *
 * `locked` (before activation): the whole picker is shown dimmed and nothing in
 * it reacts — no lock icon, no arrows. Unlocked (/get-started): Windows opens
 * the release page, Mac opens npm/Docker, and every card reports its pick.
 */
export function InstallPlatforms({ lang, locked, selected = null, onPick }: {
  lang: Lang;
  locked: boolean;
  selected?: InstallMethod | null;
  onPick?: (m: InstallMethod) => void;
}) {
  const [macOpen, setMacOpen] = useState(false);
  const devSelected = selected === 'npm' || selected === 'docker';
  const winBody: ReactNode = (
    <>
      <WindowsIcon />
      <span>
        <span className="pcard-t">Windows</span>
        <span className="pcard-s">{t('reg.win_sub', lang)}</span>
      </span>
      {!locked && <span className="pcard-cta" aria-hidden="true">↗</span>}
    </>
  );
  if (locked) {
    return (
      <div className="plat is-locked" aria-disabled="true">
        <div className="pcard pcard-win">{winBody}</div>
        <div className="pcard pcard-mac">
          <AppleIcon />
          <span className="pcard-t">Mac</span>
        </div>
        <p className="dev-ways-note">{t('reg.other_ways', lang)}</p>
      </div>
    );
  }
  return (
    <div className="plat">
      <a
        className={`pcard pcard-win${selected === 'windows' ? ' is-selected' : ''}`}
        href={GATEWAY_RELEASES_URL}
        target="_blank"
        rel="noopener noreferrer"
        onClick={() => onPick?.('windows')}
      >
        {winBody}
      </a>

      <button
        type="button"
        className={`pcard pcard-mac${macOpen ? ' is-open' : ''}`}
        aria-expanded={macOpen}
        onClick={() => setMacOpen(!macOpen)}
      >
        <AppleIcon />
        <span className="pcard-t">Mac</span>
        <span className="pcard-chev" aria-hidden="true">›</span>
      </button>
      {macOpen && (
        <div className="mac-panel">
          <p><b>{t('reg.mac_soon', lang)}</b> {t('reg.mac_ways', lang)}</p>
          <DevMethods lang={lang} selected={selected} onPick={onPick} />
        </div>
      )}

      {!macOpen && (
        <details className="dev-ways" open={devSelected ? true : undefined}>
          <summary>{t('reg.other_ways', lang)}</summary>
          <DevMethods lang={lang} selected={selected} onPick={onPick} />
        </details>
      )}
    </div>
  );
}

/**
 * Homepage bottom and /register: full-bleed split. Left: numbered heading, doors, form.
 * Right: for a leader, step 2 "we arrange the thirty minutes"; for the
 * AI-implementation lead, the install steps, unlocked after activation.
 */
export function RegisterSplit({ lang, allowRegistration, door: doorProp, setDoor: setDoorProp, initialDoor = 'leader' }: {
  lang: Lang;
  allowRegistration: boolean;
  /** Optional controlled door, so the mobile hero doors and this block share one choice. */
  door?: Door;
  setDoor?: (d: Door) => void;
  /** Uncontrolled starting door — /register opens on the AI door. */
  initialDoor?: Door;
}) {
  const [doorState, setDoorState] = useState<Door>(initialDoor);
  const door = doorProp ?? doorState;
  const setDoor = setDoorProp ?? setDoorState;
  const [hasPhone, setHasPhone] = useState(false);
  return (
    <div className="register-split">
      <div className="register-split-left">
        <div className="reg-block" style={{ width: '100%', maxWidth: '24rem' }}>
          <DoorButtons door={door} setDoor={setDoor} lang={lang} />
          <h2 className="reg-h"><StepBadge n={1} />{t(door === 'leader' ? 'reg.h_leader' : 'reg.h_ai', lang)}</h2>
          <p className="reg-sub">{t(door === 'leader' ? 'reg.sub_leader' : 'reg.sub_ai', lang)}</p>
          {door === 'leader' && <LeaderBook lang={lang} />}
          <RegisterForm key={door} variant={door} allowRegistration={allowRegistration} lang={lang} idSuffix={`-close-${door}`} onPhoneChange={setHasPhone} />
          <p className="reg-foot" style={{ textAlign: 'center' }}>
            {t('close.foot', lang)}{' '}
            <a href="/login">{t('close.signin', lang)}</a>
          </p>
        </div>
      </div>
      <div className="register-split-right">
        <div style={{ width: '100%', maxWidth: '28rem' }}>
          {door === 'leader' ? (
            <ol className="reg-steps">
              <li>
                <StepBadge n={2} />
                <div>
                  <b>{t('reg.next_leader_h', lang)}</b>
                  <p>
                    {t('reg.next_leader_a', lang)}
                    {t(hasPhone ? 'reg.next_leader_phone' : 'reg.next_leader_email', lang)}
                    {t('reg.next_leader_b', lang)}
                  </p>
                </div>
              </li>
            </ol>
          ) : (
            <>
              <ol className="reg-steps">
                <li>
                  <StepBadge n={2} locked />
                  <div style={{ flex: 1, minWidth: 0 }}>
                    <div className="reg-dim">
                      <b>{t('reg.install_h', lang)}</b>
                      <p>{t('reg.install_b', lang)}</p>
                      <p>{t('reg.it_setup_pre', lang)}<a href={IT_SETUP_URL}>{t('reg.it_setup_link', lang)}</a>{t('reg.it_setup_post', lang)}</p>
                    </div>
                    <a className="reg-more" href={itPageUrl(lang)}>{t('reg.install_more', lang)}</a>
                    <InstallPlatforms lang={lang} locked />
                  </div>
                </li>
                <li className="is-locked">
                  <StepBadge n={3} locked />
                  <div>
                    <b>{t('reg.connect_h', lang)}</b>
                    <p>{t('reg.connect_b', lang)}</p>
                  </div>
                </li>
              </ol>
            </>
          )}
        </div>
      </div>
    </div>
  );
}
