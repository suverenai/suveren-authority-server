/**
 * One config module: a self-hosted install
 * gets one place to look, and the server checks itself at start rather than
 * failing confusingly on the first request that hits a missing setting.
 *
 * Everything here is read once, at module load, and cached as a constant —
 * this file is imported for its values, not called per-request.
 */

import { SITE_URL, SITE_URL_CONFIGURED } from '@/shared/config';
import { getEmailTransportName } from './email';
import { validateDbTlsSettings } from './db';
import { getProfileSourceMode, getProfileSources, profileSourceProblems } from './profile-fetcher';
import { missingSigningKeyMessage } from './signing-key-message';

import {
  HOSTED_DEFAULTS,
  hostedAlias,
  logEditionDeprecationOnce,
  multiCompanyNow,
  onOffProblem,
  productSiteNow,
  searchIndexingNow,
  trustedProxyNow,
} from './settings';

/**
 * Several companies on one server (SUVEREN_MULTI_COMPANY=on): public sign-up with an invite code or the waitlist, a
 * Personal workspace per account, people make, join and leave their own teams. Off (the default): one company —
 * every account is in the company's team, administrators add people, there is no public registration.
 * lib/settings.ts lists every setting; the deprecated SUVEREN_EDITION is read there.
 */
export const isMultiCompany = multiCompanyNow();
/** The default: one company's server. */
export const isOneCompany = !isMultiCompany;

/** SUVEREN_SEARCH_INDEXING=on: no `X-Robots-Tag: noindex`. Read here for pages; the middleware reads it per request. */
export const searchIndexing = searchIndexingNow();

/** SUVEREN_PRODUCT_SITE=on: Suveren's own product site (sales copy, legal links, the texts that name suveren.ai). */
export const isProductSite = productSiteNow();

/** Re-exported so call sites needn't know it lives in src/shared/config.ts. */
export { SITE_URL };

function hostOf(url: string): string {
  try { return new URL(url).host; } catch { return url; }
}

/**
 * The display name this AS signs tickets/receipts as: SUVEREN_ISSUER_NAME (required in production, validateConfig).
 * suveren.ai sets `suveren.ai`, the literal string every existing receipt carries. Outside production a missing
 * setting falls back to the host of the address.
 */
export const ISSUER_NAME =
  process.env.SUVEREN_ISSUER_NAME || (hostedAlias() ? HOSTED_DEFAULTS.issuerName : hostOf(SITE_URL));

/**
 * Who a person is told to ask for help. Several companies: the operator's support (the words every text carried
 * before). One company: the company's own administrator.
 */
/** Short form for "Contact …" sentences that never named Suveren (several companies: "support"). */
export const SUPPORT_SHORT = isOneCompany ? 'your administrator' : 'support';
export const SUPPORT_WHO = isOneCompany ? 'your administrator' : 'Suveren support';

function defaultVerifierDid(): string {
  if (hostedAlias()) return HOSTED_DEFAULTS.verifierDid;
  return `did:web:${hostOf(SITE_URL)}`;
}

/**
 * `SUVEREN_AS_VERIFIER` (operator-verification `as_vouched` records). Default: `did:web:<host of the address>`.
 * suveren.ai sets `did:web:suveren.ai`.
 */
export const VERIFIER_DID = process.env.SUVEREN_AS_VERIFIER || defaultVerifierDid();

/**
 * Public registration and the waitlist exist only with several companies; `ALLOW_REGISTRATION=false` turns them off
 * there too (unchanged). One company: never.
 */
export const ALLOW_REGISTRATION = isMultiCompany && process.env.ALLOW_REGISTRATION !== 'false';

let validated = false;

/** True when `v` is an absolute http(s) URL; http only for localhost. */
function isPublicUrl(v: string | undefined): boolean {
  if (!v) return false;
  try {
    const u = new URL(v);
    const local = u.hostname === 'localhost' || u.hostname === '127.0.0.1';
    return u.protocol === 'https:' || (u.protocol === 'http:' && local);
  } catch {
    return false;
  }
}

/**
 * The VAPID contact (RFC 8292 `sub`): `mailto:<address>` or an https URL. Returns the reason it is unusable, or null
 * when it is fine. Asked only when a VAPID key is configured.
 */
export function vapidSubjectProblem(subject: string | undefined): string | null {
  const v = (subject ?? '').trim();
  if (!v) return 'set SUVEREN_VAPID_SUBJECT to a contact the push services can reach: mailto:<address> or an https:// address.';
  if (/^mailto:[^\s@]+@[^\s@]+\.[^\s@]+$/i.test(v)) return null;
  try {
    const u = new URL(v);
    if (u.protocol === 'https:' && u.hostname) return null;
  } catch { /* falls through */ }
  return 'SUVEREN_VAPID_SUBJECT must be mailto:<address> or an https:// address.';
}

/** The VAPID contact in use: SUVEREN_VAPID_SUBJECT, or (deprecated SUVEREN_EDITION=master) suveren.ai's. */
export function vapidSubject(): string | undefined {
  const v = process.env.SUVEREN_VAPID_SUBJECT?.trim();
  if (v) return v;
  return hostedAlias() ? HOSTED_DEFAULTS.vapidSubject : undefined;
}

/**
 * The settings every production server needs, whatever the number of companies: its address, the name it signs
 * as, which proxy headers to trust, one signing key, a push contact when push is on, a usable profile source and
 * a mail sender. One message per missing item.
 */
function validateServerSettings(problems: string[]): void {
  if (process.env.SUVEREN_PUBLIC_URL) {
    if (!isPublicUrl(process.env.SUVEREN_PUBLIC_URL)) {
      problems.push('SUVEREN_PUBLIC_URL must be an absolute https:// address (http only for localhost).');
    }
  } else if (!SITE_URL_CONFIGURED) {
    problems.push('Set SUVEREN_PUBLIC_URL to this server\'s public address (https://...). It is used in links, emails, exports and the allowed browser origin.');
  }
  if (!process.env.SUVEREN_ISSUER_NAME?.trim() && !hostedAlias()) {
    problems.push('Set SUVEREN_ISSUER_NAME to the name this server signs tickets as (your company).');
  }
  if (trustedProxyNow() === null) {
    problems.push('Set SUVEREN_TRUSTED_PROXY to "none" (no reverse proxy in front of this server), to the number of reverse proxies you run in front of it (1, 2, ...), or to "vercel" (a Vercel deployment). It decides which caller address the rate limits count.');
  }
  if (process.env.SUVEREN_VAPID_PRIVATE_KEY?.trim() || process.env.SUVEREN_VAPID_PRIVATE_KEY_FILE?.trim()) {
    const why = vapidSubjectProblem(vapidSubject());
    if (why) problems.push(`A VAPID key is configured, so ${why}`);
  }
  if (process.env.SP_PRIVATE_KEY && process.env.SUVEREN_SIGNING_KEY_FILE) {
    problems.push('Set only one of SP_PRIVATE_KEY and SUVEREN_SIGNING_KEY_FILE, not both.');
  }
  const src = process.env.SUVEREN_PROFILE_SOURCE;
  if (src && src !== 'bundled' && src !== 'remote') {
    problems.push(`SUVEREN_PROFILE_SOURCE must be "bundled" or "remote" (got "${src}").`);
  }
  // The sources are only read (and so only checked) when profiles come from them.
  if (getProfileSourceMode() === 'remote') {
    if (getProfileSources().length === 0) {
      problems.push('SUVEREN_PROFILE_SOURCE=remote needs HAP_PROFILE_SOURCES (the GitHub repositories to read profiles from); there is no default.');
    }
    problems.push(...profileSourceProblems());
  }
  if (getEmailTransportName() === 'brevo' && !brevoSenderEmail()) {
    problems.push('EMAIL_TRANSPORT=brevo needs BREVO_SENDER_EMAIL (no default sender).');
  }
}

/** BREVO_SENDER_EMAIL, or (deprecated SUVEREN_EDITION=master) suveren.ai's sender; '' when neither. */
export function brevoSenderEmail(): string {
  return process.env.BREVO_SENDER_EMAIL || (hostedAlias() ? HOSTED_DEFAULTS.brevoSenderEmail : '');
}

/** BREVO_SENDER_NAME, else the issuer name (the company); deprecated SUVEREN_EDITION=master: "Suveren". */
export function brevoSenderName(): string {
  return process.env.BREVO_SENDER_NAME ?? (hostedAlias() ? HOSTED_DEFAULTS.brevoSenderName : ISSUER_NAME);
}

/** The values that are refused in every mode, also outside production: a switch that is neither on nor off. */
export function settingValueProblems(): string[] {
  const problems: string[] = [];
  const rawEdition = process.env.SUVEREN_EDITION;
  if (rawEdition && rawEdition !== 'master' && rawEdition !== 'self-hosted') {
    problems.push(`SUVEREN_EDITION (deprecated) must be "master" or "self-hosted" (got "${rawEdition}").`);
  }
  for (const name of ['SUVEREN_MULTI_COMPANY', 'SUVEREN_SEARCH_INDEXING', 'SUVEREN_PRODUCT_SITE']) {
    const why = onOffProblem(name);
    if (why) problems.push(why);
  }
  return problems;
}

/**
 * Checks every setting together and refuses to start with one clear message
 * listing everything wrong, instead of one throw per missing var discovered
 * across separate requests. A switch with a value other than on/off is refused
 * in every mode; the rest is enforced in production only (dev/test rely on the
 * same per-module fail-open defaults they always have). Skipped during
 * `next build` (NEXT_PHASE guard — no request is served during a build, and
 * most of these are runtime-only secrets).
 *
 * Call once, at process start (src/instrumentation.ts `register()`).
 */
export function validateConfig(): void {
  if (validated) return;
  const isProd = process.env.NODE_ENV === 'production';
  const isBuild = process.env.NEXT_PHASE === 'phase-production-build';
  if (isBuild) {
    validated = true;
    return;
  }
  logEditionDeprecationOnce();
  if (!isProd) {
    const problems = settingValueProblems();
    if (problems.length > 0) refuse(problems);
    validated = true;
    return;
  }
  const problems = productionConfigProblems({ database: true });
  if (problems.length > 0) refuse(problems);
  validated = true;
}

/**
 * Every problem a production server refuses to start with. `database: false` leaves out the two checks of the
 * database setting (SUVEREN_DB_URL present, its TLS settings) — only for a build that has no database of its own
 * (a Vercel preview, selfhost/settings-check.ts); a running server always checks them (validateConfig).
 */
export function productionConfigProblems(opts: { database: boolean }): string[] {
  const problems: string[] = settingValueProblems();
  const rawRetire = process.env.SUVEREN_API_KEY_RETIRE;
  if (rawRetire !== undefined && rawRetire !== '' && rawRetire !== 'on' && rawRetire !== 'off') {
    problems.push(`SUVEREN_API_KEY_RETIRE must be "on" or "off" (got "${rawRetire}").`);
  }
  // Same rule for the team-change switch. flag.ts treats only the exact text "on" as on and everything else as off,
  // so a value like "true" or "ON" silently stays off. Self-hosted (kit, image): refused at start. Hosted (VERCEL_ENV
  // is set): only a warning in the log, so a value already set there can never stop the hosted server.
  const rawTeamSigned = process.env.SUVEREN_TEAM_CONFIG_SIGNED;
  if (rawTeamSigned !== undefined && rawTeamSigned !== '' && rawTeamSigned !== 'on' && rawTeamSigned !== 'off') {
    const msg = `SUVEREN_TEAM_CONFIG_SIGNED must be "on" or "off" (got "${rawTeamSigned}").`;
    if (process.env.VERCEL_ENV) console.warn(`[AS] ${msg} It counts as off. Fix the setting.`);
    else problems.push(msg);
  }

  // No override: in production the server never signs with a throwaway key
  // (keys.ts refuses the same way, on first use).
  if (!process.env.SP_PRIVATE_KEY && !process.env.SUVEREN_SIGNING_KEY_FILE) {
    problems.push(missingSigningKeyMessage().replace(/^\[AS\] /, ''));
  }

  // Store presence mirrors lib/db.ts's own check (kept here too so it's
  // listed together with everything else, not discovered on the first
  // request). Both editions use this store (the Redis → Postgres
  // move landed; self-hosted does not have its own
  // backend beyond it). lib/db.ts has no in-memory fallback at all, so a
  // missing SUVEREN_DB_URL is refused unconditionally in production.
  if (opts.database) {
    if (!process.env.SUVEREN_DB_URL) {
      problems.push('No durable store: set SUVEREN_DB_URL to a postgres:// connection string.');
    }

    try {
      validateDbTlsSettings();
    } catch (err) {
      problems.push((err as Error).message.replace(/^\[AS\] /, ''));
    }
  }

  // A mistyped value falls back to the development transport (mail only in the log), and on a one-company server the
  // administrator's codes then replace the mailed links: that must be a choice, never a typo.
  const transport = process.env.EMAIL_TRANSPORT;
  if (isOneCompany && transport && !['smtp', 'brevo', 'none', 'console'].includes(transport)) {
    problems.push('EMAIL_TRANSPORT must be smtp, brevo, none or console.');
  }
  if (getEmailTransportName() === 'smtp' && !(process.env.SMTP_URL && process.env.EMAIL_FROM)) {
    problems.push('EMAIL_TRANSPORT=smtp requires both SMTP_URL and EMAIL_FROM.');
  }

  // SUVEREN_SEED_DEV_USERS seeds a PUBLIC, hardcoded admin credential
  // (id "local-admin", api key "local-dev-key" — see users.ts) into whatever
  // durable store SUVEREN_DB_URL points at. A one-company server is a
  // company's own environment: an operator flipping this on to get past
  // setup, then forgetting to unset it, would leave a well-known credential
  // live against their real database — refuse outright rather than merely
  // warn. The test suites run a multi-company server with it; suveren.ai
  // never sets it.
  validateServerSettings(problems);

  // The hosted production deployment (Vercel's production environment) never runs with the test switches: direct
  // registration skips the email check, and the dev users seed a public admin credential. CI, the e2e suite and the
  // install kit run with NODE_ENV=production but never with VERCEL_ENV=production, so they are not affected.
  if (process.env.VERCEL_ENV === 'production') {
    for (const name of ['SUVEREN_TEST_DIRECT_REGISTER', 'SUVEREN_SEED_DEV_USERS']) {
      const v = process.env[name];
      if (v !== undefined && v !== '' && v !== '0' && v !== 'false') {
        problems.push(`${name} is set on the hosted production deployment. It is a test switch and is refused here; unset it.`);
      }
    }
  }

  if (!multiCompanyNow() && process.env.SUVEREN_SEED_DEV_USERS === '1') {
    problems.push(
      'SUVEREN_SEED_DEV_USERS=1 is not allowed on a one-company server (SUVEREN_MULTI_COMPANY off) — ' +
      'it seeds a public, hardcoded admin credential into your database. ' +
      'Use `suveren-as create-user --admin` instead.'
    );
  }

  return problems;
}

function refuse(problems: string[]): never {
  throw new Error(
    '[AS] Refusing to start — invalid configuration:\n' +
    problems.map((p) => `  - ${p}`).join('\n')
  );
}

/** Test-only: instrumentation.ts's register() has run-once semantics that a suite needs to reset between cases. */
export function _resetValidatedForTests(): void {
  validated = false;
}
