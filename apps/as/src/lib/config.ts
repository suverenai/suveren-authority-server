/**
 * One config module — doc/self-hosted-as.md §2/§3/§6: a self-hosted install
 * gets one place to look, and the server checks itself at start rather than
 * failing confusingly on the first request that hits a missing setting.
 *
 * Everything here is read once, at module load, and cached as a constant —
 * this file is imported for its values, not called per-request.
 */

import { SITE_URL } from '@/shared/config';
import { getEmailTransportName } from './email';
import { validateDbTlsSettings } from './db';
import { profileSourceProblems } from './profile-fetcher';

export type Edition = 'master' | 'self-hosted';

/**
 * `master` (default) is suveren.ai — nothing here may change its behaviour.
 * `self-hosted` is a customer's own install (doc/self-hosted-as.md §3): no
 * public registration/waitlist, no key registry, noindex, own issuer identity.
 */
export const EDITION: Edition = process.env.SUVEREN_EDITION === 'self-hosted' ? 'self-hosted' : 'master';
export const isSelfHosted = EDITION === 'self-hosted';

/** Re-exported so call sites needn't know it lives in src/shared/config.ts. */
export { SITE_URL };

/**
 * The display name this AS signs attestations/receipts as. Master keeps the
 * literal string every existing receipt already carries; a self-hosted
 * install names itself (its own operator, not Suveren).
 */
export const ISSUER_NAME = process.env.SUVEREN_ISSUER_NAME || (isSelfHosted ? hostOf(SITE_URL) : 'suveren.ai');

function hostOf(url: string): string {
  try { return new URL(url).host; } catch { return url; }
}

/**
 * Who a person is told to ask for help. Hosted: Suveren support (the words every text carried before).
 * Self-hosted: the company's own administrator. DRAFT placeholder wording — the owner chooses the final text.
 */
/** Short form for "Contact …" sentences that never named Suveren (hosted: "support"). */
export const SUPPORT_SHORT = isSelfHosted ? 'your administrator' : 'support';
export const SUPPORT_WHO = isSelfHosted ? 'your administrator' : 'Suveren support';

function defaultVerifierDid(): string {
  if (!isSelfHosted) return 'did:web:suveren.ai';
  try {
    return `did:web:${new URL(SITE_URL).host}`;
  } catch {
    return 'did:web:suveren.ai';
  }
}

/**
 * `SUVEREN_AS_VERIFIER` already existed (operator-verification `as_vouched`
 * records) — kept as the one setting, just with an edition-aware default
 * instead of a hard-coded `did:web:suveren.ai` for every install.
 */
export const VERIFIER_DID = process.env.SUVEREN_AS_VERIFIER || defaultVerifierDid();

/**
 * Self-hosted implies no public registration/waitlist (doc/self-hosted-as.md
 * §3 edition table) — `ALLOW_REGISTRATION=false` still works explicitly on
 * master too (unchanged), self-hosted just can't turn it back on.
 */
export const ALLOW_REGISTRATION = !isSelfHosted && process.env.ALLOW_REGISTRATION !== 'false';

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
 * Self-hosted VAPID contact (RFC 8292 `sub`): `mailto:<address>` or an https URL, never suveren.ai.
 * Returns the reason it is unusable, or null when it is fine. Not asked when no VAPID key is configured.
 */
export function vapidSubjectProblem(subject: string | undefined): string | null {
  const v = (subject ?? '').trim();
  if (!v) return 'set SUVEREN_VAPID_SUBJECT to a contact the push services can reach: mailto:<address> or an https:// address.';
  if (/suveren\.ai/i.test(v)) return 'SUVEREN_VAPID_SUBJECT must be your own contact, not a suveren.ai address.';
  if (/^mailto:[^\s@]+@[^\s@]+\.[^\s@]+$/i.test(v)) return null;
  try {
    const u = new URL(v);
    if (u.protocol === 'https:' && u.hostname) return null;
  } catch { /* falls through */ }
  return 'SUVEREN_VAPID_SUBJECT must be mailto:<address> or an https:// address.';
}

/**
 * Self-hosted requirements: the install names itself, never falls back to suveren.ai, reads one
 * signing key and trusts proxy headers only when told to. One message per missing item.
 */
function validateSelfHosted(problems: string[]): void {
  if (!process.env.SUVEREN_PUBLIC_URL) {
    problems.push('Self-hosted: set SUVEREN_PUBLIC_URL to this server\'s public address (https://...). It is used in links, emails, exports and the allowed browser origin.');
  } else if (!isPublicUrl(process.env.SUVEREN_PUBLIC_URL)) {
    problems.push('Self-hosted: SUVEREN_PUBLIC_URL must be an absolute https:// address (http only for localhost).');
  }
  if (!process.env.SUVEREN_ISSUER_NAME?.trim()) {
    problems.push('Self-hosted: set SUVEREN_ISSUER_NAME to the name this server signs tickets as (your company).');
  }
  if (selfHostedTrustedProxies() === null) {
    problems.push('Self-hosted: set SUVEREN_TRUSTED_PROXY to "none" (no reverse proxy in front of this server) or to the number of reverse proxies you run in front of it (1, 2, ...). It decides which caller address the rate limits count.');
  }
  if (process.env.SUVEREN_VAPID_PRIVATE_KEY?.trim() || process.env.SUVEREN_VAPID_PRIVATE_KEY_FILE?.trim()) {
    const why = vapidSubjectProblem(process.env.SUVEREN_VAPID_SUBJECT);
    if (why) problems.push(`Self-hosted: a VAPID key is configured, so ${why}`);
  }
  if (process.env.SP_PRIVATE_KEY && process.env.SUVEREN_SIGNING_KEY_FILE) {
    problems.push('Self-hosted: set only one of SP_PRIVATE_KEY and SUVEREN_SIGNING_KEY_FILE, not both.');
  }
  const src = process.env.SUVEREN_PROFILE_SOURCE;
  if (src && src !== 'bundled' && src !== 'remote') {
    problems.push(`SUVEREN_PROFILE_SOURCE must be "bundled" or "remote" (got "${src}").`);
  }
  if (src === 'remote' && !process.env.HAP_PROFILE_SOURCES) {
    problems.push('Self-hosted: SUVEREN_PROFILE_SOURCE=remote needs HAP_PROFILE_SOURCES (your own profile sources); this server never defaults to GitHub.');
  }
  problems.push(...profileSourceProblems().map((p) => `Self-hosted: ${p}`));
  if (getEmailTransportName() === 'brevo' && !process.env.BREVO_SENDER_EMAIL) {
    problems.push('Self-hosted: EMAIL_TRANSPORT=brevo needs BREVO_SENDER_EMAIL (no default sender).');
  }
}

/**
 * SUVEREN_TRUSTED_PROXY (self-hosted only; an explicit choice, no default):
 *   `none`  no reverse proxy in front: forwarded headers are never trusted. Next gives route handlers no
 *           socket address, so every caller then shares one throttling bucket.
 *   N >= 1  N reverse proxies you run sit in front: the client is the Nth entry from the RIGHT of
 *           x-forwarded-for (each proxy appends the address it saw; entries further left are the client's own claim).
 * Returns the number of trusted proxies (0 = none), or null when missing/invalid. Hosted never calls this.
 */
export function selfHostedTrustedProxies(): number | null {
  const v = (process.env.SUVEREN_TRUSTED_PROXY ?? '').trim();
  if (v === 'none') return 0;
  return /^[1-9][0-9]{0,2}$/.test(v) ? Number(v) : null;
}

/**
 * Checks every self-host-relevant setting together and refuses to start with
 * one clear message listing everything wrong, instead of one throw per
 * missing var discovered across separate requests. Only enforced in
 * production (dev/test rely on the same per-module fail-open defaults they
 * always have) and skipped during `next build` (NEXT_PHASE guard — no request
 * is served during a build, and most of these are runtime-only secrets).
 *
 * Call once, at process start (src/instrumentation.ts `register()`).
 */
export function validateConfig(): void {
  if (validated) return;
  const isProd = process.env.NODE_ENV === 'production';
  const isBuild = process.env.NEXT_PHASE === 'phase-production-build';
  if (!isProd || isBuild) {
    validated = true;
    return;
  }

  const problems: string[] = [];
  const allowEphemeral = process.env.SUVEREN_ALLOW_EPHEMERAL === '1';

  const rawEdition = process.env.SUVEREN_EDITION;
  if (rawEdition && rawEdition !== 'master' && rawEdition !== 'self-hosted') {
    problems.push(`SUVEREN_EDITION must be "master" or "self-hosted" (got "${rawEdition}").`);
  }

  const rawRetire = process.env.SUVEREN_API_KEY_RETIRE;
  if (rawRetire !== undefined && rawRetire !== '' && rawRetire !== 'on' && rawRetire !== 'off') {
    problems.push(`SUVEREN_API_KEY_RETIRE must be "on" or "off" (got "${rawRetire}").`);
  }

  const rawGrow = process.env.SUVEREN_GROW_PERSONAL;
  if (rawGrow !== undefined && rawGrow !== '' && rawGrow !== 'on' && rawGrow !== 'off') {
    problems.push(`SUVEREN_GROW_PERSONAL must be "on" or "off" (got "${rawGrow}").`);
  }

  if (!allowEphemeral && !process.env.SP_PRIVATE_KEY && !process.env.SUVEREN_SIGNING_KEY_FILE) {
    problems.push(
      'No signing key: set SP_PRIVATE_KEY or SUVEREN_SIGNING_KEY_FILE ' +
      '(or SUVEREN_ALLOW_EPHEMERAL=1 for dev/test only, never in a real deployment).'
    );
  }

  // Store presence mirrors lib/db.ts's own check (kept here too so it's
  // listed together with everything else, not discovered on the first
  // request). Both editions use this store (work-plan.md, step 3 — the
  // Redis → Postgres move — landed; self-hosted does not have its own
  // backend beyond it). Unlike the signing key, SUVEREN_ALLOW_EPHEMERAL does
  // NOT exempt this: that flag names an EPHEMERAL KEY, and there is no
  // equivalent "ephemeral store" anymore — lib/db.ts has no in-memory
  // fallback at all, so a missing SUVEREN_DB_URL is refused unconditionally
  // in production, dev/test escape hatch or not.
  if (!process.env.SUVEREN_DB_URL) {
    problems.push('No durable store: set SUVEREN_DB_URL to a postgres:// connection string.');
  }

  try {
    validateDbTlsSettings();
  } catch (err) {
    problems.push((err as Error).message.replace(/^\[AS\] /, ''));
  }

  if (getEmailTransportName() === 'smtp' && !(process.env.SMTP_URL && process.env.EMAIL_FROM)) {
    problems.push('EMAIL_TRANSPORT=smtp requires both SMTP_URL and EMAIL_FROM.');
  }

  // SUVEREN_SEED_DEV_USERS seeds a PUBLIC, hardcoded admin credential
  // (id "local-admin", api key "local-dev-key" — see users.ts) into whatever
  // durable store SUVEREN_DB_URL points at. Master (suveren.ai, this repo's
  // own deployment) never sets this var — it is not part of that deploy's
  // config, so this check can never fire there. A self-hosted install is a
  // customer's own environment, and an operator flipping this on to get past
  // setup, then forgetting to unset it, would otherwise leave a well-known
  // credential live against their real database — refuse outright rather
  // than merely warn (initUsers() warns too, but only once the process is
  // already up and serving).
  if (rawEdition === 'self-hosted') validateSelfHosted(problems);

  if (rawEdition === 'self-hosted' && process.env.SUVEREN_SEED_DEV_USERS === '1') {
    problems.push(
      'SUVEREN_SEED_DEV_USERS=1 is not allowed with SUVEREN_EDITION=self-hosted — ' +
      'it seeds a public, hardcoded admin credential into your database. ' +
      'Use scripts/create-admin.ts instead.'
    );
  }

  if (problems.length > 0) {
    throw new Error(
      '[AS] Refusing to start — invalid configuration:\n' +
      problems.map((p) => `  - ${p}`).join('\n')
    );
  }

  validated = true;
}

/** Test-only: instrumentation.ts's register() has run-once semantics that a suite needs to reset between cases. */
export function _resetValidatedForTests(): void {
  validated = false;
}
