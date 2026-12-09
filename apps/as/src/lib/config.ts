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
export const ISSUER_NAME = process.env.SUVEREN_ISSUER_NAME || 'suveren.ai';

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
