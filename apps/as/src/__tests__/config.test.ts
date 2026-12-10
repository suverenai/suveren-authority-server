/**
 * config.ts — validateConfig() refusal cases matter more than the happy path
 * (doc/engineering.md rule 4): a self-hosted operator who forgets a setting
 * should get one clear list at boot, not a working server that silently
 * misbehaves on the first real request.
 */
import { describe, it, expect, beforeEach, afterEach, vi } from 'vitest';

function baseProdEnv() {
  vi.stubEnv('NODE_ENV', 'production');
  vi.stubEnv('NEXT_PHASE', '');
  vi.stubEnv('SUVEREN_ALLOW_EPHEMERAL', '');
  vi.stubEnv('SUVEREN_EDITION', '');
  vi.stubEnv('SP_PRIVATE_KEY', 'aa'.repeat(32));
  vi.stubEnv('SUVEREN_SIGNING_KEY_FILE', '');
  vi.stubEnv('SUVEREN_DB_URL', 'postgres://user:pass@localhost:5432/suveren_as');
  vi.stubEnv('SUVEREN_SEED_DEV_USERS', '');
  vi.stubEnv('EMAIL_TRANSPORT', '');
  vi.stubEnv('BREVO_API_KEY', '');
  vi.stubEnv('SMTP_URL', '');
  vi.stubEnv('EMAIL_FROM', '');
}

describe('config.ts — validateConfig() fails closed in production', () => {
  beforeEach(() => {
    vi.resetModules();
  });
  afterEach(() => {
    vi.unstubAllEnvs();
  });

  it('passes with a complete, valid production configuration', async () => {
    baseProdEnv();
    const { validateConfig } = await import('../lib/config');
    expect(() => validateConfig()).not.toThrow();
  });

  it('refuses to start with no signing key configured', async () => {
    baseProdEnv();
    vi.stubEnv('SP_PRIVATE_KEY', '');
    const { validateConfig } = await import('../lib/config');
    expect(() => validateConfig()).toThrow(/No signing key/);
  });

  it('refuses to start with no durable store configured', async () => {
    baseProdEnv();
    vi.stubEnv('SUVEREN_DB_URL', '');
    const { validateConfig } = await import('../lib/config');
    expect(() => validateConfig()).toThrow(/No durable store/);
  });

  it('refuses to start with an invalid SUVEREN_EDITION', async () => {
    baseProdEnv();
    vi.stubEnv('SUVEREN_EDITION', 'staging');
    const { validateConfig } = await import('../lib/config');
    expect(() => validateConfig()).toThrow(/SUVEREN_EDITION must be/);
  });

  it('refuses to start with EMAIL_TRANSPORT=smtp and no SMTP_URL/EMAIL_FROM', async () => {
    baseProdEnv();
    vi.stubEnv('EMAIL_TRANSPORT', 'smtp');
    const { validateConfig } = await import('../lib/config');
    expect(() => validateConfig()).toThrow(/EMAIL_TRANSPORT=smtp requires/);
  });

  it('lists every problem at once, not just the first', async () => {
    baseProdEnv();
    vi.stubEnv('SP_PRIVATE_KEY', '');
    vi.stubEnv('SUVEREN_DB_URL', '');
    const { validateConfig } = await import('../lib/config');
    try {
      validateConfig();
      expect.fail('expected validateConfig to throw');
    } catch (err) {
      const message = (err as Error).message;
      expect(message).toMatch(/No signing key/);
      expect(message).toMatch(/No durable store/);
    }
  });

  it('SUVEREN_ALLOW_EPHEMERAL=1 does not bypass the signing-key check, and the refusal says so without printing a key', async () => {
    baseProdEnv();
    vi.stubEnv('SP_PRIVATE_KEY', '');
    vi.stubEnv('SUVEREN_ALLOW_EPHEMERAL', '1');
    const { validateConfig } = await import('../lib/config');
    let message = '';
    try { validateConfig(); } catch (err) { message = (err as Error).message; }
    expect(message).toMatch(/No signing key: set SP_PRIVATE_KEY or SUVEREN_SIGNING_KEY_FILE/);
    expect(message).toMatch(/generate-signing-key/);
    expect(message).toMatch(/SUVEREN_ALLOW_EPHEMERAL is set but is not accepted in production/);
  });

  it('a real signing key starts normally even if SUVEREN_ALLOW_EPHEMERAL=1 is left set', async () => {
    baseProdEnv();
    vi.stubEnv('SUVEREN_ALLOW_EPHEMERAL', '1');
    const { validateConfig } = await import('../lib/config');
    expect(() => validateConfig()).not.toThrow();
  });

  it('a refusal never prints the configured signing key', async () => {
    baseProdEnv();
    vi.stubEnv('SUVEREN_DB_URL', '');
    const { validateConfig } = await import('../lib/config');
    let message = '';
    try { validateConfig(); } catch (err) { message = (err as Error).message; }
    expect(message).toMatch(/No durable store/);
    expect(message).not.toContain('aa'.repeat(32));
  });

  /**
   * lib/db.ts has no in-memory fallback at all (work-plan step 3: Redis →
   * Postgres), so SUVEREN_ALLOW_EPHEMERAL must not silence this one either.
   */
  it('SUVEREN_ALLOW_EPHEMERAL=1 does not bypass the store check', async () => {
    baseProdEnv();
    vi.stubEnv('SUVEREN_DB_URL', '');
    vi.stubEnv('SUVEREN_ALLOW_EPHEMERAL', '1');
    const { validateConfig } = await import('../lib/config');
    expect(() => validateConfig()).toThrow(/No durable store/);
  });

  /**
   * users.ts's SEED_USERS seeds a PUBLIC, hardcoded admin credential
   * ("local-admin" / "local-dev-key") into whatever database SUVEREN_DB_URL
   * points at — fine for hap-e2e's throwaway per-suite databases, a real
   * liability for a customer's persistent one. Self-hosted is a customer's
   * own environment, so this combination refuses outright rather than
   * merely warning.
   */
  it('refuses to start with SUVEREN_SEED_DEV_USERS=1 under SUVEREN_EDITION=self-hosted', async () => {
    baseProdEnv();
    vi.stubEnv('SUVEREN_EDITION', 'self-hosted');
    vi.stubEnv('SUVEREN_SEED_DEV_USERS', '1');
    const { validateConfig } = await import('../lib/config');
    expect(() => validateConfig()).toThrow(/SUVEREN_SEED_DEV_USERS=1 is not allowed/);
  });

  it('master (no SUVEREN_EDITION) is unaffected by SUVEREN_SEED_DEV_USERS — master never sets it', async () => {
    baseProdEnv();
    vi.stubEnv('SUVEREN_SEED_DEV_USERS', '1');
    const { validateConfig } = await import('../lib/config');
    expect(() => validateConfig()).not.toThrow();
  });

  it('does not run outside production (dev keeps its own fail-open defaults)', async () => {
    baseProdEnv();
    vi.stubEnv('NODE_ENV', 'test');
    vi.stubEnv('SP_PRIVATE_KEY', '');
    vi.stubEnv('SUVEREN_DB_URL', '');
    const { validateConfig } = await import('../lib/config');
    expect(() => validateConfig()).not.toThrow();
  });

  it('does not run during a production build (NEXT_PHASE guard)', async () => {
    baseProdEnv();
    vi.stubEnv('NEXT_PHASE', 'phase-production-build');
    vi.stubEnv('SP_PRIVATE_KEY', '');
    const { validateConfig } = await import('../lib/config');
    expect(() => validateConfig()).not.toThrow();
  });
});

describe('config.ts — edition-derived defaults', () => {
  beforeEach(() => {
    vi.resetModules();
  });
  afterEach(() => {
    vi.unstubAllEnvs();
  });

  it('master: byte-identical issuer/verifier/registration defaults to before this change', async () => {
    vi.stubEnv('SUVEREN_EDITION', '');
    vi.stubEnv('SUVEREN_ISSUER_NAME', '');
    vi.stubEnv('SUVEREN_AS_VERIFIER', '');
    vi.stubEnv('ALLOW_REGISTRATION', '');
    const config = await import('../lib/config');
    expect(config.EDITION).toBe('master');
    expect(config.ISSUER_NAME).toBe('suveren.ai');
    expect(config.VERIFIER_DID).toBe('did:web:suveren.ai');
    expect(config.ALLOW_REGISTRATION).toBe(true);
  });

  it('self-hosted: registration is off even if ALLOW_REGISTRATION=true is set', async () => {
    vi.stubEnv('SUVEREN_EDITION', 'self-hosted');
    vi.stubEnv('ALLOW_REGISTRATION', 'true');
    const config = await import('../lib/config');
    expect(config.isSelfHosted).toBe(true);
    expect(config.ALLOW_REGISTRATION).toBe(false);
  });

  it('self-hosted: default verifier DID derives from SITE_URL, not suveren.ai', async () => {
    vi.stubEnv('SUVEREN_EDITION', 'self-hosted');
    vi.stubEnv('SUVEREN_AS_VERIFIER', '');
    vi.stubEnv('SUVEREN_PUBLIC_URL', 'https://as.customer.example');
    const config = await import('../lib/config');
    expect(config.VERIFIER_DID).toBe('did:web:as.customer.example');
  });
});
