/**
 * config.ts — validateConfig() refusal cases matter more than the happy path
 * a self-hosted operator who forgets a setting
 * should get one clear list at boot, not a working server that silently
 * misbehaves on the first real request.
 */
import { describe, it, expect, beforeEach, afterEach, vi } from 'vitest';

function baseProdEnv() {
  vi.stubEnv('NODE_ENV', 'production');
  vi.stubEnv('NEXT_PHASE', '');
  vi.stubEnv('SUVEREN_ALLOW_EPHEMERAL', '');
  vi.stubEnv('SUVEREN_EDITION', '');
  // A complete one-company server (the default mode); tests change one thing at a time.
  vi.stubEnv('SUVEREN_MULTI_COMPANY', '');
  vi.stubEnv('SUVEREN_SEARCH_INDEXING', '');
  vi.stubEnv('SUVEREN_PRODUCT_SITE', '');
  vi.stubEnv('SUVEREN_PUBLIC_URL', 'https://as.example.com');
  vi.stubEnv('NEXT_PUBLIC_SITE_URL', '');
  vi.stubEnv('VERCEL_ENV', '');
  vi.stubEnv('VERCEL_URL', '');
  vi.stubEnv('SUVEREN_ISSUER_NAME', 'Example GmbH');
  vi.stubEnv('SUVEREN_TRUSTED_PROXY', 'none');
  vi.stubEnv('SUVEREN_PROFILE_SOURCE', '');
  vi.stubEnv('HAP_PROFILE_SOURCES', '');
  vi.stubEnv('SUVEREN_VAPID_PRIVATE_KEY', '');
  vi.stubEnv('SUVEREN_VAPID_PRIVATE_KEY_FILE', '');
  vi.stubEnv('SUVEREN_VAPID_SUBJECT', '');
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
    expect(() => validateConfig()).toThrow(/SUVEREN_EDITION \(deprecated\) must be/);
  });

  it.each(['SUVEREN_MULTI_COMPANY', 'SUVEREN_SEARCH_INDEXING', 'SUVEREN_PRODUCT_SITE'])('refuses %s other than on/off, in production and outside it', async (name) => {
    for (const env of ['production', 'development']) {
      vi.resetModules();
      baseProdEnv();
      vi.stubEnv('NODE_ENV', env);
      vi.stubEnv(name, 'yes');
      const { validateConfig } = await import('../lib/config');
      expect(() => validateConfig()).toThrow(new RegExp(`${name} must be "on" or "off" \\(got "yes"\\)`));
    }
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
   * lib/db.ts has no in-memory fallback at all (the store moved from Redis
   * to Postgres), so SUVEREN_ALLOW_EPHEMERAL must not silence this one either.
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
  it('refuses to start with SUVEREN_SEED_DEV_USERS=1 on a one-company server (the default)', async () => {
    baseProdEnv();
    vi.stubEnv('SUVEREN_SEED_DEV_USERS', '1');
    const { validateConfig } = await import('../lib/config');
    expect(() => validateConfig()).toThrow(/SUVEREN_SEED_DEV_USERS=1 is not allowed/);
  });

  it('refuses SUVEREN_SEED_DEV_USERS=1 under the deprecated SUVEREN_EDITION=self-hosted too', async () => {
    baseProdEnv();
    vi.stubEnv('SUVEREN_EDITION', 'self-hosted');
    vi.stubEnv('SUVEREN_SEED_DEV_USERS', '1');
    const { validateConfig } = await import('../lib/config');
    expect(() => validateConfig()).toThrow(/SUVEREN_SEED_DEV_USERS=1 is not allowed/);
  });

  it('refuses the test switches on the hosted production deployment (VERCEL_ENV=production)', async () => {
    for (const [name, value] of [['SUVEREN_TEST_DIRECT_REGISTER', 'true'], ['SUVEREN_SEED_DEV_USERS', '1']]) {
      vi.resetModules();
      baseProdEnv();
      vi.stubEnv('SUVEREN_MULTI_COMPANY', 'on');
      vi.stubEnv('VERCEL_ENV', 'production');
      vi.stubEnv(name, value);
      const { validateConfig } = await import('../lib/config');
      expect(() => validateConfig()).toThrow(new RegExp(`${name} is set on the hosted production deployment`));
    }
  });

  it('accepts the test switches on a Vercel preview and on a server that is not Vercel (CI, e2e)', async () => {
    for (const env of ['preview', '']) {
      vi.resetModules();
      baseProdEnv();
      vi.stubEnv('SUVEREN_MULTI_COMPANY', 'on');
      vi.stubEnv('VERCEL_ENV', env);
      vi.stubEnv('SUVEREN_TEST_DIRECT_REGISTER', 'true');
      vi.stubEnv('SUVEREN_SEED_DEV_USERS', '1');
      const { validateConfig } = await import('../lib/config');
      expect(() => validateConfig()).not.toThrow();
    }
  });

  it('several companies (SUVEREN_MULTI_COMPANY=on) accept SUVEREN_SEED_DEV_USERS — the test suites run that way', async () => {
    baseProdEnv();
    vi.stubEnv('SUVEREN_MULTI_COMPANY', 'on');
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

describe('config.ts — what the settings give', () => {
  beforeEach(() => {
    vi.resetModules();
  });
  afterEach(() => {
    vi.unstubAllEnvs();
  });

  function clearSettings() {
    for (const k of ['SUVEREN_EDITION', 'SUVEREN_MULTI_COMPANY', 'SUVEREN_ISSUER_NAME', 'SUVEREN_AS_VERIFIER', 'ALLOW_REGISTRATION',
      'SUVEREN_PUBLIC_URL', 'NEXT_PUBLIC_SITE_URL', 'VERCEL_ENV', 'VERCEL_URL', 'SUVEREN_SEARCH_INDEXING', 'SUVEREN_PRODUCT_SITE']) vi.stubEnv(k, '');
  }

  it('nothing set: one company, no registration, no indexing, not the product site', async () => {
    clearSettings();
    vi.stubEnv('ALLOW_REGISTRATION', 'true');
    const config = await import('../lib/config');
    expect(config.isOneCompany).toBe(true);
    expect(config.isMultiCompany).toBe(false);
    expect(config.ALLOW_REGISTRATION).toBe(false);
    expect(config.searchIndexing).toBe(false);
    expect(config.isProductSite).toBe(false);
    expect(config.SUPPORT_WHO).toBe('your administrator');
  });

  it('SUVEREN_MULTI_COMPANY=on: several companies, registration on unless ALLOW_REGISTRATION=false; nothing else changes', async () => {
    clearSettings();
    vi.stubEnv('SUVEREN_MULTI_COMPANY', 'on');
    vi.stubEnv('SUVEREN_PUBLIC_URL', 'https://as.example.com');
    let config = await import('../lib/config');
    expect(config.isMultiCompany).toBe(true);
    expect(config.ALLOW_REGISTRATION).toBe(true);
    expect(config.SUPPORT_WHO).toBe('Suveren support');
    expect(config.searchIndexing).toBe(false);
    expect(config.isProductSite).toBe(false);
    expect(config.ISSUER_NAME).toBe('as.example.com');
    expect(config.VERIFIER_DID).toBe('did:web:as.example.com');
    vi.resetModules();
    vi.stubEnv('ALLOW_REGISTRATION', 'false');
    config = await import('../lib/config');
    expect(config.ALLOW_REGISTRATION).toBe(false);
  });

  it('the settings are independent: one company with SUVEREN_PRODUCT_SITE=on and SUVEREN_SEARCH_INDEXING=on', async () => {
    clearSettings();
    vi.stubEnv('SUVEREN_PRODUCT_SITE', 'on');
    vi.stubEnv('SUVEREN_SEARCH_INDEXING', 'on');
    const config = await import('../lib/config');
    expect(config.isOneCompany).toBe(true);
    expect(config.ALLOW_REGISTRATION).toBe(false);
    expect(config.isProductSite).toBe(true);
    expect(config.searchIndexing).toBe(true);
  });

  it('SUVEREN_MULTI_COMPANY=off wins over the deprecated SUVEREN_EDITION=master', async () => {
    clearSettings();
    vi.stubEnv('SUVEREN_EDITION', 'master');
    vi.stubEnv('SUVEREN_MULTI_COMPANY', 'off');
    const config = await import('../lib/config');
    expect(config.isMultiCompany).toBe(false);
    // The other hosted values of the alias stay.
    expect(config.ISSUER_NAME).toBe('suveren.ai');
  });

  it('deprecated SUVEREN_EDITION=master: byte-identical issuer/verifier/registration/address to before the settings', async () => {
    clearSettings();
    vi.stubEnv('SUVEREN_EDITION', 'master');
    const config = await import('../lib/config');
    expect(config.isMultiCompany).toBe(true);
    expect(config.ISSUER_NAME).toBe('suveren.ai');
    expect(config.VERIFIER_DID).toBe('did:web:suveren.ai');
    expect(config.ALLOW_REGISTRATION).toBe(true);
    expect(config.SITE_URL).toBe('https://www.suveren.ai');
    expect(config.searchIndexing).toBe(true);
    expect(config.isProductSite).toBe(true);
  });

  it('the suveren.ai production settings by name give the same values as the deprecated alias', async () => {
    clearSettings();
    vi.stubEnv('SUVEREN_MULTI_COMPANY', 'on');
    vi.stubEnv('SUVEREN_ISSUER_NAME', 'suveren.ai');
    vi.stubEnv('SUVEREN_AS_VERIFIER', 'did:web:suveren.ai');
    vi.stubEnv('NEXT_PUBLIC_SITE_URL', 'https://www.suveren.ai');
    vi.stubEnv('SUVEREN_SEARCH_INDEXING', 'on');
    vi.stubEnv('SUVEREN_PRODUCT_SITE', 'on');
    const byName = await import('../lib/config');
    const got = [byName.isMultiCompany, byName.ISSUER_NAME, byName.VERIFIER_DID, byName.ALLOW_REGISTRATION, byName.SITE_URL, byName.searchIndexing, byName.isProductSite, byName.SUPPORT_WHO];
    vi.resetModules();
    clearSettings();
    vi.stubEnv('SUVEREN_EDITION', 'master');
    const alias = await import('../lib/config');
    expect(got).toEqual([alias.isMultiCompany, alias.ISSUER_NAME, alias.VERIFIER_DID, alias.ALLOW_REGISTRATION, alias.SITE_URL, alias.searchIndexing, alias.isProductSite, alias.SUPPORT_WHO]);
  });

  it('deprecated SUVEREN_EDITION=self-hosted: the one-company default', async () => {
    clearSettings();
    vi.stubEnv('SUVEREN_EDITION', 'self-hosted');
    vi.stubEnv('ALLOW_REGISTRATION', 'true');
    const config = await import('../lib/config');
    expect(config.isOneCompany).toBe(true);
    expect(config.ALLOW_REGISTRATION).toBe(false);
  });

  it('default verifier DID derives from the address, not suveren.ai', async () => {
    clearSettings();
    vi.stubEnv('SUVEREN_PUBLIC_URL', 'https://as.customer.example');
    const config = await import('../lib/config');
    expect(config.VERIFIER_DID).toBe('did:web:as.customer.example');
  });

  it('logs the deprecated SUVEREN_EDITION once', async () => {
    clearSettings();
    vi.stubEnv('SUVEREN_EDITION', 'master');
    const warn = vi.spyOn(console, 'warn').mockImplementation(() => {});
    const { validateConfig, _resetValidatedForTests } = await import('../lib/config');
    validateConfig();
    _resetValidatedForTests();
    validateConfig();
    expect(warn.mock.calls.filter((c) => String(c[0]).includes('SUVEREN_EDITION is deprecated'))).toHaveLength(1);
    warn.mockRestore();
  });
});

describe('config.ts — the server settings every production server needs, in both modes', () => {
  beforeEach(() => {
    vi.resetModules();
  });
  afterEach(() => {
    vi.unstubAllEnvs();
  });

  for (const multi of ['', 'on']) {
    const mode = multi ? 'several companies' : 'one company';
    it(`${mode}: no address, issuer or proxy setting is refused, one message each`, async () => {
      baseProdEnv();
      vi.stubEnv('SUVEREN_MULTI_COMPANY', multi);
      vi.stubEnv('SUVEREN_SEED_DEV_USERS', '');
      vi.stubEnv('SUVEREN_PUBLIC_URL', '');
      vi.stubEnv('SUVEREN_ISSUER_NAME', '');
      vi.stubEnv('SUVEREN_TRUSTED_PROXY', '');
      const { validateConfig } = await import('../lib/config');
      let message = '';
      try { validateConfig(); } catch (err) { message = (err as Error).message; }
      expect(message).toMatch(/Set SUVEREN_PUBLIC_URL/);
      expect(message).toMatch(/Set SUVEREN_ISSUER_NAME/);
      expect(message).toMatch(/Set SUVEREN_TRUSTED_PROXY/);
    });

    it(`${mode}: an address fixed at build (NEXT_PUBLIC_SITE_URL) and SUVEREN_TRUSTED_PROXY=vercel start`, async () => {
      baseProdEnv();
      vi.stubEnv('SUVEREN_MULTI_COMPANY', multi);
      vi.stubEnv('SUVEREN_PUBLIC_URL', '');
      vi.stubEnv('NEXT_PUBLIC_SITE_URL', 'https://www.example.com');
      vi.stubEnv('SUVEREN_TRUSTED_PROXY', 'vercel');
      const { validateConfig } = await import('../lib/config');
      expect(() => validateConfig()).not.toThrow();
    });

    it(`${mode}: a Vercel preview's own address counts as the address`, async () => {
      baseProdEnv();
      vi.stubEnv('SUVEREN_MULTI_COMPANY', multi);
      vi.stubEnv('SUVEREN_PUBLIC_URL', '');
      vi.stubEnv('VERCEL_ENV', 'preview');
      vi.stubEnv('VERCEL_URL', 'hap-sp-git-x.vercel.app');
      const { validateConfig } = await import('../lib/config');
      expect(() => validateConfig()).not.toThrow();
      const { SITE_URL } = await import('../shared/config');
      expect(SITE_URL).toBe('https://hap-sp-git-x.vercel.app');
    });

    it(`${mode}: SUVEREN_PROFILE_SOURCE=remote without HAP_PROFILE_SOURCES is refused (no GitHub default)`, async () => {
      baseProdEnv();
      vi.stubEnv('SUVEREN_MULTI_COMPANY', multi);
      vi.stubEnv('SUVEREN_PROFILE_SOURCE', 'remote');
      const { validateConfig } = await import('../lib/config');
      expect(() => validateConfig()).toThrow(/SUVEREN_PROFILE_SOURCE=remote needs HAP_PROFILE_SOURCES/);
    });

    it(`${mode}: a VAPID key needs SUVEREN_VAPID_SUBJECT; https://suveren.ai is accepted like any https address`, async () => {
      baseProdEnv();
      vi.stubEnv('SUVEREN_MULTI_COMPANY', multi);
      vi.stubEnv('SUVEREN_VAPID_PRIVATE_KEY', 'x');
      let mod = await import('../lib/config');
      expect(() => mod.validateConfig()).toThrow(/A VAPID key is configured, so set SUVEREN_VAPID_SUBJECT/);
      vi.resetModules();
      vi.stubEnv('SUVEREN_VAPID_SUBJECT', 'https://suveren.ai');
      mod = await import('../lib/config');
      expect(() => mod.validateConfig()).not.toThrow();
    });

    it(`${mode}: EMAIL_TRANSPORT=brevo needs BREVO_SENDER_EMAIL`, async () => {
      baseProdEnv();
      vi.stubEnv('SUVEREN_MULTI_COMPANY', multi);
      vi.stubEnv('EMAIL_TRANSPORT', 'brevo');
      vi.stubEnv('BREVO_API_KEY', 'k');
      vi.stubEnv('BREVO_SENDER_EMAIL', '');
      const { validateConfig } = await import('../lib/config');
      expect(() => validateConfig()).toThrow(/EMAIL_TRANSPORT=brevo needs BREVO_SENDER_EMAIL/);
    });

    it(`${mode}: SP_PRIVATE_KEY and SUVEREN_SIGNING_KEY_FILE together are refused`, async () => {
      baseProdEnv();
      vi.stubEnv('SUVEREN_MULTI_COMPANY', multi);
      vi.stubEnv('SUVEREN_SIGNING_KEY_FILE', '/nonexistent');
      const { validateConfig } = await import('../lib/config');
      expect(() => validateConfig()).toThrow(/Set only one of SP_PRIVATE_KEY and SUVEREN_SIGNING_KEY_FILE/);
    });
  }
});
