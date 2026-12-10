/**
 * Authority Hardening — H3: fail closed in production.
 *
 * The AS must refuse to operate when its signing key is absent in
 * production, instead of silently degrading to an ephemeral key. There is
 * no override in production: SUVEREN_ALLOW_EPHEMERAL=1 does not change it.
 * Dev and unit tests (NODE_ENV not "production") still get an ephemeral key.
 * (The equivalent guard for the durable STORE now lives in
 * lib/db.ts: SUVEREN_DB_URL is required unconditionally — there is no
 * in-memory fallback to fail closed against, so there is nothing to test
 * here anymore. See docs/data-model.md.)
 *
 * keys.ts reads NODE_ENV/NEXT_PHASE inside getKeyPair and caches the
 * keypair on globalThis, so we clear that cache per case.
 */
import { describe, it, expect, beforeEach, afterEach, vi } from 'vitest';

const KEYPAIR_CACHE = Symbol.for('suveren-as-keypair');

function clearKeypairCache() {
  delete (globalThis as Record<symbol, unknown>)[KEYPAIR_CACHE];
}

describe('H3 — keys.ts fails closed in production', () => {
  beforeEach(() => {
    clearKeypairCache();
  });
  afterEach(() => {
    vi.unstubAllEnvs();
    clearKeypairCache();
  });

  it('throws in production when the signing key env is absent', async () => {
    vi.stubEnv('NODE_ENV', 'production');
    vi.stubEnv('VERCEL_ENV', '');
    vi.stubEnv('NEXT_PHASE', '');
    vi.stubEnv('SP_PRIVATE_KEY', '');
    vi.stubEnv('SP_PUBLIC_KEY', '');
    vi.stubEnv('SUVEREN_ALLOW_EPHEMERAL', '');
    const { getKeyPair } = await import('../lib/keys');
    await expect(getKeyPair()).rejects.toThrow(/No signing key: set SP_PRIVATE_KEY or SUVEREN_SIGNING_KEY_FILE/);
  });

  it('still throws in production when SUVEREN_ALLOW_EPHEMERAL=1 is set, and says the flag is not accepted', async () => {
    vi.stubEnv('NODE_ENV', 'production');
    vi.stubEnv('VERCEL_ENV', '');
    vi.stubEnv('NEXT_PHASE', '');
    vi.stubEnv('SP_PRIVATE_KEY', '');
    vi.stubEnv('SP_PUBLIC_KEY', '');
    vi.stubEnv('SUVEREN_SIGNING_KEY_FILE', '');
    vi.stubEnv('SUVEREN_ALLOW_EPHEMERAL', '1');
    const { getKeyPair } = await import('../lib/keys');
    await expect(getKeyPair()).rejects.toThrow(/SUVEREN_ALLOW_EPHEMERAL is set but is not accepted in production/);
  });

  it('generates an ephemeral key outside production (dev, unit tests), flag or not', async () => {
    for (const flag of ['', '1']) {
      clearKeypairCache();
      vi.stubEnv('NODE_ENV', 'development');
      vi.stubEnv('SP_PRIVATE_KEY', '');
      vi.stubEnv('SP_PUBLIC_KEY', '');
      vi.stubEnv('SUVEREN_SIGNING_KEY_FILE', '');
      vi.stubEnv('SUVEREN_ALLOW_EPHEMERAL', flag);
      const { getKeyPair } = await import('../lib/keys');
      const kp = await getKeyPair();
      expect(kp.publicKeyHex).toMatch(/^[a-f0-9]{64}$/);
    }
  });

  it('generates an ephemeral key during `next build` (no request is served)', async () => {
    vi.stubEnv('NODE_ENV', 'production');
    vi.stubEnv('NEXT_PHASE', 'phase-production-build');
    vi.stubEnv('SP_PRIVATE_KEY', '');
    vi.stubEnv('SP_PUBLIC_KEY', '');
    vi.stubEnv('SUVEREN_SIGNING_KEY_FILE', '');
    vi.stubEnv('SUVEREN_ALLOW_EPHEMERAL', '');
    const { getKeyPair } = await import('../lib/keys');
    const kp = await getKeyPair();
    expect(kp.publicKeyHex).toMatch(/^[a-f0-9]{64}$/);
  });

  it('uses the provided keypair when SP_PRIVATE_KEY/SP_PUBLIC_KEY are set', async () => {
    vi.stubEnv('NODE_ENV', 'production');
    // SP_PUBLIC_KEY must be the key actually derived from SP_PRIVATE_KEY —
    // keys.ts now refuses to start on a mismatch (see keys-signature-golden.test.ts).
    vi.stubEnv('SP_PRIVATE_KEY', 'aa'.repeat(32));
    vi.stubEnv('SP_PUBLIC_KEY', 'e734ea6c2b6257de72355e472aa05a4c487e6b463c029ed306df2f01b5636b58');
    const { getKeyPair } = await import('../lib/keys');
    const kp = await getKeyPair();
    expect(kp.publicKeyHex).toBe('e734ea6c2b6257de72355e472aa05a4c487e6b463c029ed306df2f01b5636b58');
  });
});
