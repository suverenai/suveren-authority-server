/**
 * Authority Hardening — H3: fail closed in production.
 *
 * The AS must refuse to operate when its signing key is absent in
 * production, instead of silently degrading to an ephemeral key. A dev/CI
 * escape hatch (SUVEREN_ALLOW_EPHEMERAL=1) preserves the local + test
 * workflow. (The equivalent guard for the durable STORE now lives in
 * lib/db.ts: SUVEREN_DB_URL is required unconditionally — there is no
 * in-memory fallback to fail closed against, so there is nothing to test
 * here anymore. See docs/data-model.md.)
 *
 * keys.ts reads the prod/escape flags inside getKeyPair and caches the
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
    await expect(getKeyPair()).rejects.toThrow(/ephemeral key/i);
  });

  it('generates an ephemeral key (no throw) with the escape hatch', async () => {
    vi.stubEnv('NODE_ENV', 'production');
    vi.stubEnv('SP_PRIVATE_KEY', '');
    vi.stubEnv('SP_PUBLIC_KEY', '');
    vi.stubEnv('SUVEREN_ALLOW_EPHEMERAL', '1');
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
