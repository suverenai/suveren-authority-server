/**
 * Golden signature — proves the Signer/SUVEREN_SIGNING_KEY_FILE refactor
 * (doc/self-hosted-as.md §5) did not change what signPayload produces for a
 * given key. The expected signature below was computed from the *pre-refactor*
 * keys.ts (git history: this file's introducing commit has the exact script
 * and its output in the commit message) — a fixed 32-byte hex seed, its
 * derived public key, and a fixed payload, signed with Node's Ed25519 +
 * hap-core's `canonicalize`. If this ever fails, either the canonicalization
 * changed or the private-key reconstruction changed — both should be
 * deliberate, version-bumping events, never a silent side effect of a
 * refactor.
 *
 * v0.7 wire switch (deliberate): the RAW signature bytes are unchanged —
 * same seed, same payload, same Ed25519 math — but the wire encoding moved
 * from standard base64 to base64url (protocol.md → *Mandate Payload* rule
 * 3), so the expected string below is the same signature re-encoded, not a
 * new one. `EXPECTED_SIGNATURE_B64URL` = the old `EXPECTED_SIGNATURE_B64`
 * with `+`→`-`, `/`→`_`, padding stripped.
 */
import { describe, it, expect, beforeEach, afterEach, vi } from 'vitest';

const KEYPAIR_CACHE = Symbol.for('suveren-as-keypair');

function clearKeypairCache() {
  delete (globalThis as Record<symbol, unknown>)[KEYPAIR_CACHE];
}

const SEED_HEX = '11'.repeat(32);
const EXPECTED_PUBLIC_HEX = 'd04ab232742bb4ab3a1368bd4615e4e6d0224ab71a016baf8520a332c9778737';
const PAYLOAD = { action: 'test.golden', timestamp: 1700000000, nested: { b: 2, a: 1 } };
const EXPECTED_SIGNATURE_B64URL =
  'K7C7l8Tcf00tZD-H-G_65G5LH0fHzIzPIquzuqeX8z-6Ze1AzSfOs4oNEiFmDLFsv4qauJ1xWOp8XrGh-YAgDA';

describe('keys.ts — byte-identical signatures across the Signer refactor', () => {
  beforeEach(() => {
    vi.resetModules();
    clearKeypairCache();
  });
  afterEach(() => {
    vi.unstubAllEnvs();
    clearKeypairCache();
  });

  it('derives the same public key from the fixed seed via SP_PRIVATE_KEY', async () => {
    vi.stubEnv('SP_PRIVATE_KEY', SEED_HEX);
    vi.stubEnv('SP_PUBLIC_KEY', '');
    const { getPublicKeyHex } = await import('../lib/keys');
    expect(await getPublicKeyHex()).toBe(EXPECTED_PUBLIC_HEX);
  });

  it('produces the exact pre-refactor signature for a fixed payload', async () => {
    vi.stubEnv('SP_PRIVATE_KEY', SEED_HEX);
    vi.stubEnv('SP_PUBLIC_KEY', '');
    const { signPayload } = await import('../lib/keys');
    expect(await signPayload(PAYLOAD)).toBe(EXPECTED_SIGNATURE_B64URL);
  });

  it('the Signer wrapper produces the identical signature and public key', async () => {
    vi.stubEnv('SP_PRIVATE_KEY', SEED_HEX);
    vi.stubEnv('SP_PUBLIC_KEY', '');
    const { getSigner } = await import('../lib/keys');
    const signer = getSigner();
    expect(await signer.publicKeyHex()).toBe(EXPECTED_PUBLIC_HEX);
    expect(await signer.sign(PAYLOAD)).toBe(EXPECTED_SIGNATURE_B64URL);
  });

  it('accepts a matching SP_PUBLIC_KEY cross-check', async () => {
    vi.stubEnv('SP_PRIVATE_KEY', SEED_HEX);
    vi.stubEnv('SP_PUBLIC_KEY', EXPECTED_PUBLIC_HEX);
    const { getPublicKeyHex } = await import('../lib/keys');
    expect(await getPublicKeyHex()).toBe(EXPECTED_PUBLIC_HEX);
  });

  it('refuses to start when SP_PUBLIC_KEY does not match the derived key', async () => {
    vi.stubEnv('SP_PRIVATE_KEY', SEED_HEX);
    vi.stubEnv('SP_PUBLIC_KEY', 'bb'.repeat(32));
    const { getKeyPair } = await import('../lib/keys');
    await expect(getKeyPair()).rejects.toThrow(/does not match/i);
  });

  it('loads the same key from SUVEREN_SIGNING_KEY_FILE (hex seed file)', async () => {
    const { writeFileSync, mkdtempSync } = await import('fs');
    const { tmpdir } = await import('os');
    const { join } = await import('path');
    const dir = mkdtempSync(join(tmpdir(), 'suveren-key-'));
    const file = join(dir, 'signing-key');
    writeFileSync(file, SEED_HEX, 'utf8');

    vi.stubEnv('SP_PRIVATE_KEY', '');
    vi.stubEnv('SP_PUBLIC_KEY', '');
    vi.stubEnv('SUVEREN_SIGNING_KEY_FILE', file);
    const { getPublicKeyHex, signPayload } = await import('../lib/keys');
    expect(await getPublicKeyHex()).toBe(EXPECTED_PUBLIC_HEX);
    expect(await signPayload(PAYLOAD)).toBe(EXPECTED_SIGNATURE_B64URL);
  });

  it('refuses to start when the key file is neither a hex seed nor a PEM', async () => {
    const { writeFileSync, mkdtempSync } = await import('fs');
    const { tmpdir } = await import('os');
    const { join } = await import('path');
    const dir = mkdtempSync(join(tmpdir(), 'suveren-key-'));
    const file = join(dir, 'signing-key');
    writeFileSync(file, 'not a key', 'utf8');

    vi.stubEnv('SP_PRIVATE_KEY', '');
    vi.stubEnv('SP_PUBLIC_KEY', '');
    vi.stubEnv('SUVEREN_SIGNING_KEY_FILE', file);
    const { getKeyPair } = await import('../lib/keys');
    await expect(getKeyPair()).rejects.toThrow(/neither a 64-character hex seed nor a PKCS#8 PEM/);
  });
});
