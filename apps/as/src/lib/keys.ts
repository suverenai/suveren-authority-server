/**
 * SP Key Management — Ed25519 keypair for signing attestations.
 *
 * Uses Node.js built-in crypto (Ed25519 support since Node 16).
 * GlobalThis caching so the keypair persists across hot reloads.
 *
 * Self-host (doc/self-hosted-as.md §5): the private key can come from
 * `SP_PRIVATE_KEY` (a hex seed, unchanged) or from a file named by
 * `SUVEREN_SIGNING_KEY_FILE` (a secret-store mount, a Docker secret, or a
 * root-only file), holding either the same hex seed or a PKCS#8 PEM. Either
 * way, the public key is always *derived* from the private key — `SP_PUBLIC_KEY`
 * is still accepted, but only as a cross-check: the server refuses to start
 * if it does not match what the private key actually produces, rather than
 * silently signing under one identity and answering pubkey lookups with
 * another.
 *
 * `Signer` is the seam a future cloud-KMS/HSM implementation plugs into
 * (self-hosted-as.md §5, Level B/C) — `KeyFileSigner` is Level A (today).
 */

import { generateKeyPairSync, createPrivateKey, createPublicKey, sign, verify } from 'crypto';
import { readFileSync } from 'fs';
import { canonicalize, toBase64Url, fromBase64Url, encodeDidKey } from '@humanagencyp/hap-core';

const globalKey = Symbol.for('suveren-as-keypair');

interface KeyPairObj {
  privateKeyHex: string;
  publicKeyHex: string;
}

const ED25519_PKCS8_PREFIX = '302e020100300506032b657004220420';
const ED25519_SPKI_PREFIX = '302a300506032b6570032100';
const HEX_SEED_RE = /^[0-9a-fA-F]{64}$/;

function privateKeyObjectFromSeedHex(seedHex: string) {
  return createPrivateKey({
    key: Buffer.concat([
      Buffer.from(ED25519_PKCS8_PREFIX, 'hex'),
      Buffer.from(seedHex, 'hex'),
    ]),
    format: 'der',
    type: 'pkcs8',
  });
}

function publicKeyObjectFromHex(publicKeyHex: string) {
  return createPublicKey({
    key: Buffer.concat([
      Buffer.from(ED25519_SPKI_PREFIX, 'hex'),
      Buffer.from(publicKeyHex, 'hex'),
    ]),
    format: 'der',
    type: 'spki',
  });
}

/** Derive {privateKeyHex, publicKeyHex} from a 32-byte hex seed. */
function deriveFromSeedHex(seedHex: string): KeyPairObj {
  const privateKey = privateKeyObjectFromSeedHex(seedHex);
  const publicKey = createPublicKey(privateKey);
  const pubRaw = publicKey.export({ type: 'spki', format: 'der' });
  return {
    privateKeyHex: seedHex.toLowerCase(),
    publicKeyHex: Buffer.from(pubRaw).subarray(-32).toString('hex'),
  };
}

/**
 * Read `SUVEREN_SIGNING_KEY_FILE` and derive a keypair from its contents —
 * a bare 64-hex-char seed, or a PKCS#8 PEM private key. Throws with a clear
 * message on anything else (never falls through to an ephemeral key: a
 * misread file is an install problem, not a reason to start unsigned).
 */
function loadFromKeyFile(path: string): KeyPairObj {
  let raw: string;
  try {
    raw = readFileSync(path, 'utf8').trim();
  } catch (err) {
    throw new Error(`[AS] Could not read SUVEREN_SIGNING_KEY_FILE (${path}): ${(err as Error).message}`);
  }
  if (HEX_SEED_RE.test(raw)) {
    return deriveFromSeedHex(raw);
  }
  if (raw.includes('BEGIN PRIVATE KEY')) {
    let privateKey;
    try {
      privateKey = createPrivateKey({ key: raw, format: 'pem', type: 'pkcs8' });
    } catch (err) {
      throw new Error(`[AS] SUVEREN_SIGNING_KEY_FILE (${path}) is not a valid PKCS#8 PEM: ${(err as Error).message}`);
    }
    const privRaw = privateKey.export({ type: 'pkcs8', format: 'der' });
    const publicKey = createPublicKey(privateKey);
    const pubRaw = publicKey.export({ type: 'spki', format: 'der' });
    return {
      // Raw Ed25519 seed is the last 32 bytes of PKCS8 DER — normalizing to
      // the same hex-seed representation the rest of this module uses keeps
      // signPayload/verifyPayload's reconstruction path identical either way.
      privateKeyHex: Buffer.from(privRaw).subarray(-32).toString('hex'),
      publicKeyHex: Buffer.from(pubRaw).subarray(-32).toString('hex'),
    };
  }
  throw new Error(
    `[AS] SUVEREN_SIGNING_KEY_FILE (${path}) is neither a 64-character hex seed nor a PKCS#8 PEM private key.`
  );
}

export async function getKeyPair(): Promise<KeyPairObj> {
  const cached = (globalThis as Record<symbol, KeyPairObj | undefined>)[globalKey];
  if (cached) return cached;

  let keyPair: KeyPairObj;
  const envPrivate = process.env.SP_PRIVATE_KEY;
  const envPublic = process.env.SP_PUBLIC_KEY;
  const keyFile = process.env.SUVEREN_SIGNING_KEY_FILE;

  if (envPrivate && keyFile && process.env.SUVEREN_EDITION === 'self-hosted') {
    throw new Error('[AS] Both SP_PRIVATE_KEY and SUVEREN_SIGNING_KEY_FILE are set. A self-hosted install must set only one, so it is clear which key signs.');
  }

  if (envPrivate || keyFile) {
    keyPair = envPrivate
      ? deriveFromSeedHex(envPrivate)
      : loadFromKeyFile(keyFile as string);

    // SP_PUBLIC_KEY is accepted as a cross-check, never as the source of
    // truth — the public key is always derived from the private key above.
    // A mismatch means the two env vars disagree about identity: refuse to
    // start rather than sign under one key and publish another.
    if (envPublic && envPublic.toLowerCase() !== keyPair.publicKeyHex.toLowerCase()) {
      throw new Error(
        '[AS] SP_PUBLIC_KEY does not match the public key derived from the private key ' +
        '(SP_PRIVATE_KEY / SUVEREN_SIGNING_KEY_FILE). Refusing to start with a signing ' +
        'identity that disagrees with its own advertised public key.'
      );
    }
  } else {
    // Fail closed in production: an ephemeral key makes every previously issued
    // attestation unverifiable and signs new ones with a throwaway key nobody
    // can anchor trust to. Allowed only with an explicit dev/test override.
    const allowEphemeral = process.env.SUVEREN_ALLOW_EPHEMERAL === '1';
    const isProd = process.env.NODE_ENV === 'production';
    const isBuild = process.env.NEXT_PHASE === 'phase-production-build';
    if (isProd && !isBuild && !allowEphemeral) {
      throw new Error(
        '[AS] No SP_PRIVATE_KEY/SUVEREN_SIGNING_KEY_FILE in production. Refusing to sign with ' +
        'an ephemeral key — all prior attestations would become unverifiable and ' +
        'new ones would be signed by a throwaway key. Provision a persistent ' +
        'keypair, or set SUVEREN_ALLOW_EPHEMERAL=1 (dev/test only).'
      );
    }
    console.warn('[SP] No SP_PRIVATE_KEY/SUVEREN_SIGNING_KEY_FILE set, generating ephemeral keypair (dev/test only)');
    const { publicKey, privateKey } = generateKeyPairSync('ed25519');
    const privRaw = privateKey.export({ type: 'pkcs8', format: 'der' });
    const pubRaw = publicKey.export({ type: 'spki', format: 'der' });
    // Ed25519 raw seed is the last 32 bytes of PKCS8 DER
    keyPair = {
      privateKeyHex: Buffer.from(privRaw).subarray(-32).toString('hex'),
      publicKeyHex: Buffer.from(pubRaw).subarray(-32).toString('hex'),
    };
  }

  (globalThis as Record<symbol, KeyPairObj>)[globalKey] = keyPair;
  return keyPair;
}

export async function getPublicKeyHex(): Promise<string> {
  const { publicKeyHex } = await getKeyPair();
  return publicKeyHex;
}

/** Raw 32-byte Ed25519 private key bytes — what hap-core's `signMandate` /
 * `signTicket` expect directly, instead of each call site reconstructing a
 * Node KeyObject from the hex seed itself. */
export async function getPrivateKeyBytes(): Promise<Uint8Array> {
  const { privateKeyHex } = await getKeyPair();
  return new Uint8Array(Buffer.from(privateKeyHex, 'hex'));
}

/**
 * This Authority Server's own DID — the `issuer` field on every mandate and
 * ticket it signs (protocol.md → *Mandate Payload*: "SHOULD be the `did:key`
 * of the signing key itself"). Derived from the public key, never stored
 * separately, so it can never drift from the key that actually signs.
 */
export async function getIssuerDid(): Promise<string> {
  const { publicKeyHex } = await getKeyPair();
  return encodeDidKey(new Uint8Array(Buffer.from(publicKeyHex, 'hex')));
}

/**
 * Sign a payload and return a base64url (no padding) Ed25519 signature —
 * the v0.7 wire encoding (protocol.md → *Mandate Payload* rule 3). Used for
 * every AS-produced signature that is NOT a mandate or a ticket (those call
 * hap-core's `signMandate`/`signTicket` directly, which build base64url the
 * same way): the G2 challenge, internal action-approval records, and any
 * other payload this server signs over JCS-canonical bytes.
 *
 * Pre-v0.7 this encoded standard base64 — a format the v0.7 wire forbids
 * (hap-core's `fromBase64Url` now rejects it outright rather than repairing
 * it). Switching the encoding here is the deliberate, version-bumping event
 * `keys-signature-golden.test.ts` warns a silent change would not be.
 */
export async function signPayload(payload: object): Promise<string> {
  const { privateKeyHex } = await getKeyPair();
  // JCS-canonical bytes (RFC 8785) — identical to what hap-core's verifier uses,
  // so a payload built in any key order verifies. See @humanagencyp/hap-core canonicalize.
  const payloadJson = canonicalize(payload);
  const payloadBytes = Buffer.from(payloadJson, 'utf8');

  // Reconstruct Node.js KeyObject from raw 32-byte seed
  const privateKey = privateKeyObjectFromSeedHex(privateKeyHex);

  const signature = sign(null, payloadBytes, privateKey);
  return toBase64Url(new Uint8Array(signature));
}

/**
 * Verify a base64url Ed25519 signature over `payload` (the same
 * canonicalization `signPayload` uses) against the AS public key. Used by
 * the ticket-verification endpoint so issued tickets are independently
 * checkable after the fact. Returns false on any malformed input — including
 * a standard-base64 signature, which is no longer accepted (v0.7, no repair).
 */
/**
 * Verify a TICKET's signature in the encoding it was issued with. Tickets
 * issued before the v0.7 wire switch (2026-10-09; no `mandateId`) carry a
 * standard-base64 signature, which `fromBase64Url` now rejects outright —
 * so every pre-switch ticket read as invalid on the public ticket page and
 * in /api/as/verify-ticket although its signature is genuine. Same key,
 * same Ed25519 check; only the signature's text encoding differs.
 */
export async function verifyTicketPayload(payload: object, signature: string, preV07: boolean): Promise<boolean> {
  if (!preV07) return verifyPayload(payload, signature);
  // Either encoding of the same 64 signature bytes: pre-switch tickets in the
  // store carry standard base64, some carry base64url. The Ed25519 check over
  // the same payload with the same key decides; the encoding is not trust.
  if (await verifyPayload(payload, signature)) return true;
  try {
    if (!/^[A-Za-z0-9+/]+={0,2}$/.test(signature)) return false;
    const { publicKeyHex } = await getKeyPair();
    const payloadBytes = Buffer.from(canonicalize(payload), 'utf8');
    const publicKey = publicKeyObjectFromHex(publicKeyHex);
    const sigBytes = Buffer.from(signature, 'base64');
    if (sigBytes.length !== 64) return false;
    return verify(null, payloadBytes, publicKey, sigBytes);
  } catch {
    return false;
  }
}

export async function verifyPayload(payload: object, signatureB64Url: string): Promise<boolean> {
  try {
    const { publicKeyHex } = await getKeyPair();
    const payloadBytes = Buffer.from(canonicalize(payload), 'utf8');
    // Reconstruct the public KeyObject from the raw 32-byte key.
    const publicKey = publicKeyObjectFromHex(publicKeyHex);
    const sigBytes = Buffer.from(fromBase64Url(signatureB64Url));
    return verify(null, payloadBytes, publicKey, sigBytes);
  } catch {
    return false;
  }
}

/**
 * Domain separation for the G2 challenge endpoint (api/as/challenge).
 *
 * Every OTHER signature this server produces — tickets (ExecutionReceipt),
 * attestations, approvals — signs plain JCS bytes that start with `{`
 * (`canonicalize(payload)`, no prefix). If the challenge endpoint signed the
 * same way, its response `{ typ, nonce, issuedAt, signature }` would BE a
 * validly-signed object by this server's own rules — and
 * `POST /api/as/verify-receipt` (`verifyPayload(rest, signature)` on
 * whatever object it's handed) would report `{ valid: true }` for it,
 * because nothing distinguishes "a receipt" from "any JCS object this key
 * signed" at that layer. A domain-separated prefix makes a challenge
 * signature unable to ever equal a ticket/attestation/approval signature for
 * the same bytes, independent of the shape check verify-receipt also adds.
 *
 * Exact construction (also documented in docs/api.md — the gateway's
 * verifier must reproduce this byte-for-byte):
 *
 *   bytes = utf8("hap-as-challenge\u0000") || utf8(JCS({ typ, nonce, issuedAt }))
 *
 * i.e. the literal ASCII string "hap-as-challenge" followed by one NUL byte
 * (0x00), concatenated with the JCS-canonical (RFC 8785, via hap-core's
 * `canonicalize`) JSON of EXACTLY those three fields — no more, no fewer.
 * Signed/verified with the same Ed25519 key and the same base64 encoding
 * (`Buffer#toString('base64')`) every other signature here uses.
 */
const CHALLENGE_DOMAIN_PREFIX = Buffer.from('hap-as-challenge\u0000', 'utf8');

function challengeSigningBytes(payload: { typ: string; nonce: string; issuedAt: number }): Buffer {
  return Buffer.concat([CHALLENGE_DOMAIN_PREFIX, Buffer.from(canonicalize(payload), 'utf8')]);
}

export async function signChallenge(payload: { typ: string; nonce: string; issuedAt: number }): Promise<string> {
  const { privateKeyHex } = await getKeyPair();
  const bytes = challengeSigningBytes(payload);
  const privateKey = privateKeyObjectFromSeedHex(privateKeyHex);
  const signature = sign(null, bytes, privateKey);
  return signature.toString('base64');
}

/**
 * Verify a challenge signature. Exported for tests and for any future
 * server-side consumer; the gateway (a different codebase) implements its
 * own verifier against the byte construction documented above and on
 * `signChallenge`.
 */
export async function verifyChallengeSignature(
  payload: { typ: string; nonce: string; issuedAt: number },
  signatureBase64: string,
): Promise<boolean> {
  try {
    const { publicKeyHex } = await getKeyPair();
    const bytes = challengeSigningBytes(payload);
    const publicKey = publicKeyObjectFromHex(publicKeyHex);
    return verify(null, bytes, publicKey, Buffer.from(signatureBase64, 'base64'));
  } catch {
    return false;
  }
}

/**
 * The signing authority as an interface, so a future implementation (cloud
 * KMS/HSM, self-hosted-as.md §5 Level B/C) can plug in without touching every
 * call site that signs or reads the public key today. `KeyFileSigner` (Level
 * A: env var or a file on disk) wraps the module-level functions above rather
 * than reimplementing them, so behaviour — including the byte-identical
 * signatures this module has always produced for a given key — is unchanged.
 */
export interface Signer {
  publicKeyHex(): Promise<string>;
  sign(payload: object): Promise<string>;
}

class KeyFileSigner implements Signer {
  async publicKeyHex(): Promise<string> {
    return getPublicKeyHex();
  }
  async sign(payload: object): Promise<string> {
    return signPayload(payload);
  }
}

let signerInstance: Signer | null = null;

/** The active Signer. Today always a KeyFileSigner; the seam for KMS/HSM later. */
export function getSigner(): Signer {
  if (!signerInstance) signerInstance = new KeyFileSigner();
  return signerInstance;
}
