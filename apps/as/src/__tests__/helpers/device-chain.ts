/**
 * Device-chain fixtures for route tests: real Ed25519 device keys, real platform checks (ECDSA P-256 over
 * the object hash), real chain entries built with hap-core 0.15.0. Everything goes through the real
 * routes and a real Postgres; nothing here is a mock.
 */
import { NextRequest } from 'next/server';
import { webcrypto } from 'node:crypto';
import { expect } from 'vitest';
import {
  b64uEncode, buildEntry, buildSignin, deriveRootKey, ecdsaRawToDer, ed25519PublicKey, entryHash, keyIdOf,
  randomBytes, signEntry, signObject, type ChainEntry, type CheckKey, type DeviceRecord,
} from '@humanagencyp/hap-core/device-keys';

process.env.SUVEREN_DEVICE_KEYS = 'on';

export interface Device {
  seed: Uint8Array;
  record: DeviceRecord;
  checkPriv: webcrypto.CryptoKey | null;
}

export async function platformCheckKey(): Promise<{ check: CheckKey; priv: webcrypto.CryptoKey }> {
  const kp = (await webcrypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, ['sign', 'verify'])) as webcrypto.CryptoKeyPair;
  const raw = new Uint8Array(await webcrypto.subtle.exportKey('raw', kp.publicKey));
  return { check: { type: 'platform', pub: b64uEncode(raw) }, priv: kp.privateKey };
}

export async function newDevice(opts: { check?: boolean; label?: string } = {}): Promise<Device> {
  const seed = randomBytes(32);
  const signPub = await ed25519PublicKey(seed);
  const readPub = randomBytes(32);
  let check: CheckKey | null = null;
  let checkPriv: webcrypto.CryptoKey | null = null;
  if (opts.check !== false) {
    const c = await platformCheckKey();
    check = c.check;
    checkPriv = c.priv;
  }
  const record: DeviceRecord = {
    key_id: await keyIdOf(signPub), sign_pub: b64uEncode(signPub), read_pub: b64uEncode(readPub), kind: 'gateway',
    label: opts.label ?? `Computer ${Math.random().toString(36).slice(2, 6)}`, keystore: 'platform', check,
  };
  return { seed, record, checkPriv };
}

/** A platform check: ECDSA P-256 over the 32 digest bytes of a `sha256:` hash, DER. */
export async function checkOver(priv: webcrypto.CryptoKey, hash: string): Promise<{ signature: string }> {
  const digest = Buffer.from(hash.slice('sha256:'.length), 'hex');
  const raw = new Uint8Array(await webcrypto.subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, priv, digest));
  return { signature: b64uEncode(ecdsaRawToDer(raw)) };
}

export const newRoot = () => deriveRootKey(randomBytes(16));
export type Root = Awaited<ReturnType<typeof newRoot>>;

export async function genesisEntry(root: Root, first: Device): Promise<ChainEntry> {
  const e = buildEntry({ root_did: root.did, seq: 0, prev: null, op: 'genesis', created_at: 1794000000, signer: 'root', device: first.record });
  const h = await entryHash(e);
  e.sigs = [await signEntry(e, 'root', root.privateSeed), await signEntry(e, first.record.key_id, first.seed)];
  if (first.checkPriv) e.checks = [{ by: first.record.key_id, check: await checkOver(first.checkPriv, h) }];
  return e;
}

export async function addEntry(root: Root, prev: ChainEntry, admitter: Device, joiner: Device): Promise<ChainEntry> {
  const e = buildEntry({
    root_did: root.did, seq: prev.seq + 1, prev: await entryHash(prev), op: 'add', created_at: 1794000100,
    signer: admitter.record.key_id, device: joiner.record,
  });
  const h = await entryHash(e);
  e.sigs = [await signEntry(e, admitter.record.key_id, admitter.seed), await signEntry(e, joiner.record.key_id, joiner.seed)];
  const checks: NonNullable<ChainEntry['checks']> = [{ by: admitter.record.key_id, check: await checkOver(admitter.checkPriv!, h) }];
  if (joiner.checkPriv) checks.push({ by: joiner.record.key_id, check: await checkOver(joiner.checkPriv, h) });
  e.checks = checks;
  return e;
}

export async function removeEntry(root: Root, prev: ChainEntry, signer: Device, target: Device): Promise<ChainEntry> {
  const e = buildEntry({
    root_did: root.did, seq: prev.seq + 1, prev: await entryHash(prev), op: 'remove', created_at: 1794000200,
    signer: signer.record.key_id, target: target.record.key_id,
  });
  const h = await entryHash(e);
  e.sigs = [await signEntry(e, signer.record.key_id, signer.seed)];
  e.checks = signer.record.key_id !== target.record.key_id ? [{ by: signer.record.key_id, check: await checkOver(signer.checkPriv!, h) }] : [];
  return e;
}

export function req(url: string, init: { method?: string; body?: unknown; headers?: Record<string, string> } = {}): NextRequest {
  return new NextRequest(`http://localhost${url}`, {
    method: init.method ?? 'POST',
    headers: { 'content-type': 'application/json', ...(init.headers ?? {}) },
    body: init.body === undefined ? undefined : JSON.stringify(init.body),
  });
}

export async function errCode(res: Response): Promise<string | undefined> {
  const b = await res.clone().json();
  return b.errors?.[0]?.code;
}

export async function headOf(entry: ChainEntry) {
  return { seq: entry.seq, hash: await entryHash(entry) };
}

/** Sign a device in (routes loaded by the caller, so each test file controls its own flag). */
export async function signInAs(
  routes: { challenge: { POST: (r: NextRequest) => Promise<Response> }; session: { POST: (r: NextRequest) => Promise<Response> } },
  root: Root, dev: Device, head: { seq: number; hash: string },
): Promise<string> {
  const ch = await routes.challenge.POST(req('/api/devices/challenge', {
    body: { key_id: dev.record.key_id },
    headers: { 'x-forwarded-for': `10.${Math.floor(Math.random() * 250)}.${Math.floor(Math.random() * 250)}.${Math.floor(Math.random() * 250)}` },
  }));
  expect(ch.status).toBe(200);
  const { nonce, aud } = await ch.json();
  const signin = buildSignin({
    aud, root_did: root.did, key_id: dev.record.key_id, nonce, chain_seq: head.seq, chain_head: head.hash, issued_at: Math.floor(Date.now() / 1000),
  });
  const sig = await signObject(signin, dev.seed);
  const res = await routes.session.POST(req('/api/devices/session', { body: { signin, sig } }));
  expect(res.status, JSON.stringify(await res.clone().json())).toBe(200);
  return (await res.json()).token;
}

/**
 * Run `fn` as if the account had no chain yet (its root DID emptied for the duration, then restored). For tests of
 * other behaviour that start from a mandate made the way a released gateway makes one, before the chain existed:
 * since mandate grants exist the guards bite for every account that has a chain, flag or no flag, so a legacy mandate cannot be
 * made or filed for it any other way.
 */
export async function asBeforeTheChain<T>(userId: string, fn: () => Promise<T>): Promise<T> {
  const { sql } = await import('kysely');
  const { getDb } = await import('../../lib/db');
  const { rows } = await sql<{ root_did: string | null }>`select root_did from users where id = ${userId}`.execute(getDb());
  const root = rows[0]?.root_did ?? null;
  await sql`update users set root_did = null where id = ${userId}`.execute(getDb());
  try { return await fn(); } finally { await sql`update users set root_did = ${root} where id = ${userId}`.execute(getDb()); }
}
