/**
 * Phone fixtures for the D1 route tests: a real P-256 passkey, a registration the way a browser makes one
 * (attestation "none": clientDataJSON + an attestation object in CBOR), assertions over an object hash, and
 * chain entries that carry a webauthn check. Nothing here is a mock: the routes verify all of it for real.
 */
import { createHash, webcrypto } from 'node:crypto';
import {
  b64uEncode, buildEntry, ecdsaRawToDer, ed25519PublicKey, encodeCoseEc2, entryHash, keyIdOf, randomBytes, signEntry,
  type ChainEntry, type CheckKey, type DeviceRecord, type WebauthnProof,
} from '@humanagencyp/hap-core/device-keys';
import type { Device, Root } from './device-chain';

export const APP = 'https://approve.suveren.ai';
export const APP_RP = 'approve.suveren.ai';
const REGISTER_LABEL = 'suveren-passkey-register-v1';

const sha = (b: Uint8Array | string): Buffer => createHash('sha256').update(b).digest();

/** The challenge the app asks for at registration, for one device key id. */
export const challengeFor = (keyId: string): string => b64uEncode(new Uint8Array(sha(Buffer.concat([Buffer.from(REGISTER_LABEL), Buffer.from([0]), Buffer.from(keyId)]))));

// ─── a small CBOR writer (definite lengths) ───────────────────────────────────────

export type C = number | string | Uint8Array | C[] | Map<C, C>;
function head(major: number, n: number): Buffer {
  if (n < 24) return Buffer.from([(major << 5) | n]);
  if (n < 256) return Buffer.from([(major << 5) | 24, n]);
  return Buffer.from([(major << 5) | 25, n >> 8, n & 255]);
}
export function cbor(v: C): Buffer {
  if (typeof v === 'number') return v >= 0 ? head(0, v) : head(1, -1 - v);
  if (typeof v === 'string') { const b = Buffer.from(v); return Buffer.concat([head(3, b.length), b]); }
  if (v instanceof Uint8Array) return Buffer.concat([head(2, v.length), Buffer.from(v)]);
  if (Array.isArray(v)) return Buffer.concat([head(4, v.length), ...v.map(cbor)]);
  return Buffer.concat([head(5, v.size), ...[...v].flatMap(([k, x]) => [cbor(k), cbor(x)])]);
}

export interface Passkey {
  credId: Uint8Array;
  priv: webcrypto.CryptoKey;
  x: Uint8Array;
  y: Uint8Array;
}

export async function newPasskey(): Promise<Passkey> {
  const kp = (await webcrypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, ['sign', 'verify'])) as webcrypto.CryptoKeyPair;
  const raw = new Uint8Array(await webcrypto.subtle.exportKey('raw', kp.publicKey));
  return { credId: randomBytes(32), priv: kp.privateKey, x: raw.slice(1, 33), y: raw.slice(33, 65) };
}

export const coseOf = (pk: Passkey): string => b64uEncode(encodeCoseEc2(pk.x, pk.y));
export const checkKeyOf = (pk: Passkey, rpId = APP_RP): CheckKey => ({ type: 'webauthn', rp_id: rpId, cred_id: b64uEncode(pk.credId), pub: coseOf(pk) });

export interface RegOpts {
  origin?: string;
  rpId?: string;
  /** rpId hashed into the authenticator data */
  authRp?: string;
  flags?: number;
  challenge?: string;
  type?: string;
  credIdInData?: Uint8Array;
  coseInData?: Uint8Array;
  pub?: string;
  extraClient?: Record<string, unknown>;
  fmt?: string;
}

/** What the browser hands the app at registration, and the app sends: all base64url. */
export function registration(pk: Passkey, keyId: string, o: RegOpts = {}) {
  const rp = o.rpId ?? APP_RP;
  const client = { type: o.type ?? 'webauthn.create', challenge: o.challenge ?? challengeFor(keyId), origin: o.origin ?? APP, crossOrigin: false, ...(o.extraClient ?? {}) };
  const cose = o.coseInData ?? encodeCoseEc2(pk.x, pk.y);
  const idInData = o.credIdInData ?? pk.credId;
  const authData = Buffer.concat([
    sha(o.authRp ?? rp), Buffer.from([o.flags ?? 0x45]), Buffer.from([0, 0, 0, 0]), Buffer.alloc(16),
    Buffer.from([idInData.length >> 8, idInData.length & 255]), Buffer.from(idInData), Buffer.from(cose),
  ]);
  const att = cbor(new Map<C, C>([['fmt', o.fmt ?? 'none'], ['attStmt', new Map()], ['authData', authData]]));
  return {
    cred_id: b64uEncode(pk.credId),
    pub: o.pub ?? coseOf(pk),
    rp_id: rp,
    client_data_json: b64uEncode(new Uint8Array(Buffer.from(JSON.stringify(client)))),
    attestation_object: b64uEncode(new Uint8Array(att)),
  };
}

/** A passkey assertion over `hash` (`sha256:<hex>`): authenticator data, clientDataJSON, ES256 DER signature. */
export async function assertion(pk: Passkey, hash: string, o: { rpId?: string; flags?: number; type?: string; origin?: string; extraClient?: Record<string, unknown> } = {}): Promise<WebauthnProof> {
  const digest = Buffer.from(hash.slice('sha256:'.length), 'hex');
  const authData = Buffer.concat([sha(o.rpId ?? APP_RP), Buffer.from([o.flags ?? 0x05]), Buffer.from([0, 0, 0, 1])]);
  const cdj = Buffer.from(JSON.stringify({ type: o.type ?? 'webauthn.get', challenge: b64uEncode(new Uint8Array(digest)), origin: o.origin ?? APP, ...(o.extraClient ?? {}) }));
  const sig = new Uint8Array(await webcrypto.subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, pk.priv, Buffer.concat([authData, sha(cdj)])));
  return { authenticatorData: b64uEncode(new Uint8Array(authData)), clientDataJSON: b64uEncode(new Uint8Array(cdj)), signature: b64uEncode(ecdsaRawToDer(sig)) };
}

export interface Phone extends Device {
  pk: Passkey;
}

/** A phone: kind approve-app, its passkey as the check key. `checkPriv` stays null (its checks are assertions). */
export async function newPhone(label = `Phone ${Math.random().toString(36).slice(2, 6)}`): Promise<Phone> {
  const seed = randomBytes(32);
  const signPub = await ed25519PublicKey(seed);
  const pk = await newPasskey();
  const record: DeviceRecord = {
    key_id: await keyIdOf(signPub), sign_pub: b64uEncode(signPub), read_pub: b64uEncode(randomBytes(32)), kind: 'approve-app',
    label, keystore: 'platform', check: checkKeyOf(pk),
  };
  return { seed, record, checkPriv: null, pk };
}

/** The phone creates the identity: root + phone sign, the phone's passkey checks the entry. */
export async function phoneGenesis(root: Root, phone: Phone): Promise<ChainEntry> {
  const e = buildEntry({ root_did: root.did, seq: 0, prev: null, op: 'genesis', created_at: 1794000000, signer: 'root', device: phone.record });
  const h = await entryHash(e);
  e.sigs = [await signEntry(e, 'root', root.privateSeed), await signEntry(e, phone.record.key_id, phone.seed)];
  e.checks = [{ by: phone.record.key_id, check: await assertion(phone.pk, h) }];
  return e;
}

/** A device-signed `add`: the admitter's signature and check, the joiner's signature and (if it has one) check. Either side may be a phone. */
export async function addBy(root: Root, prev: ChainEntry, admitter: Device | Phone, joiner: Device | Phone): Promise<ChainEntry> {
  const { checkOver } = await import('./device-chain');
  const e = buildEntry({
    root_did: root.did, seq: prev.seq + 1, prev: await entryHash(prev), op: 'add', created_at: 1794000100,
    signer: admitter.record.key_id, device: joiner.record,
  });
  const h = await entryHash(e);
  e.sigs = [await signEntry(e, admitter.record.key_id, admitter.seed), await signEntry(e, joiner.record.key_id, joiner.seed)];
  const proof = async (d: Device | Phone) => ('pk' in d ? assertion(d.pk, h) : checkOver(d.checkPriv!, h));
  const checks: NonNullable<ChainEntry['checks']> = [{ by: admitter.record.key_id, check: await proof(admitter) }];
  if (joiner.record.check) checks.push({ by: joiner.record.key_id, check: await proof(joiner) });
  e.checks = checks;
  return e;
}

/** A `set` by a granting device giving `target` the check key `check`. */
export async function setCheckBy(root: Root, prev: ChainEntry, signer: Device | Phone, target: Device | Phone, check: CheckKey, checkBy?: Phone): Promise<ChainEntry> {
  const { checkOver } = await import('./device-chain');
  const e = buildEntry({
    root_did: root.did, seq: prev.seq + 1, prev: await entryHash(prev), op: 'set', created_at: 1794000300,
    signer: signer.record.key_id, target: target.record.key_id, check,
  });
  const h = await entryHash(e);
  e.sigs = [await signEntry(e, signer.record.key_id, signer.seed)];
  const proof = async (d: Device | Phone) => ('pk' in d ? assertion(d.pk, h) : checkOver(d.checkPriv!, h));
  e.checks = [{ by: signer.record.key_id, check: await proof(signer) }];
  if (checkBy) e.checks.push({ by: target.record.key_id, check: await assertion(checkBy.pk, h) });
  return e;
}

/** The phone's sign-in body: sign-in signed by its device key plus its passkey's check over the sign-in's object hash. */
export async function phoneSigninBody(
  challengeRoute: { POST: (r: import('next/server').NextRequest) => Promise<Response> },
  root: Root, phone: Phone, head: { seq: number; hash: string },
  o: { checkWith?: Passkey; checkOverOther?: boolean; omitCheck?: boolean } = {},
): Promise<Record<string, unknown>> {
  const { req } = await import('./device-chain');
  const { buildSignin, objectHash, signObject } = await import('@humanagencyp/hap-core/device-keys');
  const ch = await challengeRoute.POST(req('/api/devices/challenge', {
    body: { key_id: phone.record.key_id },
    headers: { 'x-forwarded-for': `10.${Math.floor(Math.random() * 250)}.${Math.floor(Math.random() * 250)}.${Math.floor(Math.random() * 250)}` },
  }));
  const { nonce, aud } = await ch.json();
  const signin = buildSignin({
    aud, root_did: root.did, key_id: phone.record.key_id, nonce, chain_seq: head.seq, chain_head: head.hash, issued_at: Math.floor(Date.now() / 1000),
  });
  const sig = await signObject(signin, phone.seed);
  if (o.omitCheck) return { signin, sig };
  const hash = o.checkOverOther ? 'sha256:' + 'ab'.repeat(32) : await objectHash(signin);
  return { signin, sig, check: await assertion(o.checkWith ?? phone.pk, hash) };
}
