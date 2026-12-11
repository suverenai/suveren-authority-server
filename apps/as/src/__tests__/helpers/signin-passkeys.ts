/**
 * Sign-in passkeys of every algorithm a dashboard or administrator passkey may use (lib/device-keys/passkey-keys.ts):
 * ES256 (P-256), RS256 (RSA 2048, what Windows Hello often makes) and EdDSA (Ed25519). Real keys generated with Node
 * crypto, a registration the way a browser makes one (attestation "none"), and an assertion over a sign-in challenge.
 * Nothing is mocked: the routes verify all of it.
 */
import { constants, createHash, generateKeyPairSync, randomBytes, sign, type KeyObject } from 'node:crypto';
import { cbor, type C } from './phone';

export type Alg = 'ES256' | 'RS256' | 'EdDSA';
export const ALGS: Alg[] = ['ES256', 'RS256', 'EdDSA'];

const sha = (b: Uint8Array | string): Buffer => createHash('sha256').update(b).digest();
const b64u = (b: Uint8Array): string => Buffer.from(b).toString('base64url');
const raw = (s: string | undefined): Buffer => Buffer.from(s!, 'base64url');

export interface SigninKey {
  alg: Alg;
  credId: Buffer;
  /** The COSE_Key (RFC 9052), as the authenticator puts it into the authenticator data. */
  cose: Buffer;
  privateKey: KeyObject;
  /** A signature over `data` in the WebAuthn encoding of the algorithm (ES256: DER). */
  sign(data: Uint8Array): Buffer;
}

export function coseMap(entries: Array<[number, number | Uint8Array]>): Buffer {
  return cbor(new Map<C, C>(entries));
}

export function newSigninKey(alg: Alg, o: { rsaBits?: number; rsaExponent?: number } = {}): SigninKey {
  const credId = randomBytes(32);
  if (alg === 'ES256') {
    const { privateKey, publicKey } = generateKeyPairSync('ec', { namedCurve: 'P-256' });
    const j = publicKey.export({ format: 'jwk' });
    return {
      alg, credId, privateKey,
      cose: coseMap([[1, 2], [3, -7], [-1, 1], [-2, raw(j.x)], [-3, raw(j.y)]]),
      sign: (d) => sign('sha256', d, { key: privateKey, dsaEncoding: 'der' }),
    };
  }
  if (alg === 'RS256') {
    const { privateKey, publicKey } = generateKeyPairSync('rsa', { modulusLength: o.rsaBits ?? 2048, publicExponent: o.rsaExponent ?? 65537 });
    const j = publicKey.export({ format: 'jwk' });
    return {
      alg, credId, privateKey,
      cose: coseMap([[1, 3], [3, -257], [-1, raw(j.n)], [-2, raw(j.e)]]),
      sign: (d) => sign('sha256', d, { key: privateKey, padding: constants.RSA_PKCS1_PADDING }),
    };
  }
  const { privateKey, publicKey } = generateKeyPairSync('ed25519');
  const j = publicKey.export({ format: 'jwk' });
  return {
    alg, credId, privateKey,
    cose: coseMap([[1, 1], [3, -8], [-1, 6], [-2, raw(j.x)]]),
    sign: (d) => sign(null, d, privateKey),
  };
}

/** What the browser sends after navigator.credentials.create (attestation "none"), all base64url. */
export function registrationOf(k: SigninKey, o: { origin: string; rpId: string; challenge: string; coseInData?: Uint8Array; pub?: string; flags?: number }) {
  const client = { type: 'webauthn.create', challenge: o.challenge, origin: o.origin, crossOrigin: false };
  const cose = o.coseInData ?? k.cose;
  const authData = Buffer.concat([
    sha(o.rpId), Buffer.from([o.flags ?? 0x45]), Buffer.from([0, 0, 0, 0]), Buffer.alloc(16),
    Buffer.from([k.credId.length >> 8, k.credId.length & 255]), k.credId, Buffer.from(cose),
  ]);
  const att = cbor(new Map<C, C>([['fmt', 'none'], ['attStmt', new Map()], ['authData', authData]]));
  return {
    cred_id: b64u(k.credId),
    pub: o.pub ?? b64u(k.cose),
    rp_id: o.rpId,
    client_data_json: b64u(Buffer.from(JSON.stringify(client))),
    attestation_object: b64u(att),
  };
}

/** What the browser returns after navigator.credentials.get, for the sign-in `challenge` (base64url). */
export function assertionOf(k: SigninKey, challenge: string, o: { rpId: string; origin: string; flags?: number; type?: string; signWith?: SigninKey }) {
  const authData = Buffer.concat([sha(o.rpId), Buffer.from([o.flags ?? 0x05]), Buffer.from([0, 0, 0, 1])]);
  const cdj = Buffer.from(JSON.stringify({ type: o.type ?? 'webauthn.get', challenge, origin: o.origin, crossOrigin: false }));
  const signature = (o.signWith ?? k).sign(Buffer.concat([authData, sha(cdj)]));
  return { authenticator_data: b64u(authData), client_data_json: b64u(cdj), signature: b64u(signature) };
}
