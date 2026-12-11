#!/usr/bin/env node
/**
 * A software passkey for the kit checks (scripts/selfhost-kit-variants.sh), so a check can sign an administrator in
 * with a passkey: administrators act only after a passkey sign-in (apps/as/src/lib/admin-passkey.ts). Test use only.
 *
 *   node scripts/selfhost-kit-webauthn.mjs register <creation-options.json> <key-file> <origin>
 *     prints the body for POST /api/admin/passkey/credential and writes the new private key to <key-file> (mode 0600)
 *   node scripts/selfhost-kit-webauthn.mjs assert <login-options.json> <key-file> <origin>
 *     prints the body for POST /api/passkeys/login
 *
 * WebAuthn "none" attestation, ES256 (P-256), user present + user verified: what a browser sends for a platform passkey.
 */
import { createHash, generateKeyPairSync, createPrivateKey, sign, randomBytes } from 'node:crypto';
import { readFileSync, writeFileSync } from 'node:fs';

const [cmd, optsFile, keyFile, origin] = process.argv.slice(2);
if (!cmd || !optsFile || !keyFile || !origin) {
  console.error('usage: selfhost-kit-webauthn.mjs register|assert <options.json> <key-file> <origin>');
  process.exit(2);
}
const b64u = (b) => Buffer.from(b).toString('base64url');
const sha = (b) => createHash('sha256').update(b).digest();

// Minimal CBOR: unsigned/negative ints, byte and text strings, maps.
function head(major, n) {
  if (n < 24) return Buffer.from([(major << 5) | n]);
  if (n < 256) return Buffer.from([(major << 5) | 24, n]);
  return Buffer.from([(major << 5) | 25, n >> 8, n & 255]);
}
function cbor(v) {
  if (typeof v === 'number') return v >= 0 ? head(0, v) : head(1, -1 - v);
  if (typeof v === 'string') return Buffer.concat([head(3, Buffer.byteLength(v)), Buffer.from(v)]);
  if (Buffer.isBuffer(v)) return Buffer.concat([head(2, v.length), v]);
  if (v instanceof Map) return Buffer.concat([head(5, v.size), ...[...v].flatMap(([k, x]) => [cbor(k), cbor(x)])]);
  throw new Error('cbor: unsupported value');
}

const opts = JSON.parse(readFileSync(optsFile, 'utf8'));

if (cmd === 'register') {
  const pk = opts.publicKey;
  const { privateKey, publicKey } = generateKeyPairSync('ec', { namedCurve: 'P-256' });
  const jwk = publicKey.export({ format: 'jwk' });
  const cose = cbor(new Map([[1, 2], [3, -7], [-1, 1], [-2, Buffer.from(jwk.x, 'base64url')], [-3, Buffer.from(jwk.y, 'base64url')]]));
  const credId = randomBytes(16);
  const clientData = Buffer.from(JSON.stringify({ type: 'webauthn.create', challenge: pk.challenge, origin, crossOrigin: false }));
  const authData = Buffer.concat([
    sha(pk.rp.id), Buffer.from([0x45]), Buffer.alloc(4), Buffer.alloc(16),
    Buffer.from([credId.length >> 8, credId.length & 255]), credId, cose,
  ]);
  const att = cbor(new Map([['fmt', 'none'], ['attStmt', new Map()], ['authData', authData]]));
  writeFileSync(keyFile, JSON.stringify({
    priv: privateKey.export({ format: 'pem', type: 'pkcs8' }), cred_id: b64u(credId), user_handle: pk.user.id, rp_id: pk.rp.id,
  }), { mode: 0o600 });
  console.log(JSON.stringify({
    request_id: opts.request_id,
    registration: { cred_id: b64u(credId), pub: b64u(cose), rp_id: pk.rp.id, client_data_json: b64u(clientData), attestation_object: b64u(att) },
  }));
} else if (cmd === 'assert') {
  const key = JSON.parse(readFileSync(keyFile, 'utf8'));
  const clientData = Buffer.from(JSON.stringify({ type: 'webauthn.get', challenge: opts.challenge, origin, crossOrigin: false }));
  const authData = Buffer.concat([sha(opts.rpId), Buffer.from([0x05]), Buffer.from([0, 0, 0, 1])]);
  const signature = sign('sha256', Buffer.concat([authData, sha(clientData)]), createPrivateKey(key.priv));
  console.log(JSON.stringify({
    challenge: opts.challenge, cred_id: key.cred_id, authenticator_data: b64u(authData), client_data_json: b64u(clientData),
    signature: b64u(signature), user_handle: key.user_handle,
  }));
} else {
  console.error(`unknown command ${cmd}`);
  process.exit(2);
}
