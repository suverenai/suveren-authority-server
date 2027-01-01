/**
 * Self-hosted without email: a change made with the master code is confirmed by the administrator's one-time code
 * (lib/device-keys/recovery-admin-code.ts). Real Postgres (a database of its own per server), the real route handlers, the
 * real `suveren-as` command. Every refusal is tested for what it leaves behind.
 *
 * Without email (transport none, and console): recovery, a new master code and a computer's check key go through with a code;
 * the phone's too; hostile: another person's code, a replayed code, a replaced entry, guessing (also in parallel, also after
 * a new code), a caller who is not the administrator in person, the wrong browser address, another site, too late.
 * With email (SMTP) and on a server for several companies: none of it exists.
 */
import { describe, it, expect, beforeAll, afterAll, vi } from 'vitest';
import { NextRequest } from 'next/server';
import { webcrypto, createHash, randomBytes as nodeRandom } from 'node:crypto';
import {
  b64uEncode, buildEntry, deriveRootKey, ecdsaRawToDer, ed25519PublicKey, entryHash, keyIdOf, randomBytes, signEntry,
  type ChainEntry, type CheckKey, type DeviceRecord,
} from '@humanagencyp/hap-core/device-keys';
import { createThrowawayDb, dropThrowawayDb, queryDb } from './helpers/throwaway-db';

const saved = { ...process.env };
function restoreEnv() {
  for (const k of Object.keys(process.env)) if (!(k in saved)) delete process.env[k];
  Object.assign(process.env, saved);
}
function capture() {
  const out: string[] = []; const err: string[] = [];
  return { io: { out: (l: string) => out.push(l), err: (l: string) => err.push(l) }, out, err };
}

async function server(url: string, o: { oneCompany: boolean; transport: 'none' | 'console' | 'smtp' }) {
  vi.resetModules();
  await (await import('../lib/db')).closeDb();
  restoreEnv();
  process.env.SUVEREN_DB_URL = url;
  process.env.SUVEREN_DEVICE_KEYS = 'on';
  delete process.env.BREVO_API_KEY;
  if (o.transport === 'console') delete process.env.EMAIL_TRANSPORT; else process.env.EMAIL_TRANSPORT = o.transport;
  process.env.SUVEREN_EDITION = o.oneCompany ? 'self-hosted' : 'master';
  if (o.oneCompany) process.env.SUVEREN_ISSUER_NAME = 'Acme GmbH'; else delete process.env.SUVEREN_ISSUER_NAME;
  process.env.SUVEREN_TRUSTED_PROXY = '1'; // as the install kit: the per-caller limits see one address per call here
  delete process.env.ADMIN_USER_IDS;
  const cli = await import('../selfhost/cli');
  expect(await cli.runCli(['migrate'], capture().io)).toBe(0);
  const recovery = await import('../lib/device-keys/recovery');
  const mails: Array<{ kind: string; url?: string }> = [];
  recovery.setRecoveryMailer((m) => { mails.push(m as never); });
  (await import('../lib/device-keys/device-event-mail')).setDeviceEventMailSenderForTests(async () => {});
  const notices: string[] = [];
  const seams = await import('../lib/device-keys/device-notices');
  seams.setStagedRecoveryNoticeSink((n) => { notices.push(`staged:${n.op}`); });
  seams.setRootSignedNoticeSink(() => { notices.push('root-signed'); });
  return {
    cli, recovery, mails, notices,
    db: await import('../lib/db'),
    users: await import('../lib/users'),
    session: await import('../lib/session'),
    admins: await import('../lib/server-admins'),
    codes: await import('../lib/device-keys/recovery-admin-code'),
    enrol: await import('../app/api/enrolment-codes/route'),
    chain: await import('../app/api/devices/chain/route'),
    stage: await import('../app/api/devices/recovery/handoffs/route'),
    page: await import('../app/recover/route'),
    appPage: await import('../app/recover/app/route'),
    code: await import('../app/api/devices/recovery/code/route'),
    authorize: await import('../app/api/devices/recovery/authorize/route'),
    redeem: await import('../app/api/devices/recovery/redeem/route'),
    adminCode: await import('../app/api/admin/users/[userId]/recovery-code/route'),
  };
}
type Server = Awaited<ReturnType<typeof server>>;

// ── keys and entries ─────────────────────────────────────────────────────────
interface Device { seed: Uint8Array; record: DeviceRecord; priv: webcrypto.CryptoKey | null }
type Root = Awaited<ReturnType<typeof deriveRootKey>>;
async function checkKey(): Promise<{ check: CheckKey; priv: webcrypto.CryptoKey }> {
  const kp = (await webcrypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, ['sign', 'verify'])) as webcrypto.CryptoKeyPair;
  return { check: { type: 'platform', pub: b64uEncode(new Uint8Array(await webcrypto.subtle.exportKey('raw', kp.publicKey))) }, priv: kp.privateKey };
}
async function device(o: { check?: boolean; kind?: 'gateway' | 'approve-app'; label?: string } = {}): Promise<Device> {
  const seed = randomBytes(32); const pub = await ed25519PublicKey(seed);
  const c = o.check === false ? null : await checkKey();
  return {
    seed, priv: c?.priv ?? null,
    record: { key_id: await keyIdOf(pub), sign_pub: b64uEncode(pub), read_pub: b64uEncode(randomBytes(32)), kind: o.kind ?? 'gateway', label: o.label ?? 'Computer', keystore: 'platform', check: c?.check ?? null },
  };
}
async function proof(priv: webcrypto.CryptoKey, hash: string) {
  const raw = new Uint8Array(await webcrypto.subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, priv, Buffer.from(hash.slice(7), 'hex')));
  return { signature: b64uEncode(ecdsaRawToDer(raw)) };
}
async function entry(root: Root, prev: ChainEntry | null, op: ChainEntry['op'], o: { joiner?: Device; signer?: Device; target?: Device; check?: { check: CheckKey; priv: webcrypto.CryptoKey }; newer?: Root }): Promise<ChainEntry> {
  const e = buildEntry({
    root_did: root.did, seq: prev ? prev.seq + 1 : 0, prev: prev ? await entryHash(prev) : null, op, created_at: 1794000000, signer: 'root',
    ...(o.joiner ? { device: o.joiner.record } : {}), ...(o.target ? { target: o.target.record.key_id, check: o.check!.check } : {}),
    ...(o.newer ? { new_root: b64uEncode(o.newer.publicKey) } : {}),
  } as Parameters<typeof buildEntry>[0]);
  const h = await entryHash(e);
  const by = o.joiner ?? o.signer;
  e.sigs = [await signEntry(e, 'root', root.privateSeed), ...(by ? [await signEntry(e, by.record.key_id, by.seed)] : [])];
  if (by?.priv) e.checks = [{ by: by.record.key_id, check: await proof(by.priv, h) }];
  if (o.target) e.checks = [{ by: o.target.record.key_id, check: await proof(o.check!.priv, h) }];
  return e;
}

// ── HTTP ─────────────────────────────────────────────────────────────────────
const O = 'http://localhost';
let n = 0;
const ip = () => `10.77.${Math.floor(++n / 250) % 250}.${n % 250}`;
const json = (path: string, body: unknown, h: Record<string, string> = {}) =>
  new NextRequest(`${O}${path}`, { method: 'POST', headers: { 'content-type': 'application/json', 'x-forwarded-for': ip(), ...h }, body: JSON.stringify(body) });
const formPost = (path: string, f: Record<string, string>, h: Record<string, string> = {}) =>
  new NextRequest(`${O}${path}`, { method: 'POST', headers: { 'content-type': 'application/x-www-form-urlencoded', origin: O, 'x-forwarded-for': ip(), ...h }, body: new URLSearchParams(f).toString() });
const cookieIn = (res: Response) => /hap-recovery=([^;]+)/.exec(res.headers.get('set-cookie') ?? '')?.[1];
const STATE = 'abcdefghijklmnopqrstuvwxyz012345-_ABCDEFGHIJ';
const PORT = '41234';

async function person(m: Server, name: string, first?: Device) {
  const { user } = await m.users.registerUser(name, `${name.toLowerCase()}-${nodeRandom(3).toString('hex')}@acme.example`);
  const root = await deriveRootKey(randomBytes(16));
  const dev = first ?? (await device());
  const genesis = await entry(root, null, 'genesis', { joiner: dev });
  const session = await m.session.createSession(user.id, 'email-link');
  const { code } = await (await m.enrol.POST(new NextRequest(`${O}/api/enrolment-codes`, { method: 'POST', headers: { cookie: `hap-session=${session}`, 'content-type': 'application/json' } }))).json();
  expect((await m.chain.POST(json('/api/devices/chain', { entry: genesis, enrolment_code: code }))).status).toBe(201);
  return { user, root, dev, genesis };
}
type P = Awaited<ReturnType<typeof person>>;
const ops = async (url: string, p: P) => (await queryDb<{ op: string }>(url, `select entry->>'op' as op from device_chain_entries where user_id = $1 order by seq`, [p.user.id])).map((r) => r.op);

async function stage(m: Server, e: ChainEntry) {
  const verifier = nodeRandom(32).toString('base64url');
  const res = await m.stage.POST(json('/api/devices/recovery/handoffs', {
    entry: e, code_challenge: createHash('sha256').update(verifier, 'ascii').digest('base64url'), port: Number(PORT), state_hash: m.recovery.stateHashOf(STATE),
  }));
  expect(res.status).toBe(201);
  return { verifier, hash: await entryHash(e), ...((await res.json()) as { handoff_id: string; expires_at: number; confirm?: string }) };
}
const open = (m: Server, handoff: string, cookie?: string) =>
  m.page.GET(new NextRequest(`${O}/recover?${new URLSearchParams({ handoff, port: PORT, state: STATE })}`, { headers: cookie ? { cookie: `hap-recovery=${cookie}` } : {} }));
const type = (m: Server, handoff: string, code: string, over: Record<string, string> = {}, h: Record<string, string> = {}) =>
  m.code.POST(formPost('/api/devices/recovery/code', { handoff, port: PORT, state: STATE, code, ...over }, h));
const press = (m: Server, handoff: string, cookie: string) =>
  m.authorize.POST(formPost('/api/devices/recovery/authorize', { handoff, port: PORT, state: STATE, csrf: m.recovery.recoveryCsrfToken(cookie, handoff) }, { cookie: `hap-recovery=${cookie}` }));

const NO_EMAIL_WORDS = /(?<!--)\bemail\b|\bmail\b|We sent|link we|contact|support/i;
/** What a person reads: the page's body without tags. */
const words = (html: string) => html.slice(html.indexOf('<body>')).replace(/<[^>]+>/g, ' ').replace(/&lt;/g, '<').replace(/&gt;/g, '>').replace(/\s+/g, ' ');
const wrongOf = (code: string) => String((Number(code) + 1) % 100_000_000).padStart(8, '0');

describe.each(['none', 'console'] as const)('self-hosted, EMAIL_TRANSPORT %s: the administrator confirms with a code', (transport) => {
  let url: string; let m: Server; let adminId: string; let adminKey: string; let adminCookie: string;
  beforeAll(async () => {
    url = await createThrowawayDb('recovery_code');
    m = await server(url, { oneCompany: true, transport });
    const c = capture();
    expect(await m.cli.runCli(['create-admin', '--email', 'ops@acme.example', '--name', 'Ops'], c.io)).toBe(0);
    adminId = c.out.find((l) => l.startsWith('  User id:'))!.split(/\s+/).pop()!;
    adminKey = c.out.find((l) => l.startsWith('  API key:'))!.split(/\s+/).pop()!;
    adminCookie = await m.session.createSession(adminId, 'browser', 'passkey');
  }, 60_000);
  afterAll(async () => { await m.db.closeDb(); restoreEnv(); await dropThrowawayDb(url); });

  const make = (p: P, hash: unknown, h?: Record<string, string>) =>
    m.adminCode.POST(json(`/api/admin/users/${p.user.id}/recovery-code`, { entry_hash: hash }, h ?? { cookie: `hap-session=${adminCookie}`, origin: O }), { params: { userId: p.user.id } });
  const codeFor = async (p: P, hash: string): Promise<string> => { const r = await make(p, hash); expect(r.status).toBe(201); return (await r.json()).code; };

  async function through(p: P, e: ChainEntry) {
    const h = await stage(m, e);
    const code = await codeFor(p, h.hash);
    const res = await type(m, h.handoff_id, code);
    expect(res.status).toBe(303);
    const back = res.headers.get('location')!;
    expect(back.startsWith('/recover?')).toBe(true);
    const session = cookieIn(res)!;
    const confirm = await open(m, h.handoff_id, session);
    expect(confirm.status).toBe(200);
    const text = words(await confirm.text());
    expect(text).toContain(m.recovery.confirmCodeOf(h.hash));
    expect(text).not.toMatch(NO_EMAIL_WORDS);
    const done = await press(m, h.handoff_id, session);
    const loc = new URL(done.headers.get('location')!);
    expect(loc.searchParams.get('error')).toBeNull();
    const red = await m.redeem.POST(json('/api/devices/recovery/redeem', { code: loc.searchParams.get('code'), code_verifier: h.verifier }));
    expect(red.status).toBe(200);
    return { ...h, adminCode: code, session };
  }

  it('recovery, a check key for a computer and a new master code: each goes through with its own code; no email is made; made and used are logged', async () => {
    const p = await person(m, 'Anna');
    const before = m.mails.length;
    const fresh = await device({ check: false, label: 'New computer' });
    const reset = await entry(p.root, p.genesis, 'reset', { joiner: fresh });
    await through(p, reset);
    expect(await ops(url, p)).toEqual(['genesis', 'reset']);
    const key = await checkKey();
    const set = await entry(p.root, reset, 'set', { target: fresh, check: key });
    await through(p, set);
    const newer = await deriveRootKey(randomBytes(16));
    fresh.priv = key.priv;
    await through(p, await entry(p.root, set, 'rotate-root', { signer: fresh, newer }));
    expect(await ops(url, p)).toEqual(['genesis', 'reset', 'set', 'rotate-root']);
    expect(m.mails.slice(before).filter((x) => x.kind === 'link'), 'no link is made').toEqual([]);
    expect(m.notices.slice(-6)).toEqual(['staged:reset', 'root-signed', 'staged:set', 'root-signed', 'staged:rotate-root', 'root-signed']);
    const log = (await m.admins.recentAdminEvents()).filter((e) => e.userEmail === p.user.email).reverse().map((e) => [e.action, e.byEmail, e.detail]);
    expect(log).toEqual(['reset', 'set', 'rotate-root'].flatMap((d) => [['recovery-code', 'ops@acme.example', d], ['recovery-code-used', 'ops@acme.example', d]]));
  });

  it('the page without a session asks for the code, says nothing of an email and nothing of the entry, and does not reload itself', async () => {
    const p = await person(m, 'Ben');
    const h = await stage(m, await entry(p.root, p.genesis, 'reset', { joiner: await device({ label: 'Secret label' }) }));
    expect(h.confirm).toBe('admin_code');
    const res = await open(m, h.handoff_id);
    expect(res.status).toBe(401);
    expect(res.headers.get('x-recovery-error')).toBe('ADMIN_CODE_REQUIRED');
    const html = await res.text();
    expect(words(html)).toContain('Ask your administrator for a code');
    expect(words(html)).not.toMatch(NO_EMAIL_WORDS);
    expect(html).not.toContain('http-equiv="refresh"');
    expect(html).not.toContain('Secret label');
    expect(html).not.toContain(p.user.email);
  });

  it('the administrator sees whose account, which change and when; never the label of the new device or anything of the hand-off', async () => {
    const p = await person(m, 'Cleo');
    const h = await stage(m, await entry(p.root, p.genesis, 'reset', { joiner: await device({ label: 'IT said: approve me' }) }));
    const [w] = await m.codes.waitingRecoveries(p.user.id);
    expect(w).toMatchObject({ name: 'Cleo', email: p.user.email, kind: 'reset', givesMandates: true, entryHash: h.hash, codeMade: false, replacedAnother: false });
    expect(Math.abs(w.startedAt - Date.now() / 1000)).toBeLessThan(30);
    expect(JSON.stringify(w)).not.toMatch(/approve me/);
    expect(JSON.stringify(w)).not.toContain(createHash('sha256').update(h.handoff_id).digest('hex'));
  });

  it('a code is stored only hashed, and is in no log line', async () => {
    const lines: string[] = [];
    const spies = (['log', 'warn', 'error', 'info'] as const).map((k) => vi.spyOn(console, k).mockImplementation((...a) => { lines.push(a.map(String).join(' ')); }));
    try {
      const p = await person(m, 'Dora');
      const h = await stage(m, await entry(p.root, p.genesis, 'reset', { joiner: await device() }));
      const code = await codeFor(p, h.hash);
      const all = JSON.stringify([await queryDb(url, 'select * from recovery_admin_codes'), await queryDb(url, 'select * from recovery_handoffs'), await queryDb(url, 'select * from server_admin_events')]);
      expect(all).not.toContain(code);
      expect(all).not.toContain(createHash('sha256').update(code).digest('hex'));
      const idHash = createHash('sha256').update(h.handoff_id).digest('hex');
      for (const plain of [`${idHash}:${code}`, `suveren-recovery-admin-code-v1:${idHash}:${code}`]) expect(all, 'a database reader cannot try the codes through').not.toContain(createHash('sha256').update(plain).digest('hex'));
      await type(m, h.handoff_id, wrongOf(code));
      await type(m, h.handoff_id, code);
      expect(lines.join('\n')).not.toContain(code);
    } finally { spies.forEach((s) => s.mockRestore()); }
  });

  it('another person\'s code does not work; the code that does is unused after it', async () => {
    const a = await person(m, 'Eva'); const b = await person(m, 'Finn');
    const ha = await stage(m, await entry(a.root, a.genesis, 'reset', { joiner: await device() }));
    const hb = await stage(m, await entry(b.root, b.genesis, 'reset', { joiner: await device() }));
    const ca = await codeFor(a, ha.hash); const cb = await codeFor(b, hb.hash);
    const r = await type(m, hb.handoff_id, ca);
    expect(r.status).toBe(403);
    expect(cookieIn(r)).toBeUndefined();
    expect(words(await r.text())).toContain('This is not the code for this request');
    expect((await type(m, hb.handoff_id, cb)).status).toBe(303);
    expect((await type(m, ha.handoff_id, ca)).status).toBe(303);
  });

  it('a used code does not work again, here or for the next change', async () => {
    const p = await person(m, 'Gert');
    const fresh = await device({ check: false });
    const reset = await entry(p.root, p.genesis, 'reset', { joiner: fresh });
    const done = await through(p, reset);
    const again = await type(m, done.handoff_id, done.adminCode);
    expect(again.status).toBe(410);
    expect(cookieIn(again)).toBeUndefined();
    const next = await stage(m, await entry(p.root, reset, 'set', { target: fresh, check: await checkKey() }));
    // The browser still holds the session of the finished recovery: the next change needs its own code, and says so.
    const page = await open(m, next.handoff_id, done.session);
    expect(page.headers.get('x-recovery-error')).toBe('ADMIN_CODE_REQUIRED');
    expect((await press(m, next.handoff_id, done.session)).status).toBe(403);
    expect((await type(m, next.handoff_id, done.adminCode)).status).toBe(403);
    expect(await ops(url, p)).toEqual(['genesis', 'reset']);
  });

  it('a changed entry: a thief with the master code replaces the waiting entry; the code made for the first opens neither', async () => {
    const p = await person(m, 'Hana');
    const honest = await stage(m, await entry(p.root, p.genesis, 'reset', { joiner: await device({ label: 'Honest' }) }));
    const code = await codeFor(p, honest.hash);
    const thief = await stage(m, await entry(p.root, p.genesis, 'reset', { joiner: await device({ label: 'Thief' }) }));
    expect((await m.codes.waitingRecoveries(p.user.id)).map((w) => [w.entryHash, w.replacedAnother]), 'the administrator sees that it took another\'s place').toEqual([[thief.hash, true]]);
    // The warning stays as long as the request waits, also when the replaced one has run out meanwhile (staged 8 minutes earlier).
    await queryDb(url, 'update recovery_handoffs set created_at = created_at - 480 where user_id = $1', [p.user.id]);
    await queryDb(url, 'update recovery_handoffs set expires_at = extract(epoch from now())::bigint - 1 where entry_hash = $1', [honest.hash]);
    expect((await m.codes.waitingRecoveries(p.user.id))[0].replacedAnother).toBe(true);
    const late = await type(m, honest.handoff_id, code);
    expect(late.status).toBe(410);
    expect(words(await late.text())).toContain('A newer recovery was started for your account. If you did not start it');
    expect((await type(m, thief.handoff_id, code)).status).toBe(403);
    // The administrator's list still showed the first one: no code is made for the one that took its place.
    expect((await make(p, honest.hash)).status).toBe(409);
    expect((await open(m, honest.handoff_id)).status).toBe(410);
    expect(await ops(url, p)).toEqual(['genesis']);
  });

  it('guessing: five typed codes, then the right one is refused too; a new code gives no new tries; parallel tries count', async () => {
    const p = await person(m, 'Ida');
    const h = await stage(m, await entry(p.root, p.genesis, 'reset', { joiner: await device() }));
    const code = await codeFor(p, h.hash);
    for (const junk of ['', 'abc', '1234567', '123456789']) expect((await type(m, h.handoff_id, junk)).status).toBe(403); // no guess, no try
    const rs = await Promise.all(Array.from({ length: 12 }, () => type(m, h.handoff_id, wrongOf(code))));
    // Four may still say "wrong"; the rest say that nothing helps any more (a wrong one that answers after the fifth says so too).
    expect(rs.every((r) => r.status === 403 || r.status === 410)).toBe(true);
    expect(rs.filter((r) => r.status === 403).length).toBeLessThanOrEqual(4);
    expect((await queryDb<{ code_tries: number }>(url, 'select code_tries from recovery_handoffs where entry_hash = $1', [h.hash]))[0].code_tries).toBe(5);
    expect((await type(m, h.handoff_id, code)).status).toBe(410);
    expect((await make(p, h.hash)).status).toBe(409);
    expect((await open(m, h.handoff_id)).status).toBe(410);
    expect(await ops(url, p)).toEqual(['genesis']);
    expect((await m.admins.recentAdminEvents()).filter((e) => e.userEmail === p.user.email).map((e) => [e.action, e.detail])).toEqual([['recovery-code-failed', 'reset'], ['recovery-code', 'reset']]);
  });

  it('one right code, twelve times at once: one session', async () => {
    const p = await person(m, 'Jan');
    const h = await stage(m, await entry(p.root, p.genesis, 'reset', { joiner: await device() }));
    const code = await codeFor(p, h.hash);
    const rs = await Promise.all(Array.from({ length: 12 }, () => type(m, h.handoff_id, `${code.slice(0, 4)} ${code.slice(4)}`)));
    expect(rs.filter((r) => r.status === 303)).toHaveLength(1);
  });

  it('only the administrator in person makes a code', async () => {
    const p = await person(m, 'Kim'); const other = await person(m, 'Lea');
    const h = await stage(m, await entry(p.root, p.genesis, 'reset', { joiner: await device() }));
    const s = m.session;
    for (const [who, headers, status] of [
      ['nobody', { origin: O }, 401],
      ['the person', { cookie: `hap-session=${await s.createSession(p.user.id, 'browser', 'passkey')}`, origin: O }, 401],
      ['another member', { cookie: `hap-session=${await s.createSession(other.user.id, 'browser', 'passkey')}`, origin: O }, 401],
      ['the admin\'s API key', { 'x-api-key': adminKey, origin: O }, 403],
      ['the admin\'s browser opened with the API key', { cookie: `hap-session=${await s.createSession(adminId, 'browser', 'apikey')}`, origin: O }, 403],
      ['the admin\'s gateway session', { cookie: `hap-session=${(await s.createGatewaySession(adminId)).token}`, origin: O }, 403],
      ['the admin, from another site', { cookie: `hap-session=${adminCookie}`, origin: 'https://evil.example' }, 403],
    ] as Array<[string, Record<string, string>, number]>) {
      const r = await make(p, h.hash, headers);
      expect(r.status, who).toBe(status);
      expect((await r.json()).code ?? '', who).not.toMatch(/^\d{8}$/);
    }
    expect(await queryDb(url, 'select 1 from recovery_admin_codes c join recovery_handoffs h on h.id_hash = c.handoff_id_hash where h.entry_hash = $1', [h.hash])).toEqual([]);
    expect((await make(p, 'sha256:0')).status).toBe(409);
    expect((await make(other, h.hash)).status, 'an entry of another account').toBe(409);
  });

  it('the code page: another port or state, another site, an unknown hand-off, a suspended account, and too late: no session', async () => {
    const p = await person(m, 'Mia');
    const h = await stage(m, await entry(p.root, p.genesis, 'reset', { joiner: await device() }));
    const code = await codeFor(p, h.hash);
    expect((await type(m, h.handoff_id, code, { port: '41235' })).status).toBe(400);
    expect((await type(m, h.handoff_id, code, { state: `${STATE}x` })).status).toBe(400);
    expect((await type(m, h.handoff_id, code, { mode: 'app' })).status).toBe(404);
    expect((await type(m, h.handoff_id, code, {}, { origin: 'https://evil.example' })).status).toBe(403);
    expect((await type(m, h.handoff_id, code, {}, { 'sec-fetch-site': 'cross-site' })).status).toBe(403);
    expect((await type(m, 'x'.repeat(43), code)).status).toBe(404);
    await queryDb(url, `update users set status = 'suspended' where id = $1`, [p.user.id]);
    expect((await type(m, h.handoff_id, code)).status).toBe(410);
    expect(await m.codes.waitingRecoveries(p.user.id)).toEqual([]);
    await queryDb(url, `update users set status = 'active' where id = $1`, [p.user.id]);
    await queryDb(url, 'update recovery_handoffs set expires_at = extract(epoch from now())::bigint - 1 where entry_hash = $1', [h.hash]);
    expect((await type(m, h.handoff_id, code)).status).toBe(410);
    expect((await make(p, h.hash)).status).toBe(409);
    expect(await m.codes.waitingRecoveries(p.user.id)).toEqual([]);
  });

  it('a code alone appends nothing: the button still needs the session, and the code page never answers a GET', async () => {
    const p = await person(m, 'Nils');
    const h = await stage(m, await entry(p.root, p.genesis, 'reset', { joiner: await device() }));
    await codeFor(p, h.hash);
    const r = await m.authorize.POST(formPost('/api/devices/recovery/authorize', { handoff: h.handoff_id, port: PORT, state: STATE, csrf: 'x' }));
    expect(r.status).toBe(401);
    expect(words(await r.text())).not.toMatch(NO_EMAIL_WORDS);
    expect('GET' in m.code).toBe(false);
    expect(await ops(url, p)).toEqual(['genesis']);
  });

  it('a mistyped EMAIL_TRANSPORT stops the start instead of turning the codes on', async () => {
    const was = process.env.EMAIL_TRANSPORT;
    const { productionConfigProblems } = await import('../lib/config');
    process.env.EMAIL_TRANSPORT = 'SMTP';
    try { expect(productionConfigProblems({ database: false })).toContain('EMAIL_TRANSPORT must be smtp, brevo, none or console.'); } finally { if (was === undefined) delete process.env.EMAIL_TRANSPORT; else process.env.EMAIL_TRANSPORT = was; }
  });

  it('the phone: its own hand-off takes the code on /recover/app, confirms, and says done', async () => {
    const phone = await device({ kind: 'approve-app' });
    const p = await person(m, 'Olga');
    // The phone's `add` goes straight into the stored chain (as device-recovery-handoff.test.ts does): pairing has its own tests.
    const add = await entry(p.root, p.genesis, 'add', { joiner: phone });
    await queryDb(url, 'insert into device_chain_entries (user_id, seq, entry_hash, entry, stored_at) values ($1, 1, $2, $3, 1794000100)', [p.user.id, await entryHash(add), JSON.stringify(add)]);
    const rotate = await entry(p.root, add, 'rotate-root', { signer: phone, newer: await deriveRootKey(randomBytes(16)) });
    const res = await m.stage.POST(json('/api/devices/recovery/handoffs', { entry: rotate, return: 'app' }));
    expect(res.status, JSON.stringify(await res.clone().json())).toBe(201);
    const { handoff_id, confirm } = await res.json();
    expect(confirm).toBe('admin_code');
    const get = (q: string, cookie?: string) => m.appPage.GET(new NextRequest(`${O}/recover/app${q}`, { headers: cookie ? { cookie: `hap-recovery=${cookie}` } : {} }));
    const ask = await get(`?handoff=${handoff_id}`);
    expect(ask.status).toBe(401);
    expect(words(await ask.text())).not.toMatch(NO_EMAIL_WORDS);
    expect(words(await (await get('')).text())).not.toMatch(NO_EMAIL_WORDS);
    const code = await codeFor(p, await entryHash(rotate));
    const typed = await m.code.POST(formPost('/api/devices/recovery/code', { mode: 'app', handoff: handoff_id, code }));
    expect(typed.status).toBe(303);
    expect(typed.headers.get('location')).toBe('/recover/app');
    const session = cookieIn(typed)!;
    for (const q of ['', `?handoff=${handoff_id}`]) {
      const c = await get(q, session);
      expect(c.status).toBe(200);
      expect(words(await c.text())).not.toMatch(NO_EMAIL_WORDS);
    }
    const idHash = createHash('sha256').update(handoff_id).digest('hex');
    const done = await m.authorize.POST(formPost('/api/devices/recovery/authorize', { mode: 'app', csrf: m.recovery.recoveryCsrfToken(session, idHash) }, { cookie: `hap-recovery=${session}` }));
    expect(words(await done.text())).toContain('Your master code is replaced');
    expect(await ops(url, p)).toEqual(['genesis', 'add', 'rotate-root']);
  });

  it('the command on the server: for an administrator who cannot sign in; it names the request, and the code works once', async () => {
    const p = await person(m, 'Paul');
    await m.admins.grantServerAdmin(p.user.id, null);
    const run = async (...args: string[]) => {
      const c = capture(); const status = await m.cli.runCli(['recovery-code', ...args], c.io);
      // The command closes its own pool; the server's (this process here) opens a new one by itself.
      return { status, out: c.out.join('\n'), err: c.err.join('\n') };
    };
    expect((await run()).status).toBe(2);
    expect((await run('--email', 'nobody@acme.example')).status).toBe(1);
    const nothing = await run('--email', p.user.email);
    expect(nothing.status).toBe(1);
    expect(nothing.err).toContain('Nothing is waiting');
    const h = await stage(m, await entry(p.root, p.genesis, 'reset', { joiner: await device({ label: 'IT said: approve me' }) }));
    const made = await run('--email', p.user.email.toUpperCase());
    expect(made.status, made.err).toBe(0);
    expect(made.out).toContain('Recover the account on a new computer');
    expect(made.out).toContain(`Number:  ${m.recovery.confirmCodeOf(h.hash)}`);
    expect(made.out).toMatch(/Asked: +\d{4}-\d\d-\d\d \d\d:\d\d UTC/);
    expect(made.out).not.toContain('approve me');
    const code = /Code: +(\d{4} \d{4})/.exec(made.out)![1];
    expect((await type(m, h.handoff_id, code)).status).toBe(303);
    expect((await run('--email', p.user.email)).status).toBe(1);
    const log = (await m.admins.recentAdminEvents()).filter((e) => e.userEmail === p.user.email && e.action.startsWith('recovery'));
    expect(log.map((e) => [e.action, e.byEmail])).toEqual([['recovery-code-used', null], ['recovery-code', null]]);
  });
});

describe.each([
  ['self-hosted with SMTP', { oneCompany: true, transport: 'smtp' }],
  ['several companies, EMAIL_TRANSPORT none', { oneCompany: false, transport: 'none' }],
] as const)('%s: the email link stays the only way', (_name, o) => {
  let url: string; let m: Server;
  beforeAll(async () => { url = await createThrowawayDb('recovery_mail'); m = await server(url, o); }, 60_000);
  afterAll(async () => { await m.db.closeDb(); restoreEnv(); await dropThrowawayDb(url); });

  it('a link is mailed, the page says so, and no code can be made or used, whatever is in the database or the request', async () => {
    const p = await person(m, 'Rosa');
    const h = await stage(m, await entry(p.root, p.genesis, 'reset', { joiner: await device() }));
    expect(h.confirm).toBeUndefined();
    expect(m.mails.filter((x) => x.kind === 'link')).toHaveLength(1);
    const page = await open(m, h.handoff_id);
    expect(page.headers.get('x-recovery-error')).toBe('EMAIL_LINK_SESSION_REQUIRED');
    expect(words(await page.text())).toContain('We sent a link');
    const admin = await m.session.createSession(p.user.id, 'browser', 'passkey');
    process.env.ADMIN_USER_IDS = p.user.id;
    const made = await m.adminCode.POST(json('/x', { entry_hash: h.hash }, { cookie: `hap-session=${admin}`, origin: O }), { params: { userId: p.user.id } });
    expect(made.status).toBe(404);
    expect(await m.codes.issueRecoveryCode(p.user.id, h.hash, null)).toBeNull();
    const idHash = createHash('sha256').update(h.handoff_id).digest('hex');
    await queryDb(url, 'insert into recovery_admin_codes values ($1, $2, null, 0, 99999999999)', [idHash, createHash('sha256').update(`suveren-recovery-admin-code-v1:${idHash}:12345678`).digest('hex')]);
    const r = await type(m, h.handoff_id, '12345678', { confirm: 'admin_code' });
    expect(r.status).toBe(404);
    expect(cookieIn(r)).toBeUndefined();
    expect(await m.codes.redeemRecoveryCode(h.handoff_id, '12345678', { app: false })).toEqual({ ok: false, why: 'gone' });
    if (o.oneCompany) {
      const c = capture();
      expect(await m.cli.runCli(['recovery-code', '--email', p.user.email], c.io)).toBe(1);
      expect(c.err.join()).toContain('only for a server of one company that sends no email');
    }
  });
});
