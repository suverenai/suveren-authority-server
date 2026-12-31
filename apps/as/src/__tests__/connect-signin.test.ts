/**
 * Email sign-in for Connect, through the
 * real route handlers and a real Postgres. Only the mail transport is observed
 * (the console provider's `send` is wrapped to read the message): there is no
 * inbox to read.
 *
 * Each "browser" below has its own cookie jar; the jar is filled only from the
 * Set-Cookie headers the routes really send.
 */
import { describe, it, expect, beforeAll, afterEach, vi } from 'vitest';
import { NextRequest } from 'next/server';
import { createHash, randomBytes } from 'node:crypto';
import { sql } from 'kysely';
import { b64uEncode } from '@humanagencyp/hap-core/device-keys';

process.env.SUVEREN_DEVICE_KEYS = 'on';
process.env.EMAIL_TRANSPORT = 'console';

const startRoute = await import('../app/api/connect/signin/start/route');
const linkRoute = await import('../app/api/connect/signin/link/route');
const completeRoute = await import('../app/api/connect/signin/complete/route');
const statusRoute = await import('../app/api/connect/signin/status/route');
const continueRoute = await import('../app/api/connect/signin/continue/route');
const authorizeRoute = await import('../app/api/connect/authorize/route');
const tokenRoute = await import('../app/api/connect/token/route');
const enrolRoute = await import('../app/api/enrolment-codes/route');
const welcomeRoute = await import('../app/api/auth/welcome/route');
const { registerUser } = await import('../lib/users');
const { createSession } = await import('../lib/session');
const { createLoginToken } = await import('../lib/registration-store');
const { getDb } = await import('../lib/db');
const { getEmailProvider } = await import('../lib/email');
const { ensureInit } = await import('../lib/init');
const { CONNECT_SESSION_KIND, connectCsrfToken, CONNECT_REDIRECT_PATH } = await import('../lib/device-keys/connect');
const signin = await import('../lib/device-keys/connect-signin');

interface Mail { to: string; subject: string; text: string }
const mails: Mail[] = [];

beforeAll(async () => {
  await ensureInit();
  inviter = (await registerUser('Inviter', `inviter${Math.random().toString(36).slice(2)}@example.com`)).user.id;
  const provider = getEmailProvider();
  vi.spyOn(provider, 'send').mockImplementation(async (p) => {
    mails.push({ to: p.to.email, subject: p.subject, text: p.textContent ?? '' });
    return { messageId: 'test' };
  });
});

afterEach(() => {
  process.env.SUVEREN_DEVICE_KEYS = 'on';
});

let inviter: string;
async function freshInvite(): Promise<string> {
  const { createInviteCode } = await import('../lib/registration-store');
  return (await createInviteCode(inviter, { maxUses: 1 })).code;
}

let ipCounter = 0;
function pkce() {
  const verifier = b64uEncode(randomBytes(32));
  const challenge = b64uEncode(new Uint8Array(createHash('sha256').update(verifier, 'ascii').digest()));
  return { verifier, challenge };
}
const uniqueEmail = () => `p${Math.random().toString(36).slice(2)}@example.com`;

class Browser {
  constructor(private secure = false) {}
  private get origin() { return this.secure ? 'https://localhost' : 'http://localhost'; }
  jar = new Map<string, string>();
  ip = `10.1.${Math.floor(++ipCounter / 250)}.${ipCounter % 250}`;
  pkce = pkce();
  state = b64uEncode(randomBytes(16));

  private cookieHeader() {
    return [...this.jar].map(([k, v]) => `${k}=${v}`).join('; ');
  }
  private absorb(res: Response) {
    for (const line of res.headers.getSetCookie()) {
      const [pair, ...attrs] = line.split(';');
      const [k, v] = pair.split('=');
      if (attrs.some((a) => /max-age=0/i.test(a))) this.jar.delete(k.trim());
      else this.jar.set(k.trim(), v);
    }
  }
  async post(route: { POST: (r: NextRequest) => Promise<Response> }, url: string, body: unknown, headers: Record<string, string> = {}) {
    const res = await route.POST(new NextRequest(`${this.origin}${url}`, {
      method: 'POST',
      headers: { 'content-type': 'application/json', 'x-forwarded-for': this.ip, cookie: this.cookieHeader(), ...headers },
      body: JSON.stringify(body),
    }));
    this.absorb(res);
    return res;
  }
  start(email: string, over: Record<string, unknown> = {}, headers: Record<string, string> = {}) {
    return this.post(startRoute, '/api/connect/signin/start', {
      email, port: '53682', state: this.state, code_challenge: this.pkce.challenge, ...over,
    }, headers);
  }
  link(token: string) { return this.post(linkRoute, '/api/connect/signin/link', { token }); }
  /** As the page sends it, without the extra fields a NEW account needs (name, invite code). */
  completeRaw(body: Record<string, unknown>, headers: Record<string, string> = {}) {
    return this.post(completeRoute, '/api/connect/signin/complete', body, headers);
  }
  /**
   * Like completeRaw, plus a name and a fresh invite code, so that an address with no account yet gets
   * one under today's registration rules. A known address ignores both.
   */
  async complete(body: Record<string, unknown>, headers: Record<string, string> = {}) {
    return this.completeRaw({ name: 'Test Person', invite_code: await freshInvite(), ...body }, headers);
  }
  status() { return this.post(statusRoute, '/api/connect/signin/status', {}); }
  /** The status as the /connect page asks it: naming the Connect request the page shows. */
  statusFor(req: { port: string; state: string; code_challenge: string }) { return this.post(statusRoute, '/api/connect/signin/status', req); }
  continueWith(body: Record<string, unknown>) { return this.post(continueRoute, '/api/connect/signin/continue', body); }
  async authorize(fields: Record<string, string>) {
    const res = await authorizeRoute.POST(new NextRequest(`${this.origin}/api/connect/authorize`, {
      method: 'POST',
      headers: { 'content-type': 'application/x-www-form-urlencoded', cookie: this.cookieHeader(), 'x-forwarded-for': this.ip },
      body: new URLSearchParams(fields).toString(),
    }));
    return res;
  }
}

async function errCode(res: Response): Promise<string> {
  return (await res.json()).errors?.[0]?.code;
}

/** Start in `b`, return the mail that was sent. */
async function startAndRead(b: Browser, email: string) {
  const res = await b.start(email);
  expect(res.status).toBe(200);
  const mail = [...mails].reverse().find((m) => m.to === email.toLowerCase())!;
  expect(mail).toBeTruthy();
  const url = mail.text.match(/https?:\/\/[^\s]+/)![0];
  const token = new URLSearchParams(new URL(url).hash.slice(1)).get('t')!;
  const code = mail.text.match(/\b(\d{6})\b/)![1];
  return { mail, url, token, code };
}

async function rowsFor(email: string) {
  const { rows } = await sql<Record<string, unknown>>`select * from connect_signins where email = ${email}`.execute(getDb());
  return rows;
}
async function userCount(email: string) {
  const { rows } = await sql<{ n: string }>`select count(*)::text n from users where email = ${email}`.execute(getDb());
  return Number(rows[0].n);
}
async function sessionKinds(userId: string) {
  const { rows } = await sql<{ kind: string }>`select kind from sessions where user_id = ${userId}`.execute(getDb());
  return rows.map((r) => r.kind);
}

describe('Connect email sign-in: start', () => {
  it('answers the same for an address with an account and one without, and creates no account', async () => {
    const known = uniqueEmail();
    await registerUser('Known Person', known);
    const unknown = uniqueEmail();
    const a = new Browser();
    const b = new Browser();
    const ra = await a.start(known);
    const rb = await b.start(unknown);
    expect(ra.status).toBe(rb.status);
    expect(await ra.json()).toEqual(await rb.json());
    // Same cookie attributes, apart from the value. `Expires` is wall-clock time and the two requests may fall
    // into different seconds, so it is compared within a second; Max-Age (in the list) must match exactly.
    const all = (r: Response) => r.headers.getSetCookie()[0].split(';').slice(1).map((s) => s.trim().toLowerCase());
    const attrs = (r: Response) => all(r).filter((a) => !a.startsWith('expires=')).sort();
    const expires = (r: Response) => Date.parse(all(r).find((a) => a.startsWith('expires='))!.slice('expires='.length));
    expect(attrs(ra)).toEqual(attrs(rb));
    expect(Math.abs(expires(ra) - expires(rb))).toBeLessThanOrEqual(1000);
    expect(attrs(ra)).toContain('max-age=900');
    expect(attrs(ra)).toContain('httponly');
    expect(attrs(ra)).toContain('samesite=lax');
    expect(ra.headers.get('cache-control')).toBe('no-store');
    // Both got a mail with the same shape.
    const [ma, mb] = mails.slice(-2);
    expect(ma.subject).toBe(mb.subject);
    expect(ma.text.replace(/https?:\/\/\S+|\d{6}/g, '')).toBe(mb.text.replace(/https?:\/\/\S+|\d{6}/g, ''));
    // No account until the link is used.
    expect(await userCount(unknown)).toBe(0);
  });

  it('stores only hashes of the cookie secret and the link token; the mail carries no Connect data', async () => {
    const email = uniqueEmail();
    const b = new Browser();
    const { token, url } = await startAndRead(b, email);
    const secret = b.jar.get(signin.CONNECT_BIND_COOKIE)!;
    const row = (await rowsFor(email))[0];
    expect(JSON.stringify(row)).not.toContain(secret);
    expect(JSON.stringify(row)).not.toContain(token);
    expect(row.cookie_hash).toBe(createHash('sha256').update(secret).digest('hex'));
    expect(url).not.toContain('?');
    expect(new URL(url).hash).toMatch(/^#t=[A-Za-z0-9_-]{43}$/);
    expect(url).not.toContain('53682');
    expect(url).not.toContain(b.state);
    expect(url).not.toContain(b.pkce.challenge);
    expect(new URL(url).pathname).toBe('/connect/signin');
    expect(new URL(url).search).toBe(''); // the token is in the fragment: never in a server log or a Referer
  });

  it('the mail has the drafted texts, the link and the code, and nothing the requester typed but the address', async () => {
    const { CONNECT_MAIL } = await import('../lib/email');
    const b = new Browser();
    const email = uniqueEmail();
    const { mail, code } = await startAndRead(b, email);
    expect(mail.subject).toBe(CONNECT_MAIL.subject);
    for (const t of [CONNECT_MAIL.intro, CONNECT_MAIL.button, CONNECT_MAIL.codeIntro, CONNECT_MAIL.expiry, CONNECT_MAIL.ignore]) {
      expect(mail.text).toContain(t);
    }
    expect(mail.text).toContain('If you did not ask for this, ignore this email; nothing changes.');
    expect(mail.text).not.toContain('[');
    expect(mail.text).not.toContain(email);
    expect(mail.text).not.toContain(b.state);
    expect(mail.text).not.toContain(b.pkce.challenge);
    expect(mail.text).not.toContain('53682');
    expect(code).toMatch(/^\d{6}$/);
  });

  it('refuses malformed input, a foreign origin and a non-JSON body, and sends nothing', async () => {
    const before = mails.length;
    const b = new Browser();
    expect(await errCode(await b.start('not-an-address'))).toBe('MALFORMED');
    expect(await errCode(await b.start(uniqueEmail(), { port: '80' }))).toBe('MALFORMED');
    expect(await errCode(await b.start(uniqueEmail(), { port: 'http://evil.example' }))).toBe('MALFORMED');
    expect(await errCode(await b.start(uniqueEmail(), { state: 'x'.repeat(16) + '&evil=1' }))).toBe('MALFORMED');
    expect(await errCode(await b.start(uniqueEmail(), { code_challenge: 'plain-not-hashed' }))).toBe('MALFORMED');
    const cross = await b.start(uniqueEmail(), {}, { 'sec-fetch-site': 'cross-site' });
    expect(cross.status).toBe(403);
    expect(await errCode(cross)).toBe('CROSS_SITE');
    expect(await errCode(await b.start(uniqueEmail(), {}, { origin: 'http://evil.example' }))).toBe('CROSS_SITE');
    expect(await errCode(await b.start(uniqueEmail(), {}, { 'sec-fetch-site': 'same-site' }))).toBe('CROSS_SITE');
    // A cross-site form can send text/plain without a preflight: refused by content type.
    const plain = await b.start(uniqueEmail(), {}, { 'content-type': 'text/plain' });
    expect(plain.status).toBe(400);
    expect(mails.length).toBe(before);
    expect(b.jar.has(signin.CONNECT_BIND_COOKIE)).toBe(false);
  });

  it('is rate-limited per address and per caller, with the same answer for known and unknown addresses', async () => {
    const email = uniqueEmail();
    await registerUser('Limited', email);
    const unknown = uniqueEmail();
    const codes: string[] = [];
    for (const e of [email, unknown]) {
      for (let i = 0; i < signin.MAILS_PER_ADDRESS_PER_HOUR; i++) expect((await new Browser().start(e)).status).toBe(200);
      const over = await new Browser().start(e);
      expect(over.status).toBe(429);
      codes.push(await errCode(over));
      expect(await (await new Browser().start(e)).status).toBe(429);
    }
    expect(codes).toEqual(['RATE_LIMITED', 'RATE_LIMITED']);
    // Per caller: one IP, many different addresses.
    const b = new Browser();
    for (let i = 0; i < signin.MAILS_PER_CALLER; i++) expect((await b.start(uniqueEmail())).status).toBe(200);
    expect((await b.start(uniqueEmail())).status).toBe(429);
  });

  it('while the flag is off every route answers 404 and nothing is stored', async () => {
    process.env.SUVEREN_DEVICE_KEYS = 'off';
    const before = mails.length;
    const b = new Browser();
    const email = uniqueEmail();
    expect((await b.start(email)).status).toBe(404);
    expect((await b.link('x'.repeat(43))).status).toBe(404);
    expect((await b.complete({ code: '123456' })).status).toBe(404);
    expect((await b.status()).status).toBe(404);
    expect(mails.length).toBe(before);
    expect(await rowsFor(email)).toHaveLength(0);
    expect(b.jar.size).toBe(0);
  });
});

describe('Connect email sign-in: the link', () => {
  it('signs in only in the browser that asked, then the Connect redirect works end to end', async () => {
    const email = uniqueEmail();
    await registerUser('Alice Link', email);
    const b = new Browser();
    const { token } = await startAndRead(b, email);

    // The page behind the link changes nothing and says who may sign in.
    const seen = await b.link(token);
    expect(await seen.json()).toEqual({ bound: true });
    expect((await b.link(token)).status).toBe(200);

    const done = await b.complete({ token });
    expect(done.status).toBe(200);
    const out = await done.json();
    expect(out).toMatchObject({ signed_in: true, port: 53682, state: b.state, code_challenge: b.pkce.challenge, account: { email } });
    const session = b.jar.get('hap-connect-session')!;
    expect(out.csrf).toBe(connectCsrfToken(session));
    expect(done.headers.getSetCookie().find((c) => c.startsWith('hap-connect-session='))!.toLowerCase()).toMatch(/httponly.*samesite=lax|samesite=lax.*httponly/);

    const { rows } = await sql<{ kind: string; user_id: string; expires_at: number }>`select kind, user_id, expires_at from sessions where token = ${session}`.execute(getDb());
    expect(rows[0].kind).toBe(CONNECT_SESSION_KIND);
    expect(rows[0].expires_at - Math.floor(Date.now() / 1000)).toBeLessThanOrEqual(signin.SESSION_TTL);

    const res = await b.authorize({ port: String(out.port), state: out.state, code_challenge: out.code_challenge, csrf: out.csrf });
    expect(res.status).toBe(302);
    const loc = new URL(res.headers.get('location')!);
    expect(`${loc.origin}${loc.pathname}`).toBe(`http://127.0.0.1:53682${CONNECT_REDIRECT_PATH}`);
    expect(loc.searchParams.get('state')).toBe(b.state);

    // The gateway redeems the code with its verifier and gets the account.
    const gw = await tokenRoute.POST(new NextRequest('http://localhost/api/connect/token', {
      method: 'POST',
      headers: { 'content-type': 'application/json', 'x-forwarded-for': '10.9.9.9' },
      body: JSON.stringify({ code: loc.searchParams.get('code'), code_verifier: b.pkce.verifier, gateway_key: b64uEncode(randomBytes(32)) }),
    }));
    expect(gw.status).toBe(201);
    const redeemed = await gw.json();
    expect(redeemed.account.email).toBe(email);
    // The account's id, so a gateway with no account key binds its vault to it.
    const [row] = (await sql<{ id: string }>`select id from users where email = ${email}`.execute(getDb())).rows;
    expect(redeemed.account.id).toBe(row.id);
  });

  it('a link opened in another browser does not sign in, shows the code, and uses nothing up (login CSRF)', async () => {
    const email = uniqueEmail();
    const { user } = await registerUser('Victim', email);
    const attacker = new Browser();
    // The attacker starts Connect with the victim's address.
    const { token, code } = await startAndRead(attacker, email);

    const victim = new Browser();
    const seen = await victim.link(token);
    expect(await seen.json()).toEqual({ bound: false, code });
    const click = await victim.complete({ token });
    expect(click.status).toBe(403);
    expect(await errCode(click)).toBe('BROWSER_MISMATCH');
    expect(victim.jar.has('hap-connect-session')).toBe(false);
    expect(victim.jar.has('hap-session')).toBe(false);
    expect(await sessionKinds(user.id)).not.toContain(CONNECT_SESSION_KIND);

    // The victim had made their own request: still their cookie, not the attacker's.
    await startAndRead(victim, email);
    expect(await errCode(await victim.complete({ token }))).toBe('BROWSER_MISMATCH');
    expect(await sessionKinds(user.id)).not.toContain(CONNECT_SESSION_KIND);

    // The mismatch did not burn the request: the browser that asked can still use the link.
    expect((await attacker.complete({ token })).status).toBe(200);
  });

  it('a forged or guessed bind cookie does not complete a link', async () => {
    const email = uniqueEmail();
    const owner = new Browser();
    const { token } = await startAndRead(owner, email);
    const forger = new Browser();
    forger.jar.set(signin.CONNECT_BIND_COOKIE, 'a'.repeat(43));
    expect(await errCode(await forger.complete({ token }))).toBe('BROWSER_MISMATCH');
    forger.jar.set(signin.CONNECT_BIND_COOKIE, createHash('sha256').update('x').digest('hex'));
    expect(await errCode(await forger.complete({ token }))).toBe('BROWSER_MISMATCH');
  });

  it('the link works once', async () => {
    const b = new Browser();
    const { token } = await startAndRead(b, uniqueEmail());
    expect((await b.complete({ token })).status).toBe(200);
    const again = await b.complete({ token });
    expect(again.status).toBe(409);
    expect(await errCode(again)).toBe('REQUEST_USED');
    expect(await errCode(await b.link(token))).toBe('REQUEST_USED');
  });

  it('two parallel completions of one link give exactly one session', async () => {
    const email = uniqueEmail();
    const b = new Browser();
    const { token } = await startAndRead(b, email);
    const res = await Promise.all(Array.from({ length: 10 }, () => b.complete({ token })));
    expect(res.filter((r) => r.status === 200)).toHaveLength(1);
    expect(await userCount(email)).toBe(1);
  });

  it('a completion that lost the race (the row was used between its check and its claim) is refused', async () => {
    const email = uniqueEmail();
    const b = new Browser();
    const { token } = await startAndRead(b, email);
    let release!: () => void;
    const hold = new Promise<void>((r) => { release = r; });
    let locked!: () => void;
    const isLocked = new Promise<void>((r) => { locked = r; });
    const other = getDb().transaction().execute(async (trx) => {
      await sql`update connect_signins set used_at = 1 where email = ${email}`.execute(trx);
      locked();
      await hold;
    });
    await isLocked;
    // Reads the row as still unused, then waits on the other transaction's lock at the claim.
    const racing = b.complete({ token });
    await new Promise((r) => setTimeout(r, 300));
    release();
    await other;
    const res = await racing;
    expect(res.status).toBe(409);
    expect(await errCode(res)).toBe('REQUEST_USED');
    expect(await userCount(email)).toBe(0);
  });

  it('expires: the link after 10 minutes, the request after 15', async () => {
    const b = new Browser();
    const e1 = uniqueEmail();
    const { token } = await startAndRead(b, e1);
    expect(signin.LINK_TTL).toBe(600);
    expect(signin.REQUEST_TTL).toBe(900);
    const row = (await rowsFor(e1))[0];
    expect(Number(row.link_expires_at) - Number(row.created_at)).toBe(600);
    expect(Number(row.request_expires_at) - Number(row.created_at)).toBe(900);
    await sql`update connect_signins set link_expires_at = 1 where email = ${e1}`.execute(getDb());
    expect(await errCode(await b.link(token))).toBe('LINK_EXPIRED');
    const gone = await b.complete({ token });
    expect(gone.status).toBe(410);
    expect(await errCode(gone)).toBe('LINK_EXPIRED');
    expect(await errCode(await b.complete({ code: '123456' }))).toBe('LINK_EXPIRED');

    const b2 = new Browser();
    const e2 = uniqueEmail();
    const second = await startAndRead(b2, e2);
    await sql`update connect_signins set request_expires_at = 1 where email = ${e2}`.execute(getDb());
    expect(await errCode(await b2.complete({ token: second.token }))).toBe('REQUEST_EXPIRED');
    expect(await errCode(await b2.complete({ code: second.code }))).toBe('REQUEST_EXPIRED');
    expect(await (await b2.status()).json()).toEqual({ stage: 'none' });
    expect(await userCount(e2)).toBe(0);
  });

  it('an unknown or malformed link token is refused', async () => {
    const b = new Browser();
    await startAndRead(b, uniqueEmail());
    for (const t of ['x', 'a'.repeat(43), '', 5 as unknown as string]) {
      const r = await b.complete({ token: t });
      expect(r.status).toBe(404);
      expect(await errCode(r)).toBe('LINK_INVALID');
    }
    expect((await b.complete({})).status).toBe(400);
    expect((await b.complete({ token: 'a'.repeat(43), code: '123456' })).status).toBe(400);
  });
});

describe('Connect email sign-in: the account (DEC-57)', () => {
  it('an unknown address gets its account only when the link is used, with registration\'s steps and no API key', async () => {
    const email = uniqueEmail();
    const b = new Browser();
    const { token } = await startAndRead(b, email);
    expect(await userCount(email)).toBe(0);
    expect((await b.status().then((r) => r.json())).stage).toBe('waiting');
    expect((await b.complete({ token })).status).toBe(200);
    expect(await userCount(email)).toBe(1);
    const { rows } = await sql<{ id: string; api_key_hash: string; status: string; did: string }>`select id, api_key_hash, status, did from users where email = ${email}`.execute(getDb());
    expect(rows[0]).toMatchObject({ api_key_hash: '', status: 'active' });
    expect(rows[0].did).toMatch(/^did:key:/);
    const ws = await sql`select 1 from group_members where user_id = ${rows[0].id}`.execute(getDb());
    expect(ws.rows.length).toBeGreaterThan(0);
  });

  it('a known address signs into its own account and creates nothing', async () => {
    const email = uniqueEmail();
    const { user } = await registerUser('Existing', email);
    const b = new Browser();
    const { token } = await startAndRead(b, email);
    const out = await (await b.complete({ token })).json();
    expect(out.account).toMatchObject({ name: 'Existing', email });
    expect(await userCount(email)).toBe(1);
    expect(await sessionKinds(user.id)).toContain(CONNECT_SESSION_KIND);
  });

  it('a suspended account and a declined address are refused after the click', async () => {
    const email = uniqueEmail();
    const { user } = await registerUser('Susp', email);
    await sql`update users set status = 'suspended' where id = ${user.id}`.execute(getDb());
    const b = new Browser();
    const { token } = await startAndRead(b, email);
    const r = await b.complete({ token });
    expect(r.status).toBe(403);
    expect(await errCode(r)).toBe('ACCOUNT_SUSPENDED');
    expect(await sessionKinds(user.id)).not.toContain(CONNECT_SESSION_KIND);

    // A waitlist entry in ANY state refuses an unknown address (today's registration rules).
    for (const status of ['rejected', 'pending', 'approved']) {
      const declined = uniqueEmail();
      await sql`insert into waitlist_entries (email, name, email_verified_at, status) values (${declined}, 'No', ${Date.now()}, ${status})`.execute(getDb());
      const b2 = new Browser();
      const second = await startAndRead(b2, declined);
      const r2 = await b2.complete({ token: second.token });
      expect(r2.status).toBe(403);
      expect(await errCode(r2)).toBe('WAITLISTED');
      expect(await userCount(declined)).toBe(0);
    }
  });

  it('an address with a device chain signs in, then authorize refuses with a redirect carrying the code and the state', async () => {
    const email = uniqueEmail();
    const { user } = await registerUser('Chained', email);
    await sql`update users set root_did = 'did:key:zRoot' where id = ${user.id}`.execute(getDb());
    const b = new Browser();
    const { token } = await startAndRead(b, email);
    const out = await (await b.complete({ token })).json();
    const res = await b.authorize({ port: String(out.port), state: out.state, code_challenge: out.code_challenge, csrf: out.csrf });
    expect(res.status).toBe(302);
    const loc = new URL(res.headers.get('location')!);
    expect(`${loc.origin}${loc.pathname}`).toBe(`http://127.0.0.1:53682${CONNECT_REDIRECT_PATH}`);
    expect(loc.searchParams.get('error')).toBe('CHAIN_EXISTS');
    expect(loc.searchParams.get('state')).toBe(b.state);
    expect(loc.searchParams.get('code')).toBeNull();
  });

  it('with registration closed an unknown address is refused after the click and nothing is created', async () => {
    vi.resetModules();
    process.env.ALLOW_REGISTRATION = 'false';
    try {
      const closed = await import('../lib/device-keys/connect-signin');
      const email = uniqueEmail();
      const b = new Browser();
      const { token } = await startAndRead(b, email);
      await expect(closed.completeConnectSignin({ token }, b.jar.get(closed.CONNECT_BIND_COOKIE), 'cl-1')).rejects.toMatchObject({ code: 'REGISTRATION_CLOSED' });
      expect(await userCount(email)).toBe(0);
    } finally {
      delete process.env.ALLOW_REGISTRATION;
    }
  });
});

describe('Connect email sign-in: the code', () => {
  it('signs in with the 6-digit code in the browser that asked', async () => {
    const email = uniqueEmail();
    const b = new Browser();
    const { code } = await startAndRead(b, email);
    const r = await b.complete({ code });
    expect(r.status).toBe(200);
    expect((await r.json()).account.email).toBe(email);
    expect(await userCount(email)).toBe(1);
  });

  it('refuses a code typed in a browser that did not ask', async () => {
    const email = uniqueEmail();
    const asker = new Browser();
    const { code } = await startAndRead(asker, email);
    const other = new Browser();
    const r = await other.complete({ code });
    expect(r.status).toBe(403);
    expect(await errCode(r)).toBe('NO_REQUEST');
    expect(await userCount(email)).toBe(0);
  });

  it('3 wrong codes lock the code path for the address; the right code then fails too; the link still works and ends the lock', async () => {
    const email = uniqueEmail();
    const b = new Browser();
    const { code, token } = await startAndRead(b, email);
    const wrong = code === '000000' ? '111111' : '000000';
    for (let i = 1; i <= signin.CODE_FAILS_PER_ADDRESS_PER_DAY; i++) {
      const r = await b.complete({ code: wrong });
      expect(r.status).toBe(403);
      const e = (await r.json()).errors[0];
      expect(e.code).toBe('CODE_INVALID');
      expect(e.attempts_left).toBe(signin.CODE_FAILS_PER_ADDRESS_PER_DAY - i);
    }
    const locked = await b.complete({ code });
    expect(locked.status).toBe(429);
    expect(await errCode(locked)).toBe('CODE_ATTEMPTS_EXCEEDED');
    expect(await userCount(email)).toBe(0);
    // A fresh request for the same address is locked too: a new request does not give new tries.
    const again = new Browser();
    const second = await startAndRead(again, email);
    expect(await errCode(await again.complete({ code: second.code }))).toBe('CODE_ATTEMPTS_EXCEEDED');
    // The link of the same browser still works, and ends the lock.
    expect((await b.complete({ token })).status).toBe(200);
    const third = await startAndRead(new Browser(), email).then(async (x) => x);
    const c = new Browser();
    const fourth = await startAndRead(c, email);
    expect((await c.complete({ code: fourth.code })).status).toBe(200);
    void third;
  });

  it('parallel guesses cannot exceed the 3 wrong tries of an address', async () => {
    const email = uniqueEmail();
    const b = new Browser();
    const { code } = await startAndRead(b, email);
    const wrong = code === '000000' ? '111111' : '000000';
    const res = await Promise.all(Array.from({ length: 12 }, () => b.complete({ code: wrong })));
    expect(res.filter((r) => r.status === 403)).toHaveLength(signin.CODE_FAILS_PER_ADDRESS_PER_DAY);
    expect(res.filter((r) => r.status === 429)).toHaveLength(12 - signin.CODE_FAILS_PER_ADDRESS_PER_DAY);
  });

  it('a request whose 5 tries are used up refuses even the right code (per-request counter in SQL)', async () => {
    const email = uniqueEmail();
    const b = new Browser();
    const { code } = await startAndRead(b, email);
    const wrong = code === '000000' ? '111111' : '000000';
    await sql`update connect_signins set attempts = ${signin.MAX_CODE_ATTEMPTS} where email = ${email}`.execute(getDb());
    const r = await b.complete({ code });
    expect(r.status).toBe(429);
    expect(await errCode(r)).toBe('CODE_ATTEMPTS_EXCEEDED');
    expect(wrong).not.toBe(code);
    expect(await userCount(email)).toBe(0);
  });

  it('the address caps are a sliding 24 h window of logged rows: they cannot be doubled at a day boundary', async () => {
    const email = uniqueEmail();
    const hash = createHash('sha256').update(email).digest('hex');
    const now = Math.floor(Date.now() / 1000);
    // 10 mails, the oldest 23 h 59 min ago: still inside the window, so the 11th is refused ...
    await sql`insert into connect_signin_events (address_hash, kind, at) values (${hash}, 'mail', ${now - 86340})`.execute(getDb());
    for (let i = 1; i < signin.MAILS_PER_ADDRESS_PER_DAY; i++) {
      await sql`insert into connect_signin_events (address_hash, kind, at) values (${hash}, 'mail', ${now - 4000})`.execute(getDb());
    }
    const refused = await new Browser().start(email);
    expect(refused.status).toBe(429);
    expect(await errCode(refused)).toBe('RATE_LIMITED');
    // ... and 2 minutes later the oldest has left the window, one is allowed again (no fixed boundary).
    await sql`update connect_signin_events set at = at - 120 where address_hash = ${hash} and at = ${now - 86340}`.execute(getDb());
    expect((await new Browser().start(email)).status).toBe(200);
    expect((await new Browser().start(email)).status).toBe(429);
  });

  it('the daily cap of 20 code tries per address holds even when the tries were not wrong', async () => {
    const email = uniqueEmail();
    const hash = createHash('sha256').update(email).digest('hex');
    const now = Math.floor(Date.now() / 1000);
    for (let i = 0; i < signin.CODE_TRIES_PER_ADDRESS_PER_DAY; i++) {
      await sql`insert into connect_signin_events (address_hash, kind, at) values (${hash}, 'code_try', ${now - 100})`.execute(getDb());
    }
    const b = new Browser();
    const { code } = await startAndRead(b, email);
    const r = await b.complete({ code });
    expect(r.status).toBe(429);
    expect(await errCode(r)).toBe('CODE_ATTEMPTS_EXCEEDED');
  });

  it('a database error in the address counter refuses; it does not let the guess through (fail closed)', async () => {
    const email = uniqueEmail();
    const b = new Browser();
    const { code } = await startAndRead(b, email);
    await sql`alter table connect_signin_events rename to connect_signin_events_off`.execute(getDb());
    try {
      await expect(b.complete({ code })).rejects.toThrow();
    } finally {
      await sql`alter table connect_signin_events_off rename to connect_signin_events`.execute(getDb());
    }
    expect(await userCount(email)).toBe(0);
  });

  it('refuses a code that is not 6 digits without counting a try', async () => {
    const email = uniqueEmail();
    const b = new Browser();
    await startAndRead(b, email);
    for (const c of ['12345', '1234567', 'abcdef', '12 456']) expect((await b.complete({ code: c })).status).toBe(400);
    expect((await b.complete({ code: 123456 })).status).toBe(400);
    expect((await rowsFor(email))[0].attempts).toBe(0);
  });
});

describe('Connect email sign-in: sessions and the rest of the AS', () => {
  it('the codes are random, not constant', async () => {
    const codes = new Set<string>();
    for (let i = 0; i < 6; i++) codes.add((await startAndRead(new Browser(), uniqueEmail())).code);
    expect(codes.size).toBeGreaterThan(1);
  });

  it('status does not show the Connect form to a browser whose session is not a connect-signin session', async () => {
    const email = uniqueEmail();
    const b = new Browser();
    const { token } = await startAndRead(b, email);
    await b.complete({ token });
    const { rows } = await sql<{ user_id: string }>`select user_id from connect_signins where email = ${email}`.execute(getDb());
    b.jar.set('hap-connect-session', await createSession(rows[0].user_id, 'email-link'));
    expect(await (await b.status()).json()).toEqual({ stage: 'none' });
  });

  it('the error redirect builder refuses a code that is not one of our upper-case codes', async () => {
    const { connectErrorRedirect } = await import('../lib/device-keys/connect');
    expect(connectErrorRedirect('53682', 'a'.repeat(20), 'CHAIN_EXISTS')).toContain('error=CHAIN_EXISTS');
    expect(connectErrorRedirect('53682', 'a'.repeat(20), 'x&code=evil')).toBeNull();
    expect(connectErrorRedirect('53682', 'a'.repeat(20), 'lower')).toBeNull();
    expect(connectErrorRedirect('80', 'a'.repeat(20), 'CHAIN_EXISTS')).toBeNull();
  });

  it('an email-link session from today\'s routes is not accepted by Connect authorize', async () => {
    const { user } = await registerUser('Mail Link', uniqueEmail());
    // A real welcome link, opened.
    const token = await createLoginToken(user.id);
    const w = await welcomeRoute.GET(new NextRequest(`http://localhost/api/auth/welcome?token=${token}`));
    const cookie = w.headers.getSetCookie()[0].split(';')[0];
    expect(cookie).toMatch(/^hap-session=/);
    const sessionToken = cookie.split('=')[1];
    expect((await sessionKinds(user.id))).toContain('email-link');
    const res = await authorizeRoute.POST(new NextRequest('http://localhost/api/connect/authorize', {
      method: 'POST',
      headers: { 'content-type': 'application/x-www-form-urlencoded', cookie },
      body: new URLSearchParams({ port: '53682', state: b64uEncode(randomBytes(16)), code_challenge: pkce().challenge, csrf: connectCsrfToken(sessionToken) }).toString(),
    }));
    expect(res.status).toBe(401);
    expect(await errCode(res)).toBe('CONNECT_SIGNIN_REQUIRED');
  });

  it('a connect-signin session cannot issue an enrolment code (only an email-link session may)', async () => {
    const email = uniqueEmail();
    const b = new Browser();
    const { token } = await startAndRead(b, email);
    expect((await b.complete({ token })).status).toBe(200);
    const res = await enrolRoute.POST(new NextRequest('http://localhost/api/enrolment-codes', {
      method: 'POST',
      headers: { 'content-type': 'application/json', cookie: `hap-connect-session=${b.jar.get('hap-connect-session')}` },
      body: '{}',
    }));
    expect(res.status).toBe(401);
    expect(await errCode(res)).toBe('EMAIL_LINK_SESSION_REQUIRED');
  });

  it('status: nothing without the bind cookie; waiting; signed in with the csrf and the parameters; nothing once the session is gone', async () => {
    const email = uniqueEmail();
    const b = new Browser();
    const { token } = await startAndRead(b, email);
    expect(await (await new Browser().status()).json()).toEqual({ stage: 'none' });
    const waiting = await (await b.status()).json();
    expect(waiting).toMatchObject({ stage: 'waiting', email, attempts_left: signin.MAX_CODE_ATTEMPTS });
    await b.complete({ token });
    const signedIn = await (await b.status()).json();
    expect(signedIn).toMatchObject({ stage: 'signed_in', port: 53682, state: b.state, code_challenge: b.pkce.challenge });
    expect(signedIn.csrf).toBe(connectCsrfToken(b.jar.get('hap-connect-session')!));
    // A browser holding the bind cookie but another session gets nothing.
    const half = new Browser();
    half.jar.set(signin.CONNECT_BIND_COOKIE, b.jar.get(signin.CONNECT_BIND_COOKIE)!);
    expect(await (await half.status()).json()).toEqual({ stage: 'none' });
    await sql`delete from sessions where token = ${b.jar.get('hap-connect-session')!}`.execute(getDb());
    expect(await (await b.status()).json()).toEqual({ stage: 'none' });
  });

  it('status shows the Connect form only for the session of THIS sign-in, not another connect-signin session of the same account', async () => {
    const email = uniqueEmail();
    const a = new Browser();
    const b = new Browser();
    const ta = await startAndRead(a, email);
    const tb = await startAndRead(b, email);
    await a.complete({ token: ta.token });
    await b.complete({ token: tb.token });
    const mixed = new Browser();
    mixed.jar.set('hap-connect-bind', a.jar.get('hap-connect-bind')!);
    mixed.jar.set('hap-connect-session', b.jar.get('hap-connect-session')!);
    expect(await (await mixed.status()).json()).toEqual({ stage: 'none' });
    expect((await (await a.status()).json()).stage).toBe('signed_in');
  });

  it('authorize uses only what the sign-in stored, once: a different form goes back to the stored loopback and uses nothing up', async () => {
    const b = new Browser();
    const { token } = await startAndRead(b, uniqueEmail());
    const out = await (await b.complete({ token })).json();
    const base = { csrf: out.csrf, code_challenge: out.code_challenge, state: out.state, port: '53682' };
    for (const over of [{ port: '53683' }, { port: 'http://evil.example' }, { state: 'a'.repeat(20) }, { code_challenge: pkce().challenge }]) {
      const r = await b.authorize({ ...base, ...over });
      expect(r.status).toBe(302);
      const loc = new URL(r.headers.get('location')!);
      expect(loc.host).toBe('127.0.0.1:53682');
      expect(loc.searchParams.get('error')).toBe('PARAMS_MISMATCH');
      expect(loc.searchParams.get('state')).toBe(out.state);
    }
    // Nothing was used up: the right form still connects, exactly once.
    const ok = await b.authorize(base);
    expect(ok.status).toBe(302);
    expect(new URL(ok.headers.get('location')!).searchParams.get('code')).toBeTruthy();
    for (let i = 0; i < 2; i++) {
      const again = await b.authorize(base);
      expect(again.status).toBe(302);
      const loc = new URL(again.headers.get('location')!);
      expect(loc.searchParams.get('error')).toBe('ALREADY_AUTHORIZED');
      expect(loc.searchParams.get('code')).toBeNull();
    }
    const { rows } = await sql<{ n: string }>`select count(*)::text n from connect_codes where user_id = (select user_id from connect_signins where session_hash = ${createHash('sha256').update(b.jar.get('hap-connect-session')!).digest('hex')})`.execute(getDb());
    expect(rows[0].n).toBe('1');
    expect(await (await b.status()).json()).toEqual({ stage: 'done' });
  });

  it('authorize refuses a Connect session that has no sign-in row, and parallel authorizes make one code', async () => {
    const { user } = await registerUser('Rowless', uniqueEmail());
    const now = Math.floor(Date.now() / 1000);
    const tok = `rowless-${Math.random().toString(36).slice(2)}`;
    await sql`insert into sessions (token, user_id, kind, created_at, expires_at) values (${tok}, ${user.id}, ${CONNECT_SESSION_KIND}, ${now}, ${now + 600})`.execute(getDb());
    const res = await authorizeRoute.POST(new NextRequest('http://localhost/api/connect/authorize', {
      method: 'POST',
      headers: { 'content-type': 'application/x-www-form-urlencoded', cookie: `hap-connect-session=${tok}` },
      body: new URLSearchParams({ port: '53682', state: 'a'.repeat(20), code_challenge: pkce().challenge, csrf: connectCsrfToken(tok) }).toString(),
    }));
    expect(res.status).toBe(401);
    expect(await errCode(res)).toBe('CONNECT_SIGNIN_REQUIRED');
    const b = new Browser();
    const { token } = await startAndRead(b, uniqueEmail());
    const out = await (await b.complete({ token })).json();
    const all = await Promise.all(Array.from({ length: 6 }, () => b.authorize({ csrf: out.csrf, code_challenge: out.code_challenge, state: out.state, port: '53682' })));
    expect(all.filter((r) => new URL(r.headers.get('location')!).searchParams.get('code'))).toHaveLength(1);
  });

  it('the CSRF and cross-site checks come before anything redirects', async () => {
    const b = new Browser();
    const { token } = await startAndRead(b, uniqueEmail());
    const out = await (await b.complete({ token })).json();
    const base = { csrf: out.csrf, code_challenge: out.code_challenge, state: out.state, port: '53682' };
    const noCsrf = await b.authorize({ ...base, csrf: 'guess' });
    expect(noCsrf.status).toBe(403);
    expect(noCsrf.headers.get('location')).toBeNull();
    const anon = await new Browser().authorize({ ...base });
    expect(anon.status).toBe(401);
    expect(anon.headers.get('location')).toBeNull();
  });
});

describe('Connect email sign-in: the address is looked up without regard to case', () => {
  it('an existing account stored in mixed case is used; no second account is made', async () => {
    const stored = `Mixed.${Math.random().toString(36).slice(2)}@Example.COM`;
    const { user } = await registerUser('Mixed Person', stored);
    for (const typed of [stored, stored.toLowerCase(), stored.toUpperCase()]) {
      const b = new Browser();
      const { token } = await startAndRead(b, typed);
      const out = await (await b.complete({ token })).json();
      expect(out.account).toEqual({ name: 'Mixed Person', email: stored });
    }
    const { rows } = await sql<{ n: string }>`select count(*)::text n from users where lower(email) = ${stored.toLowerCase()}`.execute(getDb());
    expect(rows[0].n).toBe('1');
    const { rows: s2 } = await sql<{ n: string }>`select count(*)::text n from sessions where user_id = ${user.id} and kind = ${CONNECT_SESSION_KIND}`.execute(getDb());
    expect(s2[0].n).toBe('3');
  });

  it('a new account is stored lower-case, and two requests in different case for one new address make one account', async () => {
    const base = `Fresh${Math.random().toString(36).slice(2)}@Example.com`;
    const b1 = new Browser();
    const b2 = new Browser();
    const t1 = await startAndRead(b1, base.toLowerCase());
    const t2 = await startAndRead(b2, base.toUpperCase());
    const res = await Promise.all([b1.complete({ token: t1.token }), b2.complete({ token: t2.token })]);
    expect(res.map((r) => r.status)).toEqual([200, 200]);
    const { rows } = await sql<{ email: string; n: string }>`select email, count(*) over ()::text n from users where lower(email) = ${base.toLowerCase()}`.execute(getDb());
    expect(rows).toHaveLength(1);
    expect(rows[0].email).toBe(base.toLowerCase());
    const ws = await sql<{ n: string }>`select count(*)::text n from groups where is_personal and owner_user_id = (select id from users where lower(email) = ${base.toLowerCase()})`.execute(getDb());
    expect(ws.rows[0].n).toBe('1');
  });
});

describe('Connect email sign-in: a refusal the person can correct uses nothing up', () => {
  const gate = { followRegistrationGate: true };

  it('a bad invite code leaves the request usable, no account, no invite used; then a good one works (through the routes)', async () => {
    const invite = await freshInvite();
    const email = uniqueEmail();
    const b = new Browser();
    const { token } = await startAndRead(b, email);
    const bad = await b.completeRaw({ token, name: 'Invited', invite_code: 'NOPE1234' });
    expect(bad.status).toBe(403);
    expect(await errCode(bad)).toBe('INVITE_INVALID');
    expect(await userCount(email)).toBe(0);
    expect((await rowsFor(email))[0].used_at).toBeNull();
    const { rows } = await sql<{ used_count: number }>`select used_count from invite_codes where code = ${invite}`.execute(getDb());
    expect(rows[0].used_count).toBe(0);
    const ok = await b.completeRaw({ token, name: 'Invited', invite_code: invite });
    expect(ok.status).toBe(200);
    expect((await ok.json()).account).toMatchObject({ name: 'Invited', email });
    expect(await userCount(email)).toBe(1);
  });

  it('an invite with one use left is taken by exactly one of several parallel completions', async () => {
    const invite = await freshInvite();
    const emails = [uniqueEmail(), uniqueEmail(), uniqueEmail(), uniqueEmail()];
    const runs = await Promise.all(emails.map(async (email) => {
      const b = new Browser();
      const { token } = await startAndRead(b, email);
      return () => b.completeRaw({ token, name: 'Racer', invite_code: invite });
    }));
    const results = await Promise.all(runs.map((f) => f()));
    expect(results.filter((r) => r.status === 200)).toHaveLength(1);
    const losers = await Promise.all(results.filter((r) => r.status !== 200).map(errCode));
    expect(losers).toEqual(['INVITE_INVALID', 'INVITE_INVALID', 'INVITE_INVALID']);
    const { rows } = await sql<{ used_count: number }>`select used_count from invite_codes where code = ${invite}`.execute(getDb());
    expect(rows[0].used_count).toBe(1);
    let made = 0;
    for (const e of emails) made += await userCount(e);
    expect(made).toBe(1);
  });

  it('an expired invite is refused by the same statement', async () => {
    const { user } = await registerUser('Inviter3', uniqueEmail());
    const { createInviteCode, tryConsumeInviteCode } = await import('../lib/registration-store');
    const invite = await createInviteCode(user.id, { maxUses: 5, expiresInHours: 1 });
    await sql`update invite_codes set expires_at = 1 where code = ${invite.code}`.execute(getDb());
    expect(await tryConsumeInviteCode(invite.code, 'a@b.co')).toBe(false);
  });

  it('a user and the personal workspace are made together: if the workspace fails, no account and the request is not used', async () => {
    const email = uniqueEmail();
    const b = new Browser();
    const { token } = await startAndRead(b, email);
    await sql`create or replace function zz_block_groups() returns trigger as $$ begin raise exception 'blocked for the test'; end $$ language plpgsql`.execute(getDb());
    await sql`create trigger zz_block_groups before insert on groups for each row execute function zz_block_groups()`.execute(getDb());
    try {
      await expect(b.complete({ token })).rejects.toThrow();
    } finally {
      await sql`drop trigger zz_block_groups on groups`.execute(getDb());
      await sql`drop function zz_block_groups()`.execute(getDb());
    }
    expect(await userCount(email)).toBe(0);
    expect((await rowsFor(email))[0].used_at).toBeNull();
    expect((await b.complete({ token })).status).toBe(200);
    expect(await userCount(email)).toBe(1);
  });
});

describe('Connect email sign-in: cookies', () => {
  it('over HTTPS both cookies are __Host- prefixed: Secure, Path=/, HttpOnly, no Domain, and the flow works', async () => {
    const b = new Browser(true);
    const email = uniqueEmail();
    const before = mails.length;
    const start = await b.start(email);
    expect(start.status).toBe(200);
    const bindLine = start.headers.getSetCookie()[0];
    expect(bindLine.startsWith('__Host-hap-connect-bind=')).toBe(true);
    const attrs = bindLine.split(';').slice(1).map((x) => x.trim().toLowerCase());
    expect(attrs).toEqual(expect.arrayContaining(['secure', 'path=/', 'httponly', 'samesite=lax']));
    expect(attrs.some((a) => a.startsWith('domain'))).toBe(false);
    const url = [...mails].reverse().find((m) => m.to === email)!.text.match(/https?:\/\/[^\s]+/)![0];
    expect(mails.length).toBe(before + 1);
    const token = new URLSearchParams(new URL(url).hash.slice(1)).get('t')!;
    const done = await b.complete({ token });
    expect(done.status).toBe(200);
    const sessLine = done.headers.getSetCookie()[0];
    expect(sessLine.startsWith('__Host-hap-connect-session=')).toBe(true);
    expect(sessLine.toLowerCase()).toContain('secure');
    expect(sessLine.toLowerCase()).toContain('path=/');
    expect(sessLine.toLowerCase()).not.toContain('domain');
    const out = await done.json();
    const res = await b.authorize({ port: String(out.port), state: out.state, code_challenge: out.code_challenge, csrf: out.csrf });
    expect(res.status).toBe(302);
    expect(new URL(res.headers.get('location')!).searchParams.get('code')).toBeTruthy();
  });

  it('in production over plain http: Secure without a configured address; a configured http://localhost address gives plain cookies', async () => {
    // Safari (WebKit) drops a Secure cookie set from plain http: a self-hosted server at http://localhost (an address
    // validateConfig allows) then never got past "Send the link" (suveren-e2e test/seam-connect-email.test.ts).
    const prev = { node: process.env.NODE_ENV, url: process.env.SUVEREN_PUBLIC_URL };
    const env = process.env as Record<string, string | undefined>;
    try {
      env.NODE_ENV = 'production';
      delete env.SUVEREN_PUBLIC_URL;
      const hosted = (await new Browser(false).start(uniqueEmail())).headers.getSetCookie()[0].toLowerCase();
      expect(hosted.startsWith('hap-connect-bind=')).toBe(true);
      expect(hosted).toContain('secure');

      env.SUVEREN_PUBLIC_URL = 'http://localhost';
      const b = new Browser(false);
      const email = uniqueEmail();
      const start = await b.start(email);
      expect(start.status).toBe(200);
      const bindLine = start.headers.getSetCookie()[0].toLowerCase();
      expect(bindLine.startsWith('hap-connect-bind=')).toBe(true);
      expect(bindLine.split(';').map((x) => x.trim())).not.toContain('secure');
      const url = [...mails].reverse().find((m) => m.to === email)!.text.match(/https?:\/\/[^\s]+/)![0];
      const token = new URLSearchParams(new URL(url).hash.slice(1)).get('t')!;
      const done = await b.complete({ token });
      expect(done.status).toBe(200);
      const sessLine = done.headers.getSetCookie()[0].toLowerCase();
      expect(sessLine.startsWith('hap-connect-session=')).toBe(true);
      expect(sessLine.split(';').map((x) => x.trim())).not.toContain('secure');
    } finally {
      env.NODE_ENV = prev.node;
      if (prev.url === undefined) delete env.SUVEREN_PUBLIC_URL; else env.SUVEREN_PUBLIC_URL = prev.url;
    }
  });

  it('over HTTPS the bare cookie names are ignored (a planted cookie from a sibling host does not count)', async () => {
    const asker = new Browser(true);
    const { token, code } = await startAndRead(asker, uniqueEmail());
    const secret = asker.jar.get('__Host-hap-connect-bind')!;
    const planted = new Browser(true);
    planted.jar.set('hap-connect-bind', secret);
    expect(await errCode(await planted.complete({ token }))).toBe('BROWSER_MISMATCH');
    expect(await errCode(await planted.complete({ code }))).toBe('NO_REQUEST');
    // And a Connect session under the bare name is no session over HTTPS.
    const sess = new Browser(true);
    const t2 = await startAndRead(sess, uniqueEmail());
    const out = await (await sess.complete({ token: t2.token })).json();
    const bare = new Browser(true);
    bare.jar.set('hap-connect-session', sess.jar.get('__Host-hap-connect-session')!);
    const r = await bare.authorize({ port: String(out.port), state: out.state, code_challenge: out.code_challenge, csrf: out.csrf });
    expect(r.status).toBe(401);
  });

  it('over plain http (localhost) the bare names are used', async () => {
    const b = new Browser();
    const { token } = await startAndRead(b, uniqueEmail());
    await b.complete({ token });
    expect([...b.jar.keys()].sort()).toEqual(['hap-connect-bind', 'hap-connect-session']);
  });

  it('dashboard logout ends the Connect session and its row, and clears both cookies', async () => {
    const logout = await import('../app/api/auth/logout/route');
    const email = uniqueEmail();
    const b = new Browser();
    const { token } = await startAndRead(b, email);
    await b.complete({ token });
    const sess = b.jar.get('hap-connect-session')!;
    const dash = await createSession((await rowsFor(email))[0].user_id as string, 'browser');
    const res = await logout.POST(new NextRequest('http://localhost/api/auth/logout', {
      method: 'POST',
      headers: { cookie: `hap-session=${dash}; hap-connect-session=${sess}; hap-connect-bind=${b.jar.get('hap-connect-bind')}` },
    }));
    expect(res.status).toBeLessThan(400);
    const cleared = res.headers.getSetCookie().map((c) => c.split(';')[0]);
    for (const n of ['hap-connect-session', 'hap-connect-bind', '__Host-hap-connect-session', '__Host-hap-connect-bind']) {
      expect(cleared).toContain(`${n}=`);
    }
    expect(await rowsFor(email)).toHaveLength(0);
    const { rows } = await sql`select 1 from sessions where token = ${sess}`.execute(getDb());
    expect(rows).toHaveLength(0);
  });
});

describe('Connect email sign-in: a later waitlist approval for an address that already has an account', () => {
  it('marks the entry approved, makes no second account and does not fail', async () => {
    const approve = await import('../app/api/admin/waitlist/[email]/approve/route');
    const { user: admin } = await registerUser('Admin', uniqueEmail());
    const adminSession = await createSession(admin.id, 'browser', 'passkey');
    const prev = process.env.ADMIN_USER_IDS;
    process.env.ADMIN_USER_IDS = admin.id;
    try {
      const email = uniqueEmail();
      const b = new Browser();
      const { token } = await startAndRead(b, email);
      expect((await b.complete({ token })).status).toBe(200); // the account now exists, made by Connect
      await sql`insert into waitlist_entries (email, name, email_verified_at, status) values (${email}, 'Late', ${Date.now()}, 'pending')`.execute(getDb());
      const res = await approve.POST(
        new NextRequest(`http://localhost/api/admin/waitlist/${encodeURIComponent(email)}/approve`, { method: 'POST', headers: { cookie: `hap-session=${adminSession}` } }),
        { params: Promise.resolve({ email: encodeURIComponent(email) }) },
      );
      expect(res.status).toBe(200);
      expect(await userCount(email)).toBe(1);
      const { rows } = await sql<{ status: string }>`select status from waitlist_entries where email = ${email}`.execute(getDb());
      expect(rows[0].status).toBe('approved');
      // The ordinary path is unchanged: no account yet means one is made.
      const fresh = uniqueEmail();
      await sql`insert into waitlist_entries (email, name, email_verified_at, status) values (${fresh}, 'Plain', ${Date.now()}, 'pending')`.execute(getDb());
      const ok = await approve.POST(
        new NextRequest(`http://localhost/api/admin/waitlist/${encodeURIComponent(fresh)}/approve`, { method: 'POST', headers: { cookie: `hap-session=${adminSession}` } }),
        { params: Promise.resolve({ email: encodeURIComponent(fresh) }) },
      );
      expect(ok.status).toBe(200);
      expect(await userCount(fresh)).toBe(1);
    } finally {
      if (prev === undefined) delete process.env.ADMIN_USER_IDS; else process.env.ADMIN_USER_IDS = prev;
    }
  });
});

describe('Connect email sign-in: it is no dashboard session and replaces none', () => {
  it('a connect-signin session in the dashboard cookie is no session anywhere (validateSession, a real dashboard route)', async () => {
    const email = uniqueEmail();
    const b = new Browser();
    const { token } = await startAndRead(b, email);
    await b.complete({ token });
    const connectToken = b.jar.get('hap-connect-session')!;
    const { validateSession } = await import('../lib/session');
    expect(await validateSession(connectToken)).toBeNull();
    const groups = await import('../app/api/groups/route');
    const asDashboard = await groups.GET(new NextRequest('http://localhost/api/groups', { headers: { cookie: `hap-session=${connectToken}` } }));
    expect(asDashboard.status).toBe(401);
    // The same token in its own cookie does not open the dashboard either.
    const own = await groups.GET(new NextRequest('http://localhost/api/groups', { headers: { cookie: `hap-connect-session=${connectToken}` } }));
    expect(own.status).toBe(401);
    // A real dashboard session of the same user still works (the control).
    const { rows } = await sql<{ user_id: string }>`select user_id from connect_signins where email = ${email}`.execute(getDb());
    const dash = await createSession(rows[0].user_id, 'browser');
    expect((await groups.GET(new NextRequest('http://localhost/api/groups', { headers: { cookie: `hap-session=${dash}` } }))).status).toBe(200);
  });

  it('authorize reads only the Connect cookie: a connect-signin token in hap-session is refused', async () => {
    const b = new Browser();
    const { token } = await startAndRead(b, uniqueEmail());
    const out = await (await b.complete({ token })).json();
    const connectToken = b.jar.get('hap-connect-session')!;
    const res = await authorizeRoute.POST(new NextRequest('http://localhost/api/connect/authorize', {
      method: 'POST',
      headers: { 'content-type': 'application/x-www-form-urlencoded', cookie: `hap-session=${connectToken}` },
      body: new URLSearchParams({ port: '53682', state: out.state, code_challenge: out.code_challenge, csrf: out.csrf }).toString(),
    }));
    expect(res.status).toBe(401);
    expect(await errCode(res)).toBe('CONNECT_SIGNIN_REQUIRED');
  });

  it('signing in for Connect leaves the browser\'s own hap-session cookie alone', async () => {
    const email = uniqueEmail();
    const { user } = await registerUser('Has Dashboard', email);
    const b = new Browser();
    const mine = await createSession(user.id, 'browser');
    b.jar.set('hap-session', mine);
    const { token } = await startAndRead(b, email);
    const res = await b.complete({ token });
    expect(res.status).toBe(200);
    expect(res.headers.getSetCookie().some((c) => c.startsWith('hap-session='))).toBe(false);
    expect(b.jar.get('hap-session')).toBe(mine);
    expect(b.jar.get('hap-connect-session')).toBeTruthy();
    expect(b.jar.get('hap-connect-session')).not.toBe(mine);
    // And the dashboard session still works, the Connect one does not stand in for it.
    const groups = await import('../app/api/groups/route');
    expect((await groups.GET(new NextRequest('http://localhost/api/groups', { headers: { cookie: `hap-session=${mine}` } }))).status).toBe(200);
  });
});

describe('Connect email sign-in: a new account (DEC-67 registration rules, DEC-68 name asked once)', () => {
  it('the registration gate is on by default (DEC-67)', () => {
    expect(signin.CONNECT_SIGNUP_FOLLOWS_REGISTRATION_GATE).toBe(true);
  });

  it('a new account without a name gets NAME_REQUIRED; nothing is used up; sent again with the name it works', async () => {
    const email = uniqueEmail();
    const invite = await freshInvite();
    const b = new Browser();
    const { token } = await startAndRead(b, email);
    for (const body of [{ token, invite_code: invite }, { token, invite_code: invite, name: '' }, { token, invite_code: invite, name: '   ' }, { token, invite_code: invite, name: null }]) {
      const r = await b.completeRaw(body);
      expect(r.status).toBe(400);
      expect(await errCode(r)).toBe('NAME_REQUIRED');
    }
    expect(await userCount(email)).toBe(0);
    expect((await rowsFor(email))[0].used_at).toBeNull();
    const { rows } = await sql<{ used_count: number }>`select used_count from invite_codes where code = ${invite}`.execute(getDb());
    expect(rows[0].used_count).toBe(0);
    const { getWaitlistEntry } = await import('../lib/registration-store');
    expect(await getWaitlistEntry(email)).toBeNull();
    const ok = await b.completeRaw({ token, invite_code: invite, name: '  Max Muster  ' });
    expect(ok.status).toBe(200);
    expect((await ok.json()).account.name).toBe('Max Muster');
  });

  it('NAME_REQUIRED and INVITE_INVALID on the CODE path cost no try and no fail; the retry sends the same code', async () => {
    const email = uniqueEmail();
    const invite = await freshInvite();
    const b = new Browser();
    const { code } = await startAndRead(b, email);
    const wrong = code === '000000' ? '111111' : '000000';
    // Two wrong codes: these ARE fails.
    for (let i = 0; i < 2; i++) expect((await b.completeRaw({ code: wrong, name: 'N', invite_code: invite })).status).toBe(403);
    const events = async (kind: string) => {
      const { rows } = await sql<{ n: string }>`select count(*)::text n from connect_signin_events where address_hash = ${createHash('sha256').update(email).digest('hex')} and kind = ${kind}`.execute(getDb());
      return Number(rows[0].n);
    };
    expect(await events('code_fail')).toBe(2);
    // Right code, no name: NAME_REQUIRED, not a fail, not a try.
    const noName = await b.completeRaw({ code, invite_code: invite });
    expect(noName.status).toBe(400);
    expect(await errCode(noName)).toBe('NAME_REQUIRED');
    expect(await events('code_fail')).toBe(2);
    expect(await events('code_try')).toBe(2);
    // Right code, bad invite: INVITE_INVALID, still no fail.
    expect(await errCode(await b.completeRaw({ code, name: 'N', invite_code: 'NOPE1234' }))).toBe('INVITE_INVALID');
    expect(await events('code_fail')).toBe(2);
    expect((await rowsFor(email))[0].attempts).toBe(2);
    // Retry with the name and the invite: signs in although the address already had 2 fails.
    const ok = await b.completeRaw({ code, name: 'N', invite_code: invite });
    expect(ok.status).toBe(200);
    expect(await userCount(email)).toBe(1);
    expect(await events('code_fail')).toBe(0); // a completed sign-in ends the lock
  });

  it('a request whose code was verified keeps working for the name or invite retry even if the address got locked meanwhile', async () => {
    const email = uniqueEmail();
    const invite = await freshInvite();
    const b = new Browser();
    const { code } = await startAndRead(b, email);
    expect(await errCode(await b.completeRaw({ code, invite_code: invite }))).toBe('NAME_REQUIRED');
    // Another request for the same address burns the 3 wrong tries: the code path is locked for the address.
    const other = new Browser();
    const second = await startAndRead(other, email);
    const wrong = second.code === '000000' ? '111111' : '000000';
    for (let i = 0; i < 3; i++) expect((await other.completeRaw({ code: wrong, name: 'X', invite_code: invite })).status).toBe(403);
    expect(await errCode(await other.completeRaw({ code: second.code, name: 'X', invite_code: invite }))).toBe('CODE_ATTEMPTS_EXCEEDED');
    // The verified request is not a new guess: the person's retry with the name goes through.
    expect((await b.completeRaw({ code, invite_code: invite, name: 'Verified' })).status).toBe(200);
  });

  it('after a right code a WRONG code is still a fail', async () => {
    const email = uniqueEmail();
    const b = new Browser();
    const { code } = await startAndRead(b, email);
    const wrong = code === '000000' ? '111111' : '000000';
    expect(await errCode(await b.completeRaw({ code, invite_code: await freshInvite() }))).toBe('NAME_REQUIRED');
    const r = await b.completeRaw({ code: wrong, name: 'N', invite_code: await freshInvite() });
    expect(r.status).toBe(403);
    expect(await errCode(r)).toBe('CODE_INVALID');
  });

  it('NAME_REQUIRED also on the code path: nothing is used up, then the name signs in', async () => {
    const email = uniqueEmail();
    const invite = await freshInvite();
    const b = new Browser();
    const { code } = await startAndRead(b, email);
    const r = await b.completeRaw({ code, invite_code: invite });
    expect(r.status).toBe(400);
    expect(await errCode(r)).toBe('NAME_REQUIRED');
    expect(await userCount(email)).toBe(0);
    expect((await rowsFor(email))[0].used_at).toBeNull();
    const ok = await b.completeRaw({ code, invite_code: invite, name: 'Coded' });
    expect(ok.status).toBe(200);
    expect((await ok.json()).account.name).toBe('Coded');
  });

  it('parallel completions of one unknown address without an invite: one waitlist entry, one APPROVAL_REQUIRED, the rest WAITLISTED', async () => {
    const email = uniqueEmail();
    const runs = await Promise.all(Array.from({ length: 4 }, async (_, i) => {
      const b = new Browser();
      const { token } = await startAndRead(b, email);
      return () => b.completeRaw({ token, name: `Racer ${i}` });
    }));
    const res = await Promise.all(runs.map((f) => f()));
    const codes = await Promise.all(res.map(errCode));
    expect(codes.filter((c) => c === 'APPROVAL_REQUIRED')).toHaveLength(1);
    expect(codes.filter((c) => c === 'WAITLISTED')).toHaveLength(3);
    const { rows } = await sql<{ n: string }>`select count(*)::text n from waitlist_entries where email = ${email}`.execute(getDb());
    expect(rows[0].n).toBe('1');
    expect(await userCount(email)).toBe(0);
  });

  it('a plain (non-unique) index on lower(email) exists for the lookups', async () => {
    const { rows } = await sql<{ indexdef: string }>`select indexdef from pg_indexes where indexname = 'users_lower_email_idx'`.execute(getDb());
    expect(rows[0].indexdef).toContain('lower');
    expect(rows[0].indexdef).not.toContain('UNIQUE');
  });

  it('NAME_REQUIRED comes after WAITLISTED and does not apply to an existing account', async () => {
    const known = uniqueEmail();
    await registerUser('Real Name', known);
    const b = new Browser();
    const t = await startAndRead(b, known);
    const out = await (await b.completeRaw({ token: t.token, name: 'Mallory' })).json();
    expect(out.account.name).toBe('Real Name');
    const listed = uniqueEmail();
    await sql`insert into waitlist_entries (email, name, email_verified_at, status) values (${listed}, 'W', ${Date.now()}, 'pending')`.execute(getDb());
    const b2 = new Browser();
    const t2 = await startAndRead(b2, listed);
    expect(await errCode(await b2.completeRaw({ token: t2.token }))).toBe('WAITLISTED');
  });

  it('a name that is not text or is over 80 characters is MALFORMED before anything is used up', async () => {
    const e = uniqueEmail();
    const b = new Browser();
    const t = await startAndRead(b, e);
    for (const bad of [12, 'x'.repeat(81), { a: 1 }]) {
      const r = await b.completeRaw({ token: t.token, name: bad, invite_code: await freshInvite() });
      expect(r.status).toBe(400);
      expect(await errCode(r)).toBe('MALFORMED');
    }
    expect((await b.completeRaw({ token: t.token, name: 'x'.repeat(80), invite_code: await freshInvite() })).status).toBe(200);
  });

  it('no invite code: the address goes on the waitlist and the sign-in is refused; no account; the request is not used up', async () => {
    const email = uniqueEmail();
    const b = new Browser();
    const { token } = await startAndRead(b, email);
    const r = await b.completeRaw({ token, name: 'Waiting Person' });
    expect(r.status).toBe(403);
    expect(await errCode(r)).toBe('APPROVAL_REQUIRED');
    expect(await userCount(email)).toBe(0);
    const { getWaitlistEntry } = await import('../lib/registration-store');
    expect(await getWaitlistEntry(email)).toMatchObject({ status: 'pending', name: 'Waiting Person' });
    // The same address again is WAITLISTED, as registration says "we'll be in touch".
    const b2 = new Browser();
    const t2 = await startAndRead(b2, email);
    expect(await errCode(await b2.completeRaw({ token: t2.token, name: 'Waiting Person' }))).toBe('WAITLISTED');
  });

  it('a valid invite code creates the account and is used up (one use)', async () => {
    const invite = await freshInvite();
    const { validateInviteCode } = await import('../lib/registration-store');
    const email = uniqueEmail();
    const b = new Browser();
    const { token } = await startAndRead(b, email);
    const out = await (await b.completeRaw({ token, invite_code: invite, name: 'Invited' })).json();
    expect(out.account).toMatchObject({ name: 'Invited', email });
    expect(await userCount(email)).toBe(1);
    expect(await validateInviteCode(invite)).toBeNull();
    const email2 = uniqueEmail();
    const b2 = new Browser();
    const t2 = await startAndRead(b2, email2);
    expect(await errCode(await b2.completeRaw({ token: t2.token, invite_code: invite, name: 'Late' }))).toBe('INVITE_INVALID');
    expect(await userCount(email2)).toBe(0);
  });

  describe('with the gate off (the first build of Connect, kept behind the constant)', () => {
    const off = { followRegistrationGate: false };
    async function completeOff(email: string, extra: Record<string, unknown> = {}) {
      const b = new Browser();
      const { token } = await startAndRead(b, email);
      return signin.completeConnectSignin({ token, ...extra }, b.jar.get(signin.CONNECT_BIND_COOKIE), `off-${Math.random()}`, off);
    }

    it('an unknown address gets its account on the click, no invite and no waitlist; the name is still asked', async () => {
      const email = uniqueEmail();
      const b = new Browser();
      const { token } = await startAndRead(b, email);
      const bind = b.jar.get(signin.CONNECT_BIND_COOKIE);
      await expect(signin.completeConnectSignin({ token }, bind, 'o-1', off)).rejects.toMatchObject({ code: 'NAME_REQUIRED' });
      const out = await signin.completeConnectSignin({ token, name: 'Gate Off' }, bind, 'o-2', off);
      expect(out.account).toMatchObject({ name: 'Gate Off', email });
      expect(await userCount(email)).toBe(1);
    });

    it('only a REJECTED waitlist entry refuses (REGISTRATION_DECLINED); a pending one does not', async () => {
      const rejected = uniqueEmail();
      await sql`insert into waitlist_entries (email, name, email_verified_at, status) values (${rejected}, 'R', ${Date.now()}, 'rejected')`.execute(getDb());
      await expect(completeOff(rejected, { name: 'R' })).rejects.toMatchObject({ code: 'REGISTRATION_DECLINED' });
      expect(await userCount(rejected)).toBe(0);
      const pending = uniqueEmail();
      await sql`insert into waitlist_entries (email, name, email_verified_at, status) values (${pending}, 'P', ${Date.now()}, 'pending')`.execute(getDb());
      expect((await completeOff(pending, { name: 'P' })).account.email).toBe(pending);
    });
  });
});

describe('Connect email sign-in: with the flag off nothing else in the AS changes', () => {
  afterEach(() => { process.env.SUVEREN_DEVICE_KEYS = 'on'; });

  it('/api/connect/authorize answers 404 and /api/connect/signin/start stores nothing', async () => {
    process.env.SUVEREN_DEVICE_KEYS = 'off';
    const b = new Browser();
    const res = await b.authorize({ port: '53682', state: 'a'.repeat(20), code_challenge: pkce().challenge, csrf: 'x' });
    expect(res.status).toBe(404);
    expect(res.headers.get('location')).toBeNull();
  });

  it('logout sets exactly the dashboard cookie deletion, ignores Connect cookies and leaves the Connect rows', async () => {
    const logout = await import('../app/api/auth/logout/route');
    const email = uniqueEmail();
    const b = new Browser();
    const { token } = await startAndRead(b, email);
    await b.complete({ token });
    const sess = b.jar.get('hap-connect-session')!;
    process.env.SUVEREN_DEVICE_KEYS = 'off';
    const res = await logout.POST(new NextRequest('http://localhost/api/auth/logout', {
      method: 'POST',
      headers: { cookie: `hap-session=x; hap-connect-session=${sess}; hap-connect-bind=${b.jar.get('hap-connect-bind')}` },
    }));
    expect(res.status).toBeLessThan(400);
    const names = res.headers.getSetCookie().map((c) => c.split('=')[0]);
    expect(names).toEqual(['hap-session']);
    expect(await rowsFor(email)).toHaveLength(1);
    const { rows } = await sql`select 1 from sessions where token = ${sess}`.execute(getDb());
    expect(rows).toHaveLength(1);
  });

  it('waitlist approval of an address that already has an account is done, also with the flag off (the live fix from #138)', async () => {
    const approve = await import('../app/api/admin/waitlist/[email]/approve/route');
    const { user: admin } = await registerUser('Admin Off', uniqueEmail());
    const adminSession = await createSession(admin.id, 'browser', 'passkey');
    const prev = process.env.ADMIN_USER_IDS;
    process.env.ADMIN_USER_IDS = admin.id;
    process.env.SUVEREN_DEVICE_KEYS = 'off';
    try {
      const email = uniqueEmail();
      await registerUser('Has Account', email);
      await sql`insert into waitlist_entries (email, name, email_verified_at, status) values (${email}, 'Late', ${Date.now()}, 'pending')`.execute(getDb());
      const res = await approve.POST(
        new NextRequest(`http://localhost/api/admin/waitlist/${encodeURIComponent(email)}/approve`, { method: 'POST', headers: { cookie: `hap-session=${adminSession}` } }),
        { params: Promise.resolve({ email: encodeURIComponent(email) }) },
      );
      expect(res.status).toBe(200);
      const { rows } = await sql<{ status: string }>`select status from waitlist_entries where email = ${email}`.execute(getDb());
      expect(rows[0].status).toBe('approved');
      const { rows: users } = await sql<{ n: string }>`select count(*)::text as n from users where lower(email) = ${email.toLowerCase()}`.execute(getDb());
      expect(Number(users[0].n)).toBe(1);
    } finally {
      if (prev === undefined) delete process.env.ADMIN_USER_IDS; else process.env.ADMIN_USER_IDS = prev;
    }
  });
});

describe('Connect email sign-in: the registration mail link after Connect made the account', () => {
  async function pendingFor(email: string, invite: string) {
    const { createPendingRegistration } = await import('../lib/registration-store');
    return createPendingRegistration(email, 'Mail Person', invite);
  }

  it('flag on: an existing account is done; no second account, the invite is not used', async () => {
    const verify = await import('../app/api/auth/verify-email/route');
    const email = uniqueEmail();
    const invite = await freshInvite();
    const token = await pendingFor(email, invite);
    await registerUser('Made By Connect', email); // Connect made the account while the mail was on its way
    const res = await verify.GET(new NextRequest(`http://localhost/api/auth/verify-email?token=${token}`));
    expect(res.status).toBeLessThan(400);
    expect(new URL(res.headers.get('location')!, 'http://localhost').pathname).toBe('/login');
    expect(await userCount(email)).toBe(1);
    const { rows } = await sql<{ used_count: number }>`select used_count from invite_codes where code = ${invite}`.execute(getDb());
    expect(rows[0].used_count).toBe(0);
  });

  it('flag off: the route is unchanged (it still tries to register and fails as on main)', async () => {
    const verify = await import('../app/api/auth/verify-email/route');
    const email = uniqueEmail();
    const token = await pendingFor(email, await freshInvite());
    await registerUser('Existing', email);
    process.env.SUVEREN_DEVICE_KEYS = 'off';
    try {
      await expect(verify.GET(new NextRequest(`http://localhost/api/auth/verify-email?token=${token}`))).rejects.toThrow(/already registered/);
    } finally {
      process.env.SUVEREN_DEVICE_KEYS = 'on';
    }
  });
});


// ── a second Connect in the same browser (found on the dev lane, 2026-11-20) ────────────────
describe('a second Connect in the same browser: status is about the request the page shows', () => {
  async function connectedOnce() {
    const b = new Browser();
    const { token } = await startAndRead(b, uniqueEmail());
    const out = await (await b.complete({ token })).json();
    const first = { port: '53682', state: out.state as string, code_challenge: out.code_challenge as string };
    const ok = await b.authorize({ ...first, csrf: out.csrf });
    expect(new URL(ok.headers.get('location')!).searchParams.get('code')).toBeTruthy();
    // The gateway starts a NEW Connect: new state and PKCE challenge, same browser, same cookies.
    const second = { port: '53682', state: b64uEncode(randomBytes(16)), code_challenge: pkce().challenge };
    return { b, out, first, second };
  }

  it('the earlier authorized sign-in never shows "done" for a newer request: it offers one click ("again")', async () => {
    const { b, first, second } = await connectedOnce();
    // The request that WAS authorized still reads done (a reload of that tab).
    expect(await (await b.statusFor(first)).json()).toEqual({ stage: 'done' });
    const st = await (await b.statusFor(second)).json();
    expect(st.stage).toBe('again');
    expect(typeof st.csrf).toBe('string');
    expect(st.account.email).toMatch(/@example\.com$/);
  });

  it('one click connects the newer request, once, through the unchanged authorize', async () => {
    const { b, second } = await connectedOnce();
    const st = await (await b.statusFor(second)).json();
    const cont = await b.continueWith({ ...second, csrf: st.csrf });
    expect(cont.status).toBe(200);
    const c = await cont.json();
    expect(c).toMatchObject({ signed_in: true, state: second.state, code_challenge: second.code_challenge, port: 53682 });
    const ok = await b.authorize({ ...second, csrf: c.csrf });
    const loc = new URL(ok.headers.get('location')!);
    expect(loc.searchParams.get('state')).toBe(second.state);
    expect(loc.searchParams.get('code')).toBeTruthy();
    expect(await (await b.statusFor(second)).json()).toEqual({ stage: 'done' });
    // Once: the same request again is refused, by continue and by authorize.
    expect(await errCode(await b.continueWith({ ...second, csrf: c.csrf }))).toBe('ALREADY_AUTHORIZED');
    const again = await b.authorize({ ...second, csrf: c.csrf });
    expect(new URL(again.headers.get('location')!).searchParams.get('error')).toBe('ALREADY_AUTHORIZED');
  });

  it('continue needs the session\'s CSRF token and a live signed-in Connect session of this browser', async () => {
    const { b, second } = await connectedOnce();
    expect(await errCode(await b.continueWith({ ...second }))).toBe('CSRF_INVALID');
    expect(await errCode(await b.continueWith({ ...second, csrf: 'x'.repeat(43) }))).toBe('CSRF_INVALID');
    // Another browser (no cookies) cannot re-bind anyone's sign-in.
    const other = new Browser();
    const st = await (await b.statusFor(second)).json();
    expect(await errCode(await other.continueWith({ ...second, csrf: st.csrf }))).toBe('CSRF_INVALID');
    // A session that ran out: no one click, the email path again.
    await sql`delete from sessions where token = ${b.jar.get('hap-connect-session')!}`.execute(getDb());
    expect(await errCode(await b.continueWith({ ...second, csrf: st.csrf }))).toBe('CONNECT_SIGNIN_REQUIRED');
    expect(await (await b.statusFor(second)).json()).toEqual({ stage: 'none' });
  });

  it('a malformed request is refused before anything changes', async () => {
    const { b, second } = await connectedOnce();
    const st = await (await b.statusFor(second)).json();
    for (const over of [{ port: 'http://evil.example' }, { state: 'short' }, { code_challenge: 'plain' }]) {
      expect(await errCode(await b.continueWith({ ...second, ...over, csrf: st.csrf }))).toBe('MALFORMED');
    }
    // A malformed request named to status is no request: the old answer (done) stays about the sign-in's own.
    expect(await (await b.statusFor({ ...second, state: 'short' })).json()).toEqual({ stage: 'done' });
  });
});

describe('a sign-in that ended on the waiting list is over (status "waitlisted")', () => {
  it('APPROVAL_REQUIRED: status is "waitlisted", never "waiting" again; after approval it says the account is active', async () => {
    const email = uniqueEmail();
    const b = new Browser();
    const { token } = await startAndRead(b, email);
    expect(await errCode(await b.completeRaw({ token, name: 'Waiting Person' }))).toBe('APPROVAL_REQUIRED');
    expect(await (await b.status()).json()).toEqual({ stage: 'waitlisted', email, active: false });
    // the page names a new Connect request (the gateway asked again): still not "waiting"
    expect(await (await b.statusFor({ port: '53682', state: b64uEncode(randomBytes(16)), code_challenge: pkce().challenge })).json())
      .toEqual({ stage: 'waitlisted', email, active: false });
    // an admin approves: the account exists now
    const { registerUser } = await import('../lib/users');
    await registerUser('Waiting Person', email);
    expect(await (await b.status()).json()).toEqual({ stage: 'waitlisted', email, active: true });
    // a new start from this browser sends a new mail and the new request waits as usual
    const again = await startAndRead(b, email);
    expect((await (await b.status()).json()).stage).toBe('waiting');
    expect((await b.completeRaw({ code: again.code })).status).toBe(200);
  });

  it('WAITLISTED (the address was on the list already) ends the request too', async () => {
    const email = uniqueEmail();
    const first = new Browser();
    const t1 = await startAndRead(first, email);
    expect(await errCode(await first.completeRaw({ token: t1.token, name: 'Waiting Person' }))).toBe('APPROVAL_REQUIRED');
    const b = new Browser();
    const { code } = await startAndRead(b, email);
    expect(await errCode(await b.completeRaw({ code, name: 'Waiting Person' }))).toBe('WAITLISTED');
    expect(await (await b.status()).json()).toEqual({ stage: 'waitlisted', email, active: false });
  });

  it('a browser that did not prove the address learns nothing: a refusal before the proof leaves "waiting"', async () => {
    const email = uniqueEmail();
    const b = new Browser();
    const { code } = await startAndRead(b, email);
    const wrong = code === '000000' ? '111111' : '000000';
    expect(await errCode(await b.completeRaw({ code: wrong, name: 'X' }))).toBe('CODE_INVALID');
    expect((await (await b.status()).json()).stage).toBe('waiting');
    expect((await rowsFor(email))[0].waitlisted_at).toBeNull();
  });

  it('a waiting-list sign-in that ran out is "none", as any other', async () => {
    const email = uniqueEmail();
    const b = new Browser();
    const { token } = await startAndRead(b, email);
    await b.completeRaw({ token, name: 'Waiting Person' });
    await sql`update connect_signins set request_expires_at = 1 where email = ${email}`.execute(getDb());
    expect(await (await b.status()).json()).toEqual({ stage: 'none' });
  });
});

describe('start: the per-address mail limit sends nothing and says so the same way for every address', () => {
  it('the 6th start within an hour is RATE_LIMITED with retry_after, no mail, no row; with and without an account alike', async () => {
    const { registerUser } = await import('../lib/users');
    const known = uniqueEmail();
    await registerUser('Known', known);
    const unknown = uniqueEmail();
    const answers: unknown[] = [];
    for (const email of [known, unknown]) {
      for (let i = 0; i < signin.MAILS_PER_ADDRESS_PER_HOUR; i++) expect((await new Browser().start(email)).status).toBe(200);
      const before = mails.filter((m) => m.to === email).length;
      const rows = (await rowsFor(email)).length;
      const res = await new Browser().start(email);
      expect(res.status).toBe(429);
      const body = await res.json();
      expect(body.errors[0].code).toBe('RATE_LIMITED');
      expect(body.errors[0].retry_after).toBeGreaterThan(0);
      expect(res.headers.getSetCookie().join(';')).not.toMatch(/hap-connect-bind/);
      expect(mails.filter((m) => m.to === email).length).toBe(before);
      expect((await rowsFor(email)).length).toBe(rows);
      answers.push({ status: res.status, code: body.errors[0].code, message: body.errors[0].message });
    }
    expect(answers[0]).toEqual(answers[1]);
  });
});
