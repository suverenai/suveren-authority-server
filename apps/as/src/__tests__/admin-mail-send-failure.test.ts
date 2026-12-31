/**
 * A failed email send in the admin routes (send-login, waitlist approve) answers 502 with one plain
 * sentence in the routes' `{ error }` shape, instead of a bare 500. The failure is real: the SMTP
 * transport talks to a port nobody listens on, or to a TCP server that refuses at the greeting.
 * The answer must not carry the SMTP address, the reason, or anything from SMTP_URL.
 *
 * Twin: with a transport that does not fail (`none`), send-login answers exactly as before.
 */
import { describe, it, expect, beforeAll, afterAll, afterEach, vi } from 'vitest';
import net from 'net';
import { NextRequest } from 'next/server';
import { newActor } from './store-contract/harness';
import { addToWaitlist, getWaitlistEntry } from '../lib/registration-store';
import { getUserByEmail } from '../lib/users';
import { createSession } from '../lib/session';

async function closedPort(): Promise<number> {
  const s = net.createServer();
  await new Promise<void>((r) => s.listen(0, '127.0.0.1', r));
  const { port } = s.address() as net.AddressInfo;
  await new Promise<void>((r) => s.close(() => r()));
  return port;
}

/** A TCP server that answers every SMTP connection with a permanent refusal at the greeting. */
let refusing: net.Server;
let refusingPort: number;
beforeAll(async () => {
  refusing = net.createServer((sock) => sock.end('554 5.7.1 kitfix: no service here\r\n'));
  await new Promise<void>((r) => refusing.listen(0, '127.0.0.1', r));
  refusingPort = (refusing.address() as net.AddressInfo).port;
});
afterAll(() => new Promise<void>((r) => refusing.close(() => r())));

afterEach(() => {
  vi.unstubAllEnvs();
  delete process.env.ADMIN_USER_IDS;
});

/** Fresh modules, so the memoised email provider is built from the env of this case. */
async function routes() {
  vi.resetModules();
  return {
    sendLogin: await import('../app/api/admin/users/[userId]/send-login/route'),
    approve: await import('../app/api/admin/waitlist/[email]/approve/route'),
    email: await import('../lib/email'),
  };
}

function useSmtp(url: string) {
  vi.stubEnv('EMAIL_TRANSPORT', 'smtp');
  vi.stubEnv('SMTP_URL', url);
  vi.stubEnv('EMAIL_FROM', 'Suveren <as@kitfix.test>');
}

/**
 * No SMTP internals or secrets in what the admin reads: the `error` text. Only that text is checked, and numbers only
 * as whole words: the body also carries a random account id, which may contain "554" or the port's digits.
 */
function smtpDetailsIn(body: { error?: unknown }, port: number): string[] {
  const text = String(body.error ?? '');
  const found: string[] = [];
  if (text.includes('127.0.0.1')) found.push('127.0.0.1');
  if (new RegExp(`\\b${port}\\b`).test(text)) found.push(String(port));
  const m = text.match(/smtp|ECONNREFUSED|\b554\b|kitfix-secret/i);
  if (m) found.push(m[0]);
  return found;
}
function expectNoSmtpDetails(body: { error?: unknown }, port: number) {
  expect(smtpDetailsIn(body, port)).toEqual([]);
}

describe('the leak check itself', () => {
  it('passes an account id that contains "554" or the port\'s digits; catches the SMTP code, address, port and secret', () => {
    const error = 'The account was created. The welcome email could not be sent. Use Send Login on the Users page to try again.';
    expect(smtpDetailsIn({ error, userId: '5548b58d-2525-4c1a-9554-0554aa12f554' } as { error: string }, 2525)).toEqual([]);
    expect(smtpDetailsIn({ error: '554 5.7.1 rejected' }, 2525)).toEqual(['554']);
    expect(smtpDetailsIn({ error: 'connect ECONNREFUSED 127.0.0.1:2525' }, 2525)).toEqual(['127.0.0.1', '2525', 'ECONNREFUSED']);
    expect(smtpDetailsIn({ error: 'smtp://mailer:kitfix-secret@host' }, 2525)).toEqual(['smtp']);
    expect(smtpDetailsIn({ error: 'auth kitfix-secret' }, 2525)).toEqual(['kitfix-secret']);
  });
});

describe('POST /api/admin/users/:id/send-login — the email cannot be sent', () => {
  it.each([
    ['nobody listens on the SMTP port', async () => closedPort()],
    ['the SMTP server refuses at the greeting', async () => refusingPort],
  ])('%s: 502 with one plain sentence, no SMTP details', async (_name, port) => {
    const p = await port();
    useSmtp(`smtp://mailer:kitfix-secret@127.0.0.1:${p}`);
    const { sendLogin, email } = await routes();
    const admin = await newActor('sl-admin');
    const target = await newActor('sl-target');
    process.env.ADMIN_USER_IDS = admin.user.id;
    const errSpy = vi.spyOn(console, 'error').mockImplementation(() => {});

    const res = await sendLogin.POST(
      new NextRequest(`http://localhost/api/admin/users/${target.user.id}/send-login`, { method: 'POST', headers: { cookie: `hap-session=${await createSession(admin.user.id, 'browser', 'passkey')}` } }),
      { params: Promise.resolve({ userId: target.user.id }) },
    );
    const body = await res.json();
    expect(res.status).toBe(502);
    expect(body).toEqual({ error: email.SEND_LOGIN_MAIL_FAILED });
    expect(body.error).toBe('The login email could not be sent. Check the email settings and try again.');
    expectNoSmtpDetails(body, p);
    // The log line has the reason, never the password from SMTP_URL.
    expect(JSON.stringify(errSpy.mock.calls)).not.toContain('kitfix-secret');
    errSpy.mockRestore();
  });

  it('twin: transport none answers as before (200, the link for the admin to copy)', async () => {
    vi.stubEnv('EMAIL_TRANSPORT', 'none');
    const { sendLogin } = await routes();
    const admin = await newActor('sl-admin2');
    const target = await newActor('sl-target2');
    process.env.ADMIN_USER_IDS = admin.user.id;
    const logSpy = vi.spyOn(console, 'log').mockImplementation(() => {});
    const res = await sendLogin.POST(
      new NextRequest(`http://localhost/api/admin/users/${target.user.id}/send-login`, { method: 'POST', headers: { cookie: `hap-session=${await createSession(admin.user.id, 'browser', 'passkey')}` } }),
      { params: Promise.resolve({ userId: target.user.id }) },
    );
    logSpy.mockRestore();
    const body = await res.json();
    expect(res.status).toBe(200);
    expect(Object.keys(body).sort()).toEqual(['delivered', 'loginUrl', 'message']);
    expect(body.delivered).toBe(false);
    expect(body.message).toBe(`Email is not configured to deliver — copy this link for ${target.user.email}:`);
  });
});

describe('POST /api/admin/waitlist/:email/approve — the welcome email cannot be sent', () => {
  it('502 with one plain sentence; the account exists and the entry is approved', async () => {
    const p = await closedPort();
    useSmtp(`smtp://mailer:kitfix-secret@127.0.0.1:${p}`);
    const { approve, email: emailLib } = await routes();
    const admin = await newActor('wa-admin');
    process.env.ADMIN_USER_IDS = admin.user.id;
    const email = `wa-fail-${Date.now()}@example.test`;
    await addToWaitlist(email, 'Waiting Person');
    const errSpy = vi.spyOn(console, 'error').mockImplementation(() => {});

    const res = await approve.POST(
      new NextRequest(`http://localhost/api/admin/waitlist/${encodeURIComponent(email)}/approve`, { method: 'POST', headers: { cookie: `hap-session=${await createSession(admin.user.id, 'browser', 'passkey')}` } }),
      { params: Promise.resolve({ email: encodeURIComponent(email) }) },
    );
    const body = await res.json();
    errSpy.mockRestore();
    expect(res.status).toBe(502);
    expect(body.error).toBe(emailLib.WELCOME_MAIL_FAILED);
    expect(body.error).toBe('The account was created. The welcome email could not be sent. Use Send Login on the Users page to try again.');
    expect(Object.keys(body).sort()).toEqual(['error', 'userId']);
    expectNoSmtpDetails(body, p);
    const user = await getUserByEmail(email);
    expect(user).toBeTruthy();
    expect(body.userId).toBe(user!.id);
    expect((await getWaitlistEntry(email))?.status).toBe('approved');
  });
});
