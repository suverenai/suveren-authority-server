/**
 * Email headers and email HTML built from what a person typed.
 *
 * Public registration lets anyone choose the name (and, before verification, the address) that goes into
 * the To header and into the welcome email's HTML. These tests send through the real code: our templates,
 * our SMTP provider and nodemailer, to a small SMTP server in this file that records what reached the wire
 * (the RCPT TO commands and the message). Brevo is a JSON API; there only `fetch` is replaced.
 *
 * Covered:
 * - a CR/LF in the name or subject is refused before anything is sent;
 * - a quote in the name cannot add a recipient (the To address is passed as { name, address });
 * - an address that is not one plain address is refused (same rule as the member and Connect routes);
 * - the name is escaped in the welcome email's HTML.
 */
import { describe, it, expect, beforeAll, afterAll, beforeEach, afterEach, vi } from 'vitest';
import { createServer, type Server, type Socket } from 'node:net';
import type { AddressInfo } from 'node:net';

interface Received { from: string; rcpt: string[]; data: string }

let server: Server;
let port = 0;
let received: Received[] = [];

/** Just enough SMTP for nodemailer: no TLS, no auth, records each message. */
function handle(socket: Socket): void {
  let buf = '';
  let inData = false;
  let cur: Received = { from: '', rcpt: [], data: '' };
  socket.write('220 test ESMTP\r\n');
  socket.on('data', (chunk) => {
    buf += chunk.toString('utf8');
    for (;;) {
      if (inData) {
        const end = buf.indexOf('\r\n.\r\n');
        if (end < 0) return;
        cur.data = buf.slice(0, end);
        buf = buf.slice(end + 5);
        inData = false;
        received.push(cur);
        cur = { from: '', rcpt: [], data: '' };
        socket.write('250 OK queued\r\n');
        continue;
      }
      const nl = buf.indexOf('\r\n');
      if (nl < 0) return;
      const line = buf.slice(0, nl);
      buf = buf.slice(nl + 2);
      const cmd = line.slice(0, 4).toUpperCase();
      if (cmd === 'EHLO' || cmd === 'HELO') socket.write('250 test\r\n');
      else if (cmd === 'MAIL') { cur.from = line; socket.write('250 OK\r\n'); }
      else if (cmd === 'RCPT') { cur.rcpt.push(line.replace(/^RCPT TO:/i, '').trim()); socket.write('250 OK\r\n'); }
      else if (cmd === 'DATA') { inData = true; socket.write('354 go\r\n'); }
      else if (cmd === 'QUIT') { socket.write('221 bye\r\n'); socket.end(); return; }
      else socket.write('250 OK\r\n');
    }
  });
}

/** Undo quoted-printable so the HTML can be read as the recipient's mail program shows it. */
function decodeQp(s: string): string {
  return s.replace(/=\r?\n/g, '').replace(/=([0-9A-F]{2})/g, (_, h: string) => String.fromCharCode(parseInt(h, 16)));
}

beforeAll(async () => {
  server = createServer(handle);
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  port = (server.address() as AddressInfo).port;
});
afterAll(async () => {
  await new Promise<void>((resolve) => server.close(() => resolve()));
});

describe('SMTP transport — headers from user input', () => {
  beforeEach(() => {
    vi.resetModules();
    received = [];
    vi.stubEnv('EMAIL_TRANSPORT', 'smtp');
    vi.stubEnv('SMTP_URL', `smtp://127.0.0.1:${port}`);
    vi.stubEnv('EMAIL_FROM', 'Suveren <noreply@example.com>');
    vi.stubEnv('NEXT_PUBLIC_SITE_URL', 'https://as.example.com');
  });
  afterEach(() => {
    vi.unstubAllEnvs();
  });

  it('sends a normal welcome email to exactly the one address (the test server works)', async () => {
    const { sendWelcomeEmail } = await import('../lib/email');
    await sendWelcomeEmail({ email: 'victim@example.com', name: 'Ada Lovelace' }, 'tok123');
    expect(received).toHaveLength(1);
    expect(received[0].rcpt).toEqual(['<victim@example.com>']);
    expect(received[0].data).toMatch(/^To: Ada Lovelace <victim@example\.com>$/m);
  });

  it('refuses a name with CR/LF ("\\r\\nBcc: x@evil") and sends nothing', async () => {
    const { sendWelcomeEmail } = await import('../lib/email');
    await expect(
      sendWelcomeEmail({ email: 'victim@example.com', name: 'Eve\r\nBcc: x@evil.example' }, 'tok123'),
    ).rejects.toThrow();
    expect(received).toHaveLength(0);
  });

  it('a quote in the name cannot add a recipient', async () => {
    const { sendWelcomeEmail } = await import('../lib/email');
    await sendWelcomeEmail({ email: 'victim@example.com', name: 'a" <evil@evil.example>, "b' }, 'tok123');
    expect(received).toHaveLength(1);
    expect(received[0].rcpt).toEqual(['<victim@example.com>']);
    const toHeader = received[0].data.split('\r\n').filter((l) => /^to:/i.test(l));
    expect(toHeader).toHaveLength(1);
    expect(toHeader[0]).toMatch(/<victim@example\.com>$/);
  });

  it('refuses an address that is more than one plain address, and sends nothing', async () => {
    const { sendVerificationEmail } = await import('../lib/email');
    for (const email of ['victim@example.com, evil@evil.example', 'victim@example.com\r\nBcc: x@evil.example', '"x"@example.com', 'a <b@example.com>']) {
      await expect(sendVerificationEmail({ email, name: 'Ada' }, 'tok123'), email).rejects.toThrow();
    }
    expect(received).toHaveLength(0);
  });

  it('refuses a subject with CR/LF', async () => {
    const { getEmailProvider } = await import('../lib/email');
    await expect(
      getEmailProvider().send({ to: { email: 'victim@example.com' }, subject: 'Hi\r\nBcc: x@evil.example', htmlContent: '<p>x</p>' }),
    ).rejects.toThrow();
    expect(received).toHaveLength(0);
  });

  it('a quote in the configured sender name stays one From address', async () => {
    vi.stubEnv('EMAIL_FROM', 'Acme "Ops", Inc <noreply@example.com>');
    const { getEmailProvider } = await import('../lib/email');
    await getEmailProvider().send({ to: { email: 'victim@example.com' }, subject: 's', htmlContent: '<p>x</p>' });
    expect(received).toHaveLength(1);
    expect(received[0].from).toMatch(/^MAIL FROM:<noreply@example\.com>/);
    const fromHeader = received[0].data.split('\r\n').filter((l) => /^from:/i.test(l));
    expect(fromHeader).toHaveLength(1);
    expect(fromHeader[0]).toMatch(/<noreply@example\.com>$/);
  });

  it('without a name, refuses addresses a mail parser would rewrite (group, comment, control character)', async () => {
    const { sendConnectSigninEmail } = await import('../lib/email');
    for (const email of ['grp:victim@example.com', '(c)victim@example.com', 'victim@example.com\u001bx', 'victim@[127.0.0.1]', 'a\\b@example.com']) {
      await expect(sendConnectSigninEmail({ email }, 'link', '123456'), JSON.stringify(email)).rejects.toThrow();
    }
    expect(received).toHaveLength(0);
  });

  it("without a name, sends to exactly the address checked (an apostrophe is allowed)", async () => {
    const { sendConnectSigninEmail } = await import('../lib/email');
    await sendConnectSigninEmail({ email: "o'brien@example.com" }, 'link', '123456');
    expect(received).toHaveLength(1);
    expect(received[0].rcpt).toEqual(["<o'brien@example.com>"]);
    expect(received[0].data).toMatch(/^To: o'brien@example\.com$/m);
  });

  it('a fully quoted sender name in EMAIL_FROM keeps no literal quotes', async () => {
    vi.stubEnv('EMAIL_FROM', '"Acme, Inc" <noreply@example.com>');
    const { getEmailProvider } = await import('../lib/email');
    await getEmailProvider().send({ to: { email: 'victim@example.com' }, subject: 's', htmlContent: '<p>x</p>' });
    expect(received[0].data).toMatch(/^From: "Acme, Inc" <noreply@example\.com>$/m);
  });

  it('escapes the name in the welcome email HTML', async () => {
    const { sendWelcomeEmail } = await import('../lib/email');
    const name = '<a href="https://evil.example/x">Click here</a>';
    await sendWelcomeEmail({ email: 'victim@example.com', name }, 'tok123');
    expect(received).toHaveLength(1);
    const body = decodeQp(received[0].data);
    expect(body).not.toContain('<a href="https://evil.example/x">');
    expect(body).toContain('&lt;a href=&quot;https://evil.example/x&quot;&gt;Click here&lt;/a&gt;');
    // The real button link is still there, unchanged.
    expect(body).toContain('href="https://as.example.com/api/auth/welcome?token=tok123"');
  });
});

describe('none transport — never throws, even on bad input', () => {
  afterEach(() => vi.unstubAllEnvs());
  it('resolves for a CR/LF address and subject', async () => {
    vi.resetModules();
    vi.stubEnv('EMAIL_TRANSPORT', 'none');
    const { getEmailProvider } = await import('../lib/email');
    await expect(
      getEmailProvider().send({ to: { email: 'a@b.com\r\nx' }, subject: 's\r\nx', htmlContent: '<p>x</p>' }),
    ).resolves.toMatchObject({ messageId: expect.any(String) });
  });
});

describe('Brevo transport — same checks before the API call', () => {
  let calls: string[] = [];
  beforeEach(() => {
    vi.resetModules();
    calls = [];
    vi.stubEnv('EMAIL_TRANSPORT', 'brevo');
    vi.stubEnv('BREVO_API_KEY', 'test-key');
    vi.stubEnv('BREVO_SENDER_EMAIL', 'noreply@example.com');
    vi.stubEnv('NEXT_PUBLIC_SITE_URL', 'https://as.example.com');
    vi.stubGlobal('fetch', async (_url: string, init: { body: string }) => {
      calls.push(init.body);
      return new Response(JSON.stringify({ messageId: 'm1' }), { status: 200 });
    });
  });
  afterEach(() => {
    vi.unstubAllEnvs();
    vi.unstubAllGlobals();
  });

  it('refuses a name with CR/LF and an address that is not one plain address; calls nothing', async () => {
    const { sendWelcomeEmail } = await import('../lib/email');
    await expect(sendWelcomeEmail({ email: 'victim@example.com', name: 'Eve\r\nBcc: x@evil.example' }, 't')).rejects.toThrow();
    await expect(sendWelcomeEmail({ email: 'victim@example.com, evil@evil.example', name: 'Eve' }, 't')).rejects.toThrow();
    expect(calls).toHaveLength(0);
  });

  it('escapes the name in the welcome email HTML', async () => {
    const { sendWelcomeEmail } = await import('../lib/email');
    await sendWelcomeEmail({ email: 'victim@example.com', name: '<img src=x onerror=alert(1)>' }, 't');
    expect(calls).toHaveLength(1);
    const sent = JSON.parse(calls[0]) as { htmlContent: string; to: { email: string; name: string }[] };
    expect(sent.htmlContent).not.toContain('<img');
    expect(sent.htmlContent).toContain('&lt;img src=x onerror=alert(1)&gt;');
    expect(sent.to).toEqual([{ email: 'victim@example.com', name: '<img src=x onerror=alert(1)>' }]);
  });
});
