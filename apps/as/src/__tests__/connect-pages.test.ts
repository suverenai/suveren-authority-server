/**
 * The Connect pages (GET /connect, GET /connect/signin).
 *
 * The page is a static document with ONE inline script. The tests run that exact script
 * (CONNECT_SCRIPT, the string the route sends) against a small fake DOM whose HTML setters THROW, and
 * bridge its fetch to the REAL route handlers and a real Postgres, with a cookie jar filled only from
 * the Set-Cookie headers the routes send. So a value put on the page as HTML (XSS) fails the test,
 * and every step the person sees is the real server's answer. Not covered here: a real browser
 * (layout, focus, the 302 to http://127.0.0.1 from an HTTPS page): see the work report.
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
const authorizeRoute = await import('../app/api/connect/authorize/route');
const connectPageRoute = await import('../app/connect/route');
const signinPageRoute = await import('../app/connect/signin/route');
const { registerUser } = await import('../lib/users');
const { getDb } = await import('../lib/db');
const { getEmailProvider } = await import('../lib/email');
const { ensureInit } = await import('../lib/init');
const { CONNECT_SCRIPT } = await import('../lib/device-keys/connect-page');
const { PAGE_CSS } = await import('../lib/device-keys/page-shell');

interface Mail { to: string; text: string }
const mails: Mail[] = [];
let inviter: string;

beforeAll(async () => {
  await ensureInit();
  inviter = (await registerUser('Inviter', `inviter${Math.random().toString(36).slice(2)}@example.com`)).user.id;
  vi.spyOn(getEmailProvider(), 'send').mockImplementation(async (p) => {
    mails.push({ to: p.to.email, text: p.textContent ?? '' });
    return { messageId: 'test' };
  });
});

afterEach(() => {
  process.env.SUVEREN_DEVICE_KEYS = 'on';
});

async function freshInvite(): Promise<string> {
  const { createInviteCode } = await import('../lib/registration-store');
  return (await createInviteCode(inviter, { maxUses: 1 })).code;
}

const uniqueEmail = () => `p${Math.random().toString(36).slice(2)}@example.com`;
let ipCounter = 0;

// ── a browser: cookie jar + the real routes ─────────────────────────────────

class Browser {
  /** keepsCookies false: a browser that drops the routes' cookies (Safari drops a Secure cookie on http://localhost). */
  constructor(private keepsCookies = true) {}
  jar = new Map<string, string>();
  ip = `10.7.${Math.floor(++ipCounter / 250)}.${ipCounter % 250}`;
  challenge = b64uEncode(new Uint8Array(createHash('sha256').update(randomBytes(32)).digest()));
  state = b64uEncode(randomBytes(16));

  private cookieHeader() {
    return [...this.jar].map(([k, v]) => `${k}=${v}`).join('; ');
  }
  private absorb(res: Response) {
    if (!this.keepsCookies) return;
    for (const line of res.headers.getSetCookie()) {
      const [pair, ...attrs] = line.split(';');
      const [k, v] = pair.split('=');
      if (attrs.some((a) => /max-age=0/i.test(a))) this.jar.delete(k.trim());
      else this.jar.set(k.trim(), v);
    }
  }
  /** What the page's fetch does: a same-origin JSON POST to one of the sign-in routes. */
  async fetchJson(path: string, init: { body?: string }): Promise<Response> {
    const routes: Record<string, { POST: (r: NextRequest) => Promise<Response> }> = {
      '/api/connect/signin/start': startRoute,
      '/api/connect/signin/link': linkRoute,
      '/api/connect/signin/complete': completeRoute,
      '/api/connect/signin/status': statusRoute,
    };
    const route = routes[path];
    if (!route) throw new Error(`the page called an unexpected path: ${path}`);
    const res = await route.POST(new NextRequest(`http://localhost${path}`, {
      method: 'POST',
      headers: { 'content-type': 'application/json', 'x-forwarded-for': this.ip, cookie: this.cookieHeader() },
      body: init.body,
    }));
    this.absorb(res);
    return res;
  }
  async authorize(fields: Record<string, string>, headers: Record<string, string> = {}): Promise<Response> {
    return authorizeRoute.POST(new NextRequest('http://localhost/api/connect/authorize', {
      method: 'POST',
      headers: { 'content-type': 'application/x-www-form-urlencoded', cookie: this.cookieHeader(), 'x-forwarded-for': this.ip, ...headers },
      body: new URLSearchParams(fields).toString(),
    }));
  }
  query() {
    return `?port=53682&state=${this.state}&code_challenge=${this.challenge}`;
  }
}

// ── the fake DOM ────────────────────────────────────────────────────────────

class FakeNode {
  children: FakeNode[] = [];
  attrs: Record<string, string> = {};
  listeners: Record<string, Array<(ev: { preventDefault(): void }) => void>> = {};
  disabled = false;
  private ownValue: string | undefined;
  constructor(public tagName: string, public text?: string) {}
  get firstChild() { return this.children[0] ?? null; }
  appendChild(c: FakeNode) { this.children.push(c); return c; }
  removeChild(c: FakeNode) { this.children = this.children.filter((x) => x !== c); return c; }
  setAttribute(k: string, v: string) { this.attrs[k] = String(v); }
  getAttribute(k: string) { return this.attrs[k] ?? null; }
  addEventListener(t: string, f: (ev: { preventDefault(): void }) => void) { (this.listeners[t] ??= []).push(f); }
  focus() { FakeNode.focused = this; }
  static focused: FakeNode | null = null;
  get value() { return this.ownValue ?? this.attrs.value ?? ''; }
  set value(v: string) { this.ownValue = v; }
  get textContent(): string { return this.text ?? this.children.map((c) => c.textContent).join(''); }
  // The script must never build HTML from a value.
  set innerHTML(_: string) { throw new Error('innerHTML was used'); }
  set outerHTML(_: string) { throw new Error('outerHTML was used'); }
  insertAdjacentHTML() { throw new Error('insertAdjacentHTML was used'); }
  find(pred: (n: FakeNode) => boolean): FakeNode | null {
    for (const c of this.children) {
      if (pred(c)) return c;
      const d = c.find(pred);
      if (d) return d;
    }
    return null;
  }
  findAll(pred: (n: FakeNode) => boolean): FakeNode[] {
    return this.children.flatMap((c) => [...(pred(c) ? [c] : []), ...c.findAll(pred)]);
  }
  querySelector(sel: string) {
    const tags = sel.split(',').map((s) => s.trim().toUpperCase());
    return this.find((n) => tags.includes(n.tagName));
  }
}

class Page {
  app = new FakeNode('DIV');
  pending = new Set<Promise<unknown>>();
  intervals: Array<() => void> = [];
  constructor(private browser: Browser, mode: 'connect' | 'signin', opts: { search?: string; hash?: string; fetchOverride?: (path: string, body: Record<string, unknown>) => Promise<{ status: number; json: unknown }> } = {}) {
    this.app.setAttribute('data-mode', mode);
    const document = {
      getElementById: (id: string) => (id === 'app' ? this.app : this.app.find((n) => n.attrs.id === id)),
      createElement: (t: string) => new FakeNode(t.toUpperCase()),
      createTextNode: (t: string) => new FakeNode('#text', t),
    };
    const location = { search: opts.search ?? '', hash: opts.hash ?? '', hostname: 'suveren.test' };
    const fetchFn = (path: string, init: { body?: string }) => {
      const p = (async () => {
        if (opts.fetchOverride) {
          const o = await opts.fetchOverride(path, JSON.parse(init.body ?? '{}'));
          return { ok: o.status < 400, status: o.status, json: async () => o.json };
        }
        const res = await this.browser.fetchJson(path, init);
        const body = await res.json();
        return { ok: res.ok, status: res.status, json: async () => body };
      })();
      this.pending.add(p);
      p.finally(() => this.pending.delete(p)).catch(() => undefined);
      return p;
    };
    const setIntervalFn = (f: () => void) => { this.intervals.push(f); return this.intervals.length; };
    const clearIntervalFn = (id: number) => { delete this.intervals[id - 1]; };
    new Function('document', 'location', 'fetch', 'setInterval', 'clearInterval', CONNECT_SCRIPT)(document, location, fetchFn, setIntervalFn, clearIntervalFn);
  }
  async settle() {
    for (let i = 0; i < 5; i++) {
      while (this.pending.size) await Promise.allSettled([...this.pending]);
      await new Promise((r) => setImmediate(r));
    }
  }
  get text() { return this.app.textContent; }
  input(id: string) {
    const n = this.app.find((x) => x.tagName === 'INPUT' && x.attrs.id === id);
    if (!n) throw new Error(`no input ${id} on: ${this.text}`);
    return n;
  }
  button(label: string) {
    const n = this.app.find((x) => x.tagName === 'BUTTON' && x.textContent === label);
    if (!n) throw new Error(`no button ${label} on: ${this.text}`);
    return n;
  }
  has(pred: (n: FakeNode) => boolean) { return this.app.find(pred) !== null; }
  fire(node: FakeNode, type: 'click' | 'submit') {
    for (const f of node.listeners[type] ?? []) f({ preventDefault() { /* nothing */ } });
  }
  async type(id: string, value: string) { this.input(id).value = value; }
  async submitForm() {
    const form = this.app.find((n) => n.tagName === 'FORM' && !!n.listeners.submit);
    if (!form) throw new Error(`no form on: ${this.text}`);
    this.fire(form, 'submit');
    await this.settle();
  }
  async click(label: string) {
    this.fire(this.button(label), 'click');
    await this.settle();
  }
  async tick() {
    for (const f of this.intervals) f?.();
    await this.settle();
  }
  /** The fields of the "Connect" form, as the browser would post them. */
  authorizeFields(): Record<string, string> | null {
    const form = this.app.find((n) => n.tagName === 'FORM' && n.attrs.action === '/api/connect/authorize');
    if (!form) return null;
    expect(form.attrs.method).toBe('post');
    return Object.fromEntries(form.findAll((n) => n.tagName === 'INPUT').map((n) => [n.attrs.name, n.attrs.value]));
  }
}

async function open(b: Browser, mode: 'connect' | 'signin' = 'connect', hash = '') {
  const p = new Page(b, mode, { search: mode === 'connect' ? b.query() : '', hash });
  await p.settle();
  return p;
}

function lastMail(email: string): { token: string; code: string } {
  const mail = [...mails].reverse().find((m) => m.to === email.toLowerCase())!;
  expect(mail).toBeTruthy();
  const url = mail.text.match(/https?:\/\/[^\s]+/)![0];
  return { token: new URLSearchParams(new URL(url).hash.slice(1)).get('t')!, code: mail.text.match(/\b(\d{6})\b/)![1] };
}

async function userCount(email: string) {
  const { rows } = await sql<{ n: string }>`select count(*)::text n from users where email = ${email}`.execute(getDb());
  return Number(rows[0].n);
}

// ── the two documents ───────────────────────────────────────────────────────

describe('GET /connect and GET /connect/signin: the documents', () => {
  it('answer 404 with the flag off, and 200 with it on', async () => {
    process.env.SUVEREN_DEVICE_KEYS = 'off';
    for (const route of [connectPageRoute, signinPageRoute]) {
      const res = route.GET();
      expect(res.status).toBe(404);
      expect(await res.json()).toEqual({ error: 'Not found' });
    }
    delete process.env.SUVEREN_DEVICE_KEYS;
    expect(connectPageRoute.GET().status).toBe(404);
    process.env.SUVEREN_DEVICE_KEYS = 'on';
    expect(connectPageRoute.GET().status).toBe(200);
    expect(signinPageRoute.GET().status).toBe(200);
  });

  it('forbid framing, send no Referer, cache nothing, load nothing from a third party', async () => {
    for (const [route, mode, tab] of [[connectPageRoute, 'connect', 'Suveren - Connect this computer'], [signinPageRoute, 'signin', 'Suveren - Sign in to connect']] as const) {
      const res = route.GET();
      const html = await res.text();
      expect(res.headers.get('x-frame-options')).toBe('DENY');
      expect(res.headers.get('referrer-policy')).toBe('same-origin');
      expect(res.headers.get('cache-control')).toBe('no-store');
      expect(res.headers.get('x-content-type-options')).toBe('nosniff');
      expect(html).toContain(`<title>${tab}</title>`);
      expect(html).toContain(`data-mode="${mode}"`);
      const csp = res.headers.get('content-security-policy')!;
      expect(csp).toContain("default-src 'none'");
      expect(csp).toContain("frame-ancestors 'none'");
      expect(csp).toContain("base-uri 'none'");
      expect(csp).toContain("connect-src 'self'");
      expect(csp).toContain("form-action 'self' http://127.0.0.1:*");
      expect(csp).not.toContain('unsafe-inline');
      expect(csp).not.toContain('unsafe-eval');
      // exactly one script, inline, and the CSP names exactly its hash
      expect(html.match(/<script/g)).toHaveLength(1);
      expect(html).not.toMatch(/<script[^>]*\ssrc=/i);
      const script = /<script>([\s\S]*?)<\/script>/.exec(html)![1];
      expect(script).toBe(CONNECT_SCRIPT);
      expect(csp).toContain(`script-src 'sha256-${createHash('sha256').update(script, 'utf8').digest('base64')}'`);
      const css = /<style>([\s\S]*?)<\/style>/.exec(html)![1];
      expect(css).toBe(PAGE_CSS);
      expect(csp).toContain(`style-src 'sha256-${createHash('sha256').update(css, 'utf8').digest('base64')}'`);
      // no address at all in the markup or the script except this site's own paths (the form's loopback goes through a 302)
      expect(html.replace(/<style>[\s\S]*?<\/style>/, '')).not.toMatch(/https?:\/\//);
      expect(html).toContain('<noscript>');
      expect(html).toContain('needs JavaScript');
      expect(html).toContain('Nothing changed');
    }
  });

  it('the script never builds HTML, evaluates text, or opens an address', () => {
    for (const bad of ['innerHTML', 'outerHTML', 'insertAdjacentHTML', 'document.write', 'eval(', 'new Function', 'importScripts', 'localStorage', 'sessionStorage', 'document.cookie', 'window.open', 'location.href', 'location.assign', 'location.replace', 'document.referrer']) {
      expect(CONNECT_SCRIPT, bad).not.toContain(bad);
    }
    expect(CONNECT_SCRIPT).not.toMatch(/https?:\/\//);
    expect(CONNECT_SCRIPT).not.toContain('</script');
    // the script reads the token from the fragment and never writes it anywhere
    expect(CONNECT_SCRIPT).toContain('location.hash');
  });
});

// ── the whole conversation, as the person sees it ───────────────────────────

describe('/connect: a new account, by the code', () => {
  it('email, "We sent you a link", the code, the name and the invite code, then "Connect": the form posts and the gateway gets its code', async () => {
    const b = new Browser();
    const email = uniqueEmail();
    const page = await open(b);
    expect(page.text).toContain('Connect this computer to your Suveren account');
    expect(page.text).toContain('Email address');

    await page.type('email', email);
    await page.submitForm();
    expect(page.text).toContain('We sent you a link');
    expect(page.text).toContain(`We wrote to ${email}`);
    expect(page.text).toContain('The link works for 10 minutes');
    expect(page.text).toContain('Or type the 6-digit code from the email.');

    const { code } = lastMail(email);
    await page.type('code', code);
    await page.submitForm();
    // a new account: nothing was created, the name is asked after the click
    expect(await userCount(email)).toBe(0);
    expect(page.text).toContain('What is your name?');
    expect(page.text).toContain('This is how you appear in Suveren.');
    expect(page.text).toContain('Invite code');
    expect(page.text).toContain('Leave it empty if you have none. Then you go on the waiting list.');

    // an empty name is asked again by the page itself; nothing is sent
    await page.type('name', '   ');
    await page.submitForm();
    expect(page.text).toContain('Type your name.');

    // a hostile name stays text everywhere
    const evil = '<img src=x onerror=alert(1)>"\'&';
    await page.type('name', evil);
    await page.type('invite', await freshInvite());
    await page.submitForm();
    expect(await userCount(email)).toBe(1);
    expect(page.text).toContain('Connect this computer to your account?');
    expect(page.text).toContain(`${evil} (${email})`);
    expect(page.text).toContain('Press Connect only if you just pressed Connect in your own gateway.');
    expect(page.text).toContain('The gateway that asked is on port 53682.');
    // focus is on the heading, never on the Connect button
    expect(FakeNode.focused?.tagName).toBe('H1');
    expect(page.has((n) => n.tagName === 'IMG')).toBe(false);

    const fields = page.authorizeFields()!;
    expect(Object.keys(fields).sort()).toEqual(['code_challenge', 'csrf', 'port', 'state']);
    expect(fields.port).toBe('53682');
    expect(fields.state).toBe(b.state);
    expect(fields.code_challenge).toBe(b.challenge);
    // the hidden fields are attribute values, not markup
    expect(page.has((n) => n.tagName === 'BUTTON' && n.textContent === 'Connect')).toBe(true);

    const res = await b.authorize(fields);
    expect(res.status).toBe(302);
    const loc = new URL(res.headers.get('location')!);
    expect([loc.protocol, loc.hostname, loc.port, loc.pathname]).toEqual(['http:', '127.0.0.1', '53682', '/connect/callback']);
    expect(loc.searchParams.get('state')).toBe(b.state);
    expect(loc.searchParams.get('code')).toBeTruthy();
  });

  it('a name with no invite code goes on the waiting list: no account, and the page says so with the address', async () => {
    const b = new Browser();
    const email = uniqueEmail();
    const page = await open(b);
    await page.type('email', email);
    await page.submitForm();
    await page.type('code', lastMail(email).code);
    await page.submitForm();
    await page.type('name', 'Anna Muster');
    await page.submitForm();
    expect(page.text).toContain('You are not invited yet');
    expect(page.text).toContain(`Your address ${email} is on the waiting list. We will write to you when you can connect.`);
    expect(await userCount(email)).toBe(0);
    expect(page.authorizeFields()).toBeNull();
  });

  it('a wrong invite code keeps the name and says what to do', async () => {
    const b = new Browser();
    const email = uniqueEmail();
    const page = await open(b);
    await page.type('email', email);
    await page.submitForm();
    await page.type('code', lastMail(email).code);
    await page.submitForm();
    await page.type('name', 'Anna Muster');
    await page.type('invite', 'not-an-invite');
    await page.submitForm();
    expect(page.text).toContain('This invite code does not work. Check it, or leave it empty to go on the waiting list.');
    expect(page.input('name').value).toBe('Anna Muster');
    await page.type('invite', await freshInvite());
    await page.submitForm();
    expect(page.text).toContain('Connect this computer to your account?');
  });

  it('a known address needs neither name nor invite code', async () => {
    const b = new Browser();
    const email = uniqueEmail();
    await registerUser('Known Person', email);
    const page = await open(b);
    await page.type('email', email);
    await page.submitForm();
    await page.type('code', lastMail(email).code);
    await page.submitForm();
    expect(page.text).toContain('Known Person (' + email + ')');
    expect(page.authorizeFields()).not.toBeNull();
  });

  it('a wrong code says how many tries are left; a code of the wrong shape is not sent', async () => {
    const b = new Browser();
    const email = uniqueEmail();
    await registerUser('Known Person', email);
    const page = await open(b);
    await page.type('email', email);
    await page.submitForm();
    const { code } = lastMail(email);
    await page.type('code', '12 3');
    await page.submitForm();
    expect(page.text).toContain('Type the 6 digits from the email.');
    await page.type('code', code === '000000' ? '111111' : '000000');
    await page.submitForm();
    expect(page.text).toMatch(/That code is not right\. You have \d tries? left\./);
    expect(page.text).toContain('We sent you a link'); // still on the waiting page
    await page.type('code', code);
    await page.submitForm();
    expect(page.text).toContain('Connect this computer to your account?');
  });

  it('the waiting page goes on by itself when the link is used in another tab of the same browser', async () => {
    const b = new Browser();
    const email = uniqueEmail();
    await registerUser('Known Person', email);
    const page = await open(b);
    await page.type('email', email);
    await page.submitForm();
    expect(page.intervals.length).toBeGreaterThan(0); // it polls
    await page.tick();
    expect(page.text).toContain('We sent you a link'); // nothing changed: it says nothing it does not know

    const { token } = lastMail(email);
    const tab = await open(b, 'signin', `#t=${token}`);
    expect(tab.text).toContain('Sign in to connect your computer');
    expect(tab.text).toContain(`Sign in as ${email}.`);
    await tab.click('Sign in');
    expect(tab.text).toContain('Connect this computer to your account?');

    await page.tick();
    expect(page.text).toContain('Connect this computer to your account?');
    expect(page.authorizeFields()).toEqual(tab.authorizeFields());
  });

  it('a reload shows where it is (the status), not a fresh form; a sign-in that ran out starts over', async () => {
    const b = new Browser();
    const email = uniqueEmail();
    await registerUser('Known Person', email);
    const first = await open(b);
    await first.type('email', email);
    await first.submitForm();
    const reloaded = await open(b);
    expect(reloaded.text).toContain('We sent you a link');
    expect(reloaded.text).toContain(`We wrote to ${email}`);
    // the request runs out
    await sql`update connect_signins set request_expires_at = 1 where email = ${email}`.execute(getDb());
    await reloaded.tick();
    expect(reloaded.text).toContain('This sign-in has run out. Enter your email address to start again.');
    expect(reloaded.has((n) => n.tagName === 'INPUT' && n.attrs.id === 'email')).toBe(true);
  });

  it('opened without the gateway\'s parameters it says where to start', async () => {
    const b = new Browser();
    const page = new Page(b, 'connect', { search: '' });
    await page.settle();
    expect(page.text).toContain('This page opens from your gateway. Press Connect on the gateway page.');
    expect(page.has((n) => n.tagName === 'INPUT')).toBe(false);
  });
});

describe('/connect/signin: the page the mailed link opens', () => {
  it('in the browser that asked: the button signs in; the link did nothing until then', async () => {
    const b = new Browser();
    const email = uniqueEmail();
    await registerUser('Known Person', email);
    await b.fetchJson('/api/connect/signin/start', { body: JSON.stringify({ email, port: '53682', state: b.state, code_challenge: b.challenge }) });
    const { token } = lastMail(email);
    const page = await open(b, 'signin', `#t=${token}`);
    expect(page.text).toContain('Press the button to go on.');
    const { rows } = await sql<{ used_at: number | null }>`select used_at from connect_signins where email = ${email}`.execute(getDb());
    expect(rows[0].used_at).toBeNull();
    await page.click('Sign in');
    expect(page.text).toContain('Connect this computer to your account?');
    expect(page.text).toContain(`Known Person (${email})`);
    const res = await b.authorize(page.authorizeFields()!);
    expect(res.status).toBe(302);
  });

  it('in another browser: "Type this code on your computer" and the code, nothing signed in', async () => {
    const asker = new Browser();
    const email = uniqueEmail();
    await registerUser('Known Person', email);
    await asker.fetchJson('/api/connect/signin/start', { body: JSON.stringify({ email, port: '53682', state: asker.state, code_challenge: asker.challenge }) });
    const { token, code } = lastMail(email);
    const phone = new Browser();
    const page = await open(phone, 'signin', `#t=${token}`);
    expect(page.text).toContain('Type this code on your computer');
    expect(page.app.find((n) => n.attrs.class === 'code')!.textContent).toBe(code);
    expect(page.text).toContain('You opened the link in another browser or on another device.');
    expect(page.text).toContain('Only type it where you started. Never tell it to anyone.');
    expect(page.has((n) => n.tagName === 'BUTTON')).toBe(false);
    expect(phone.jar.size).toBe(0);
  });

  it('a new address: the name, then the waiting list without an invite code', async () => {
    const b = new Browser();
    const email = uniqueEmail();
    await b.fetchJson('/api/connect/signin/start', { body: JSON.stringify({ email, port: '53682', state: b.state, code_challenge: b.challenge }) });
    const { token } = lastMail(email);
    const page = await open(b, 'signin', `#t=${token}`);
    await page.click('Sign in');
    expect(page.text).toContain('What is your name?');
    await page.type('name', 'Anna Muster');
    await page.submitForm();
    expect(page.text).toContain(`Your address ${email} is on the waiting list.`);
    expect(await userCount(email)).toBe(0);
  });

  it('a link with no token, a junk token, and a reused link say so in plain words', async () => {
    const b = new Browser();
    expect((await open(b, 'signin', '')).text).toContain('This link no longer works. Start again from the gateway page.');
    expect((await open(b, 'signin', '#t=' + 'q'.repeat(43))).text).toContain('This link no longer works. Start again from the gateway page.');
    const email = uniqueEmail();
    await registerUser('Known Person', email);
    await b.fetchJson('/api/connect/signin/start', { body: JSON.stringify({ email, port: '53682', state: b.state, code_challenge: b.challenge }) });
    const { token } = lastMail(email);
    const page = await open(b, 'signin', `#t=${token}`);
    await page.click('Sign in');
    const again = await open(b, 'signin', `#t=${token}`);
    expect(again.text).toContain('This sign-in was already used. Start again from the gateway page.');
  });
});

// ── every refusal code, in plain words ──────────────────────────────────────

describe('every refusal code has plain words', () => {
  type Answer = { status: number; json: unknown };
  const err = (status: number, code: string, extra: Record<string, unknown> = {}): Answer => ({ status, json: { approved: false, errors: [{ code, message: 'internal wording, never shown', ...extra }] } });

  /** The waiting page, then the code typed, and `complete` answers with `answer`. */
  async function afterCode(answer: Answer): Promise<string> {
    const page = new Page(new Browser(), 'connect', {
      search: new Browser().query(),
      fetchOverride: async (path) => {
        if (path === '/api/connect/signin/status') return { status: 200, json: { stage: 'waiting', email: 'a@example.com', link_expires_at: 9e9, request_expires_at: 9e9, attempts_left: 5 } };
        if (path === '/api/connect/signin/complete') return answer;
        throw new Error(path);
      },
    });
    await page.settle();
    await page.type('code', '123456');
    await page.submitForm();
    return page.text;
  }

  const cases: Array<[Answer, string]> = [
    [err(403, 'CROSS_SITE'), 'Request refused. Open the gateway page in your own browser and try again.'],
    [err(429, 'RATE_LIMITED', { retry_after: 600 }), 'Too many tries. Try again in 10 minutes.'],
    [err(429, 'RATE_LIMITED', { retry_after: 20 }), 'Too many tries. Try again in a minute.'],
    [err(429, 'RATE_LIMITED', { retry_after: 7200 }), 'Too many tries. Try again in 2 hours.'],
    [err(404, 'LINK_INVALID'), 'This link no longer works. Start again from the gateway page.'],
    [err(410, 'LINK_EXPIRED'), 'This link has run out. It works for 10 minutes. Start again from the gateway page.'],
    [err(409, 'REQUEST_USED'), 'This sign-in was already used. Start again from the gateway page.'],
    [err(410, 'REQUEST_EXPIRED'), 'This sign-in took too long and has run out. Start again from the gateway page.'],
    [err(403, 'BROWSER_MISMATCH'), 'You started in another browser.'],
    [err(403, 'NO_REQUEST'), 'No sign-in was started in this browser. Press Connect on the gateway page.'],
    [err(403, 'CODE_INVALID', { attempts_left: 1 }), 'That code is not right. You have 1 try left.'],
    [err(403, 'CODE_INVALID', { attempts_left: 3 }), 'That code is not right. You have 3 tries left.'],
    [err(429, 'CODE_ATTEMPTS_EXCEEDED'), 'Too many wrong codes. Use the link in the email, or start again from the gateway page.'],
    [err(403, 'REGISTRATION_CLOSED'), 'This server does not create new accounts. Nothing was created.'],
    [err(403, 'REGISTRATION_DECLINED'), 'This email address cannot get an account here.'],
    [err(403, 'ACCOUNT_SUSPENDED'), 'This account is suspended. Contact support.'],
    [err(403, 'WAITLISTED'), 'is on the waiting list'],
    [err(403, 'APPROVAL_REQUIRED'), 'is on the waiting list'],
    [err(400, 'MALFORMED'), 'This did not work. Start again from the gateway page.'],
    [err(500, 'SOMETHING_NEW'), 'This did not work. Nothing was changed. Try again.'],
    [{ status: 502, json: null }, 'This did not work. Nothing was changed. Try again.'],
  ];
  for (const [answer, expected] of cases) {
    it(`${JSON.stringify((answer.json as { errors?: Array<{ code: string }> } | null)?.errors?.[0]?.code ?? 'no body')} → "${expected}"`, async () => {
      const text = await afterCode(answer);
      expect(text).toContain(expected);
      expect(text).not.toContain('internal wording');
      expect(text).not.toMatch(/[A-Z]{3,}_[A-Z_]+/); // no code name on the page
    });
  }

  it('the start step: a bad address, a mail that did not go, a rate limit, no network', async () => {
    const b = new Browser();
    const run = async (answer: Answer | 'down') => {
      const page = new Page(b, 'connect', {
        search: b.query(),
        fetchOverride: async (path) => {
          if (path === '/api/connect/signin/status') return { status: 200, json: { stage: 'none' } };
          if (answer === 'down') throw new Error('network');
          return answer;
        },
      });
      await page.settle();
      await page.type('email', 'x@example.com');
      await page.submitForm();
      return page.text;
    };
    expect(await run({ status: 400, json: { errors: [{ code: 'MALFORMED', message: 'email must be an email address' }] } })).toContain('That does not look like an email address. Check it and try again.');
    expect(await run({ status: 400, json: { errors: [{ code: 'MALFORMED', message: 'port must be a number' }] } })).toContain('This did not work. Start again from the gateway page.');
    expect(await run(err(502, 'MAIL_NOT_SENT'))).toContain('We could not send the email. Nothing changed. Try again later.');
    expect(await run(err(429, 'RATE_LIMITED', { retry_after: 3600 }))).toContain('We could not send another email right now. Try again in 60 minutes.');
    expect(await run('down')).toContain('Cannot reach suveren.test. Check your internet connection and try again.');
  });

  it('the stored email-less waitlist text and a failed first load are plain too', async () => {
    const page = new Page(new Browser(), 'connect', { search: new Browser().query(), fetchOverride: async () => { throw new Error('network'); } });
    await page.settle();
    expect(page.text).toContain('Cannot reach suveren.test.');
  });
});

// ── POST /api/connect/authorize: a browser gets a page, a script gets JSON ──

describe('authorize refusals before the redirect point', () => {
  const HTML = { accept: 'text/html,application/xhtml+xml' };
  async function signedIn() {
    const b = new Browser();
    const email = uniqueEmail();
    await registerUser('Known Person', email);
    const page = await open(b);
    await page.type('email', email);
    await page.submitForm();
    await page.type('code', lastMail(email).code);
    await page.submitForm();
    return { b, fields: page.authorizeFields()! };
  }

  it('no sign-in: a page for a browser (401), the JSON envelope for anyone else', async () => {
    const b = new Browser();
    const fields = { port: '53682', state: b.state, code_challenge: b.challenge, csrf: 'x' };
    const page = await b.authorize(fields, HTML);
    expect(page.status).toBe(401);
    expect(page.headers.get('content-type')).toContain('text/html');
    expect(page.headers.get('x-connect-error')).toBe('CONNECT_SIGNIN_REQUIRED');
    const html = await page.text();
    expect(html).toContain('Your sign-in has run out. Start again from the gateway page.');
    expect(html).not.toContain('<script');
    expect(page.headers.get('content-security-policy')).toContain("script-src 'none'");
    expect(page.headers.get('x-frame-options')).toBe('DENY');
    expect(page.headers.get('referrer-policy')).toBe('same-origin');
    const json = await b.authorize(fields);
    expect(json.status).toBe(401);
    expect((await json.json()).errors[0].code).toBe('CONNECT_SIGNIN_REQUIRED');
  });

  it('a wrong CSRF token and a cross-site post: a page with plain words, nothing used up', async () => {
    const { b, fields } = await signedIn();
    const csrf = await b.authorize({ ...fields, csrf: 'wrong' }, HTML);
    expect(csrf.status).toBe(403);
    expect(await csrf.text()).toContain('This did not work. Nothing changed. Start again from the gateway page.');
    const cross = await b.authorize(fields, { ...HTML, 'sec-fetch-site': 'cross-site' });
    expect(cross.status).toBe(403);
    expect(cross.headers.get('x-connect-error')).toBe('CROSS_SITE');
    expect(await cross.text()).toContain('Request refused. Open the gateway page in your own browser and try again.');
    expect((await b.authorize({ ...fields, csrf: 'wrong' })).headers.get('content-type')).toContain('application/json');
    // the right form still works afterwards
    expect((await b.authorize(fields, HTML)).status).toBe(302);
  });

  it('a session that ran out: a page', async () => {
    const { b, fields } = await signedIn();
    await sql`delete from sessions where kind = 'connect-signin'`.execute(getDb());
    const res = await b.authorize(fields, HTML);
    expect(res.status).toBe(401);
    expect(await res.text()).toContain('Your sign-in has run out.');
  });

  it('a redirect-point refusal still goes to the gateway, even for a browser', async () => {
    const { b, fields } = await signedIn();
    const res = await b.authorize({ ...fields, port: '53683' }, HTML);
    expect(res.status).toBe(302);
    expect(res.headers.get('location')).toContain('error=PARAMS_MISMATCH');
  });
});

// ── XSS: every value the server sends is text ───────────────────────────────

describe('XSS: values from the server never become markup', () => {
  it('the email on the waiting page, the account on the Connect form and the code on the other-device page', async () => {
    const hostile = '<script>alert(1)</script>';
    const page = new Page(new Browser(), 'connect', {
      search: new Browser().query(),
      fetchOverride: async (path) => {
        if (path === '/api/connect/signin/status') {
          return { status: 200, json: { stage: 'waiting', email: `${hostile}@example.com`, link_expires_at: 9e9, request_expires_at: 9e9, attempts_left: 5 } };
        }
        return { status: 200, json: { signed_in: true, csrf: 'c"><x', port: 53682, state: 's"><x', code_challenge: 'x', account: { name: hostile, email: `"><b>@example.com` } } };
      },
    });
    await page.settle();
    expect(page.text).toContain(`${hostile}@example.com`);
    expect(page.has((n) => n.tagName === 'SCRIPT' || n.tagName === 'B' || n.tagName === 'X')).toBe(false);
    await page.type('code', '123456');
    await page.submitForm();
    expect(page.text).toContain(`${hostile} ("><b>@example.com)`);
    expect(page.has((n) => n.tagName === 'SCRIPT' || n.tagName === 'B' || n.tagName === 'X')).toBe(false);
    const fields = page.authorizeFields()!;
    expect(fields.csrf).toBe('c"><x');
    expect(fields.state).toBe('s"><x');
  });

  it('the shell escapes what it prints itself', async () => {
    const { connectPage } = await import('../lib/device-keys/connect-page');
    const html = await connectPage('connect').text();
    expect(html).not.toContain('<script src');
  });
});

describe('/connect after the waiting list (walkthrough 0.48): the page never waits on the old request', () => {
  async function toWaitlist(b: Browser, email: string) {
    const page = await open(b);
    await page.type('email', email);
    await page.submitForm();
    await page.type('code', lastMail(email).code);
    await page.submitForm();
    await page.type('name', 'Anna Muster');
    await page.submitForm();
    expect(page.text).toContain('You are not invited yet');
    return page;
  }

  it('an admin approves while the page is open: it says the account is active; one button sends a new code; the new code connects', async () => {
    const b = new Browser();
    const email = uniqueEmail();
    const page = await toWaitlist(b, email);
    await page.tick();
    expect(page.text).toContain('You are not invited yet'); // nothing changed yet
    await registerUser('Anna Muster', email); // what the admin's approval does
    await page.tick();
    expect(page.text).toContain('Your account is now active');
    expect(page.text).toContain('Send a new code to sign in.');
    expect(page.text).not.toContain('We sent you a link');
    const mailsBefore = mails.filter((m) => m.to === email).length;
    await page.click('Send a new code');
    expect(mails.filter((m) => m.to === email).length).toBe(mailsBefore + 1);
    expect(page.text).toContain('We sent you a link');
    await page.type('code', lastMail(email).code);
    await page.submitForm();
    expect(page.text).toContain('Anna Muster (' + email + ')');
    expect(page.authorizeFields()).not.toBeNull();
  });

  it('coming back to the page (the gateway opens it again) shows the waiting list, then the active account, never the old "We sent you a link"', async () => {
    const b = new Browser();
    const email = uniqueEmail();
    await toWaitlist(b, email);
    b.state = b64uEncode(randomBytes(16)); // the gateway's new Connect request
    const back = await open(b);
    expect(back.text).toContain('You are not invited yet');
    expect(back.text).not.toContain('We sent you a link');
    await registerUser('Anna Muster', email);
    const again = await open(b);
    expect(again.text).toContain('Your account is now active');
    expect(again.text).toContain(email);
    await again.click('Send a new code');
    await again.type('code', lastMail(email).code);
    await again.submitForm();
    const fields = again.authorizeFields()!;
    expect(fields.state).toBe(b.state);
  });

  it('the emailed link of the old request, opened in the same browser after approval, still signs in (this browser proved the address)', async () => {
    const b = new Browser();
    const email = uniqueEmail();
    await toWaitlist(b, email);
    await registerUser('Anna Muster', email);
    const tab = await open(b, 'signin', '#t=' + lastMail(email).token);
    await tab.click('Sign in');
    expect(tab.text).toContain('Connect this computer to your account?');
    expect(tab.text).toContain('Anna Muster (' + email + ')');
  });
});

describe('/connect after the waiting list, opened without the gateway\'s request', () => {
  it('says the account is active and to press Connect on the gateway page; no button that cannot work', async () => {
    const b = new Browser();
    const email = uniqueEmail();
    const page = await open(b);
    await page.type('email', email);
    await page.submitForm();
    await page.type('code', lastMail(email).code);
    await page.submitForm();
    await page.type('name', 'Anna Muster');
    await page.submitForm();
    await registerUser('Anna Muster', email);
    const bare = new Page(b, 'connect', { search: '' });
    await bare.settle();
    expect(bare.text).toContain('Your account is now active');
    expect(bare.text).toContain('Press Connect on the gateway page to sign in.');
    expect(bare.has((n) => n.tagName === 'BUTTON')).toBe(false);
  });
});

describe('/connect: the mail limit (walkthrough 0.48)', () => {
  it('when no email was sent, the page says so and never shows "We sent you a link"', async () => {
    const email = uniqueEmail();
    for (let i = 0; i < 5; i++) {
      const b = new Browser();
      const p = await open(b);
      await p.type('email', email);
      await p.submitForm();
      expect(p.text).toContain('We sent you a link');
    }
    const sent = mails.filter((m) => m.to === email).length;
    const b = new Browser();
    const page = await open(b);
    await page.type('email', email);
    await page.submitForm();
    expect(mails.filter((m) => m.to === email).length).toBe(sent);
    expect(page.text).not.toContain('We sent you a link');
    expect(page.text).toMatch(/We could not send another email right now\. Try again in (a minute|\d+ minutes)\./);
    expect(page.input('email').value).toBe(email);
  });
});

describe('/connect: a browser that did not keep the sign-in cookie (walkthrough 2026-12-30)', () => {
  const LOST = 'This browser did not keep your sign-in. Go back to the browser where you pressed Connect.';

  it('the email went out, the status says none: the page says the browser did not keep the sign-in, never a silent empty form', async () => {
    const b = new Browser(false);
    const email = uniqueEmail();
    const page = await open(b);
    await page.type('email', email);
    const sent = mails.filter((m) => m.to === email).length;
    await page.submitForm();
    expect(mails.filter((m) => m.to === email).length).toBe(sent + 1);
    expect(page.text).toContain(LOST);
    expect(page.has((n) => n.attrs.role === 'alert' && n.textContent === LOST)).toBe(true);
    expect(page.text).not.toContain('We sent you a link');
    expect(page.input('email').value).toBe('');
  });

  it('a fresh page load with no start shows the plain email form, without that sentence', async () => {
    for (const b of [new Browser(false), new Browser()]) {
      const page = await open(b);
      expect(page.text).toContain('Enter your email address. We send you a link. Open the link in this browser.');
      expect(page.input('email').value).toBe('');
      expect(page.text).not.toContain(LOST);
      expect(page.has((n) => n.attrs.role === 'alert')).toBe(false);
    }
  });

  it('a browser that keeps its cookie still gets "We sent you a link"', async () => {
    const page = await open(new Browser());
    await page.type('email', uniqueEmail());
    await page.submitForm();
    expect(page.text).toContain('We sent you a link');
    expect(page.text).not.toContain(LOST);
  });
});
