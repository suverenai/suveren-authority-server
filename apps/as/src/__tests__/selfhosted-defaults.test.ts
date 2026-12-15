/**
 * A company's server (the default; here also through the deprecated SUVEREN_EDITION=self-hosted) never contacts
 * suveren.ai or GitHub and never presents itself as suveren.ai. The deprecated SUVEREN_EDITION=master stands for
 * the values suveren.ai ran with: its twins pin them. Where a behaviour is now the same for every server, the
 * test says so.
 */
import { describe, it, expect, beforeEach, afterEach, vi } from 'vitest';
import { NextRequest } from 'next/server';

function prodEnv(edition: 'master' | 'self-hosted') {
  vi.stubEnv('NODE_ENV', 'production');
  vi.stubEnv('NEXT_PHASE', '');
  vi.stubEnv('SUVEREN_ALLOW_EPHEMERAL', '');
  vi.stubEnv('SUVEREN_EDITION', edition);
  vi.stubEnv('SP_PRIVATE_KEY', 'aa'.repeat(32));
  vi.stubEnv('SUVEREN_SIGNING_KEY_FILE', '');
  vi.stubEnv('SUVEREN_DB_URL', 'postgres://user:pass@localhost:5432/suveren_as');
  vi.stubEnv('SUVEREN_SEED_DEV_USERS', '');
  vi.stubEnv('EMAIL_TRANSPORT', '');
  vi.stubEnv('BREVO_API_KEY', '');
  vi.stubEnv('SMTP_URL', '');
  vi.stubEnv('EMAIL_FROM', '');
  vi.stubEnv('SUVEREN_PUBLIC_URL', '');
  vi.stubEnv('NEXT_PUBLIC_SITE_URL', '');
  vi.stubEnv('SUVEREN_TRUSTED_PROXY', '');
  vi.stubEnv('SUVEREN_VAPID_PRIVATE_KEY', '');
  vi.stubEnv('SUVEREN_VAPID_PRIVATE_KEY_FILE', '');
  vi.stubEnv('SUVEREN_VAPID_SUBJECT', '');
  vi.stubEnv('SUVEREN_DEVICE_KEYS', '');
  vi.stubEnv('SUVEREN_ISSUER_NAME', '');
  vi.stubEnv('SUVEREN_PROFILE_SOURCE', '');
  vi.stubEnv('HAP_PROFILE_SOURCES', '');
  vi.stubEnv('VERCEL_ENV', '');
  vi.stubEnv('VERCEL_URL', '');
}
function selfHostedOk() {
  prodEnv('self-hosted');
  vi.stubEnv('SUVEREN_PUBLIC_URL', 'https://as.example-company.test');
  vi.stubEnv('SUVEREN_ISSUER_NAME', 'Example Company');
  vi.stubEnv('SUVEREN_TRUSTED_PROXY', 'none');
}

beforeEach(() => vi.resetModules());
afterEach(() => vi.unstubAllEnvs());

describe('SITE_URL / ISSUER_NAME', () => {
  it('hosted: unchanged defaults', async () => {
    prodEnv('master');
    const c = await import('../lib/config');
    expect(c.SITE_URL).toBe('https://www.suveren.ai');
    expect(c.ISSUER_NAME).toBe('suveren.ai');
    expect(c.VERIFIER_DID).toBe('did:web:suveren.ai');
    expect(c.SUPPORT_WHO).toBe('Suveren support');
  });
  it('self-hosted: takes the configured address and name, never suveren.ai', async () => {
    selfHostedOk();
    const c = await import('../lib/config');
    expect(c.SITE_URL).toBe('https://as.example-company.test');
    expect(c.ISSUER_NAME).toBe('Example Company');
    expect(c.VERIFIER_DID).toBe('did:web:as.example-company.test');
  });
  it('self-hosted without settings: no suveren.ai anywhere in the fallbacks', async () => {
    prodEnv('self-hosted');
    const c = await import('../lib/config');
    expect(c.SITE_URL).not.toMatch(/suveren/);
    expect(c.ISSUER_NAME).not.toMatch(/suveren/);
    expect(c.VERIFIER_DID).not.toMatch(/suveren/);
  });
});

describe('public address: SUVEREN_PUBLIC_URL (run time) versus NEXT_PUBLIC_SITE_URL (inlined at build)', () => {
  it('self-hosted ignores NEXT_PUBLIC_SITE_URL', async () => {
    selfHostedOk();
    vi.stubEnv('NEXT_PUBLIC_SITE_URL', 'https://baked-in.example');
    const c = await import('../lib/config');
    expect(c.SITE_URL).toBe('https://as.example-company.test');
  });
  it('self-hosted: a trailing slash is removed', async () => {
    selfHostedOk();
    vi.stubEnv('SUVEREN_PUBLIC_URL', 'https://as.example-company.test/');
    expect((await import('../lib/config')).SITE_URL).toBe('https://as.example-company.test');
  });
  it('self-hosted: NEXT_PUBLIC_SITE_URL no longer satisfies the start check', async () => {
    prodEnv('self-hosted');
    vi.stubEnv('SUVEREN_ISSUER_NAME', 'Example Company');
    vi.stubEnv('SUVEREN_TRUSTED_PROXY', 'none');
    vi.stubEnv('NEXT_PUBLIC_SITE_URL', 'https://baked-in.example');
    const { validateConfig } = await import('../lib/config');
    expect(() => validateConfig()).toThrow(/set SUVEREN_PUBLIC_URL/i);
  });
  it('master twin: NEXT_PUBLIC_SITE_URL is used as before when SUVEREN_PUBLIC_URL is unset', async () => {
    prodEnv('master');
    vi.stubEnv('NEXT_PUBLIC_SITE_URL', 'https://www.suveren.ai/');
    const c = await import('../lib/config');
    expect(c.SITE_URL).toBe('https://www.suveren.ai');
    expect(c.ISSUER_NAME).toBe('suveren.ai');
  });
  it('every mode: SUVEREN_PUBLIC_URL, when set, wins over NEXT_PUBLIC_SITE_URL', async () => {
    for (const multi of ['on', 'off']) {
      vi.resetModules();
      prodEnv('master');
      vi.stubEnv('SUVEREN_EDITION', '');
      vi.stubEnv('SUVEREN_MULTI_COMPANY', multi);
      vi.stubEnv('NEXT_PUBLIC_SITE_URL', 'https://www.suveren.ai/');
      vi.stubEnv('SUVEREN_PUBLIC_URL', 'https://other.example');
      expect((await import('../lib/config')).SITE_URL).toBe('https://other.example');
    }
  });
});

describe('validateConfig — self-hosted requirements', () => {
  it('passes with everything set', async () => {
    selfHostedOk();
    const { validateConfig } = await import('../lib/config');
    expect(() => validateConfig()).not.toThrow();
  });
  it('lists one message per missing item', async () => {
    prodEnv('self-hosted');
    const { validateConfig } = await import('../lib/config');
    let msg = '';
    try { validateConfig(); } catch (e) { msg = (e as Error).message; }
    expect(msg).toMatch(/SUVEREN_PUBLIC_URL/);
    expect(msg).toMatch(/SUVEREN_ISSUER_NAME/);
    expect(msg).toMatch(/SUVEREN_TRUSTED_PROXY/);
    expect(msg.match(/^ {2}- /gm)).toHaveLength(3);
  });
  it('refuses a non-https public address', async () => {
    selfHostedOk();
    vi.stubEnv('SUVEREN_PUBLIC_URL', 'http://as.example-company.test');
    const { validateConfig } = await import('../lib/config');
    expect(() => validateConfig()).toThrow(/must be an absolute https/);
  });
  it('refuses both SP_PRIVATE_KEY and SUVEREN_SIGNING_KEY_FILE', async () => {
    selfHostedOk();
    vi.stubEnv('SUVEREN_SIGNING_KEY_FILE', '/run/secrets/key');
    const { validateConfig } = await import('../lib/config');
    expect(() => validateConfig()).toThrow(/only one of SP_PRIVATE_KEY and SUVEREN_SIGNING_KEY_FILE/);
  });
  it('refuses remote profiles without own sources', async () => {
    selfHostedOk();
    vi.stubEnv('SUVEREN_PROFILE_SOURCE', 'remote');
    const m = await import('../lib/config');
    expect(() => m.validateConfig()).toThrow(/HAP_PROFILE_SOURCES/);
  });
  it('refuses an invalid profile source mode', async () => {
    selfHostedOk();
    vi.stubEnv('SUVEREN_PROFILE_SOURCE', 'github');
    const m = await import('../lib/config');
    expect(() => m.validateConfig()).toThrow(/SUVEREN_PROFILE_SOURCE must be/);
  });
  it('accepts remote with explicit sources', async () => {
    selfHostedOk();
    vi.stubEnv('SUVEREN_PROFILE_SOURCE', 'remote');
    vi.stubEnv('HAP_PROFILE_SOURCES', '[{"name":"own","url":"https://github.com/example-company/profiles"}]');
    const { validateConfig } = await import('../lib/config');
    expect(() => validateConfig()).not.toThrow();
  });
  it.each([
    ['a non-GitHub address', '[{"name":"own","url":"https://git.example-company.test/profiles"}]', /only be read from https:\/\/github\.com/],
    ['github.com only in the path', '[{"name":"own","url":"https://evil.test/github.com/a/b"}]', /only be read from https:\/\/github\.com/],
    ['http GitHub', '[{"name":"own","url":"http://github.com/a/b"}]', /only be read from https:\/\/github\.com/],
    ['invalid JSON', '[{"name":', /not valid JSON/],
    ['an empty list', '[]', /non-empty/],
    ['not a list', '{"name":"own"}', /non-empty/],
  ])('refuses remote sources: %s', async (_n, value, re) => {
    selfHostedOk();
    vi.stubEnv('SUVEREN_PROFILE_SOURCE', 'remote');
    vi.stubEnv('HAP_PROFILE_SOURCES', value);
    const { validateConfig } = await import('../lib/config');
    expect(() => validateConfig()).toThrow(re);
  });
  it('master twin: the same unusable sources are refused at start too (now the same check for every server)', async () => {
    prodEnv('master');
    vi.stubEnv('HAP_PROFILE_SOURCES', '[{"name":"own","url":"https://git.example-company.test/profiles"}]');
    const { validateConfig } = await import('../lib/config');
    expect(() => validateConfig()).toThrow(/remote profiles can only be read from https:\/\/github\.com/);
  });
  it('an unreadable HAP_PROFILE_SOURCES means no remote sources, in every mode (no GitHub fallback)', async () => {
    const warn = vi.spyOn(console, 'warn').mockImplementation(() => {});
    for (const edition of ['self-hosted', 'master'] as const) {
      vi.resetModules();
      prodEnv(edition);
      vi.stubEnv('HAP_PROFILE_SOURCES', '{bad');
      const f = await import('../lib/profile-fetcher');
      expect(f.getProfileSources()).toEqual([]);
      expect(warn).toHaveBeenLastCalledWith('[ProfileFetcher] Failed to parse HAP_PROFILE_SOURCES, using no remote sources');
    }
    warn.mockRestore();
  });
  it('master twin: the alias supplies address, issuer and proxy, so none of them must be set', async () => {
    prodEnv('master');
    const { validateConfig } = await import('../lib/config');
    expect(() => validateConfig()).not.toThrow();
  });
  it('master twin: both signing keys set is refused too (now the same for every server)', async () => {
    prodEnv('master');
    vi.stubEnv('SUVEREN_SIGNING_KEY_FILE', '/run/secrets/key');
    const { validateConfig } = await import('../lib/config');
    expect(() => validateConfig()).toThrow(/Set only one of SP_PRIVATE_KEY and SUVEREN_SIGNING_KEY_FILE/);
  });
});

describe('signing key precedence', () => {
  it('self-hosted: both set is an error at key load', async () => {
    selfHostedOk();
    vi.stubEnv('SUVEREN_SIGNING_KEY_FILE', '/run/secrets/key');
    const { getKeyPair } = await import('../lib/keys');
    await expect(getKeyPair()).rejects.toThrow(/Both SP_PRIVATE_KEY and SUVEREN_SIGNING_KEY_FILE/);
  });
  it('master twin: both set is an error at key load too (now the same for every server)', async () => {
    prodEnv('master');
    vi.stubEnv('SUVEREN_SIGNING_KEY_FILE', '/does/not/exist');
    const { getKeyPair } = await import('../lib/keys');
    await expect(getKeyPair()).rejects.toThrow(/Both SP_PRIVATE_KEY and SUVEREN_SIGNING_KEY_FILE/);
  });
});

describe('profile source', () => {
  it('hosted default: remote with the GitHub source', async () => {
    prodEnv('master');
    const f = await import('../lib/profile-fetcher');
    expect(f.getProfileSourceMode()).toBe('remote');
    expect(f.getProfileSources()[0].url).toContain('github.com');
  });
  it('SUVEREN_MULTI_COMPANY=on alone does not change the profile source: bundled, no GitHub source', async () => {
    prodEnv('master');
    vi.stubEnv('SUVEREN_EDITION', '');
    vi.stubEnv('SUVEREN_MULTI_COMPANY', 'on');
    const f = await import('../lib/profile-fetcher');
    expect(f.getProfileSourceMode()).toBe('bundled');
    expect(f.getProfileSources()).toEqual([]);
  });
  it('the suveren.ai settings by name give the alias values: remote from the GitHub source', async () => {
    prodEnv('master');
    vi.stubEnv('SUVEREN_EDITION', '');
    vi.stubEnv('SUVEREN_PROFILE_SOURCE', 'remote');
    vi.stubEnv('HAP_PROFILE_SOURCES', '[{"name":"core","url":"https://github.com/humanagencyprotocol/hap-profiles"}]');
    const f = await import('../lib/profile-fetcher');
    expect(f.getProfileSourceMode()).toBe('remote');
    expect(f.getProfileSources()).toEqual([{ name: 'core', url: 'https://github.com/humanagencyprotocol/hap-profiles' }]);
  });
  it('self-hosted default: bundled, and no GitHub source', async () => {
    selfHostedOk();
    const f = await import('../lib/profile-fetcher');
    expect(f.getProfileSourceMode()).toBe('bundled');
    expect(f.getProfileSources()).toEqual([]);
  });
  it('self-hosted explicit remote is honoured', async () => {
    selfHostedOk();
    vi.stubEnv('SUVEREN_PROFILE_SOURCE', 'remote');
    const f = await import('../lib/profile-fetcher');
    expect(f.getProfileSourceMode()).toBe('remote');
  });
  it('self-hosted never calls fetch for profiles by default', async () => {
    selfHostedOk();
    const spy = vi.spyOn(globalThis, 'fetch');
    const f = await import('../lib/profile-fetcher');
    await f.loadAllProfiles();
    expect(spy).not.toHaveBeenCalled();
    spy.mockRestore();
  });
});

describe('caller key (x-forwarded-for)', () => {
  const req = (xff = '198.51.100.7, 203.0.113.9, 10.0.0.1') => new Request('http://x/', { headers: { 'x-forwarded-for': xff, 'x-real-ip': '198.51.100.2' } });
  it('master twin (alias, nothing set): leftmost, as before = SUVEREN_TRUSTED_PROXY=vercel', async () => {
    prodEnv('master');
    const { callerKey } = await import('../lib/rate-limit');
    expect(callerKey(req())).toBe('198.51.100.7');
    expect(callerKey(new Request('http://x/', { headers: { 'x-real-ip': '198.51.100.2' } }))).toBe('198.51.100.2');
    expect(callerKey(new Request('http://x/'))).toBe('unknown');
  });
  it('a setting by name wins over the alias: master with SUVEREN_TRUSTED_PROXY=2 counts from the right', async () => {
    prodEnv('master');
    vi.stubEnv('SUVEREN_TRUSTED_PROXY', '2');
    const { callerKey } = await import('../lib/rate-limit');
    expect(callerKey(req())).toBe('203.0.113.9');
  });
  it('SUVEREN_TRUSTED_PROXY=vercel on a one-company server: the leftmost entry, then x-real-ip', async () => {
    selfHostedOk();
    vi.stubEnv('SUVEREN_TRUSTED_PROXY', 'vercel');
    const { callerKey } = await import('../lib/rate-limit');
    expect(callerKey(req())).toBe('198.51.100.7');
    expect(callerKey(new Request('http://x/', { headers: { 'x-real-ip': '198.51.100.2' } }))).toBe('198.51.100.2');
    expect(callerKey(new Request('http://x/'))).toBe('unknown');
  });
  it('self-hosted none: headers ignored, one shared bucket', async () => {
    selfHostedOk();
    vi.stubEnv('SUVEREN_TRUSTED_PROXY', 'none');
    const { callerKey } = await import('../lib/rate-limit');
    expect(callerKey(req())).toBe('unknown');
  });
  it('self-hosted N: the Nth entry from the right, never the leftmost', async () => {
    selfHostedOk();
    const { callerKey } = await import('../lib/rate-limit');
    vi.stubEnv('SUVEREN_TRUSTED_PROXY', '1');
    expect(callerKey(req())).toBe('10.0.0.1');
    vi.stubEnv('SUVEREN_TRUSTED_PROXY', '2');
    expect(callerKey(req())).toBe('203.0.113.9');
    vi.stubEnv('SUVEREN_TRUSTED_PROXY', '3');
    expect(callerKey(req())).toBe('198.51.100.7');
    // a client that forges a longer list gains nothing: the right end is ours
    expect(callerKey(req('6.6.6.6, 198.51.100.7, 203.0.113.9, 10.0.0.1'))).toBe('198.51.100.7');
  });
  it('self-hosted N: a header shorter than N, or none, is the shared bucket (never x-real-ip)', async () => {
    selfHostedOk();
    vi.stubEnv('SUVEREN_TRUSTED_PROXY', '3');
    const { callerKey } = await import('../lib/rate-limit');
    expect(callerKey(req('203.0.113.9, 10.0.0.1'))).toBe('unknown');
    expect(callerKey(new Request('http://x/', { headers: { 'x-real-ip': '198.51.100.2' } }))).toBe('unknown');
  });
  it.each(['', '0', '-1', '1.5', 'yes', 'true', '1 2', '1000'])('self-hosted: %j is not a valid SUVEREN_TRUSTED_PROXY (start error, shared bucket)', async (v) => {
    selfHostedOk();
    vi.stubEnv('SUVEREN_TRUSTED_PROXY', v);
    const { callerKey } = await import('../lib/rate-limit');
    const { validateConfig } = await import('../lib/config');
    expect(callerKey(req())).toBe('unknown');
    expect(() => validateConfig()).toThrow(/SUVEREN_TRUSTED_PROXY/);
  });
  it.each(['none', '1', '2'])('self-hosted: %j passes the start check', async (v) => {
    selfHostedOk();
    vi.stubEnv('SUVEREN_TRUSTED_PROXY', v);
    const { validateConfig } = await import('../lib/config');
    expect(() => validateConfig()).not.toThrow();
  });
  it('hosted twin: SUVEREN_TRUSTED_PROXY is not required', async () => {
    prodEnv('master');
    const { validateConfig } = await import('../lib/config');
    expect(() => validateConfig()).not.toThrow();
  });
});

describe('VAPID subject', () => {
  const KEY = 'A'.repeat(43);
  it('self-hosted: with a VAPID key the subject is required', async () => {
    selfHostedOk();
    vi.stubEnv('SUVEREN_VAPID_PRIVATE_KEY', KEY);
    const { validateConfig } = await import('../lib/config');
    expect(() => validateConfig()).toThrow(/SUVEREN_VAPID_SUBJECT/);
  });
  it('self-hosted: the key from a file counts as configured', async () => {
    selfHostedOk();
    vi.stubEnv('SUVEREN_VAPID_PRIVATE_KEY_FILE', '/run/secrets/vapid');
    const { validateConfig } = await import('../lib/config');
    expect(() => validateConfig()).toThrow(/SUVEREN_VAPID_SUBJECT/);
  });
  it('self-hosted: no VAPID key, no subject needed', async () => {
    selfHostedOk();
    const { validateConfig } = await import('../lib/config');
    expect(() => validateConfig()).not.toThrow();
  });
  it.each(['mailto:it@example-company.test', 'https://as.example-company.test/contact'])('self-hosted: accepts %s', async (v) => {
    selfHostedOk();
    vi.stubEnv('SUVEREN_VAPID_PRIVATE_KEY', KEY);
    vi.stubEnv('SUVEREN_VAPID_SUBJECT', v);
    const { validateConfig } = await import('../lib/config');
    expect(() => validateConfig()).not.toThrow();
  });
  it.each(['Example Company', 'it@example-company.test', 'http://as.example-company.test', 'mailto:', 'mailto:nobody', 'https://', ])('self-hosted: refuses %j', async (v) => {
    selfHostedOk();
    vi.stubEnv('SUVEREN_VAPID_PRIVATE_KEY', KEY);
    vi.stubEnv('SUVEREN_VAPID_SUBJECT', v);
    const { validateConfig } = await import('../lib/config');
    expect(() => validateConfig()).toThrow(/SUVEREN_VAPID_SUBJECT/);
  });
  it('a suveren.ai address is accepted like any other (the rule against it was a hardcoded host)', async () => {
    selfHostedOk();
    vi.stubEnv('SUVEREN_VAPID_PRIVATE_KEY', KEY);
    vi.stubEnv('SUVEREN_VAPID_SUBJECT', 'https://suveren.ai');
    const { validateConfig } = await import('../lib/config');
    expect(() => validateConfig()).not.toThrow();
  });
  it('master twin: the alias supplies https://suveren.ai, as the old fallback https://<issuer name> did', async () => {
    prodEnv('master');
    vi.stubEnv('SUVEREN_VAPID_PRIVATE_KEY', KEY);
    const { validateConfig } = await import('../lib/config');
    expect(() => validateConfig()).not.toThrow();
  });
});

describe('texts that named Suveren support', () => {
  it('hosted: the mail texts are byte-identical to before', async () => {
    prodEnv('master');
    const { DEVICE_EVENT_MAIL: M } = await import('../lib/device-keys/device-event-mail-texts');
    expect(M.recoveryReplaced.notYou).toBe('If this was not you, someone had your old master code. Contact Suveren support at once.');
    expect(M.reset.notYou).toBe('If this was not you, someone has your master code. Contact Suveren support at once.');
    expect(M.touchIdOn.notYou).toBe('If this was not you, someone has your master code: replace it on a device you still have, and contact Suveren support.');
    expect(M.newIdentityApplied.notYou).toBe('If this was not you, contact Suveren support at once.');
  });
  it('self-hosted: they point to the administrator', async () => {
    selfHostedOk();
    const { DEVICE_EVENT_MAIL: M } = await import('../lib/device-keys/device-event-mail-texts');
    for (const t of [M.recoveryReplaced.notYou, M.reset.notYou, M.touchIdOn.notYou, M.newIdentityApplied.notYou]) {
      expect(t).toContain('your administrator');
      expect(t).not.toMatch(/Suveren support/);
    }
  });
  it('renew-key route: hosted unchanged', async () => {
    prodEnv('master');
    const r = await (await import('../app/api/auth/renew-key/route')).POST();
    expect((await r.json()).error).toBe('Key rotation is an enterprise feature. Contact service@suveren.ai if you have lost your key.');
  });
  it('renew-key route: self-hosted names the administrator', async () => {
    selfHostedOk();
    const r = await (await import('../app/api/auth/renew-key/route')).POST();
    const e = (await r.json()).error as string;
    expect(e).toContain('your administrator');
    expect(e).not.toMatch(/suveren\.ai/);
  });
  it('connect page script: suspended text, hosted unchanged', async () => {
    prodEnv('master');
    expect((await import('../lib/device-keys/connect-page')).CONNECT_SCRIPT).toContain("'This account is suspended. Contact support.'");
  });
  it('connect page script: suspended text, self-hosted administrator', async () => {
    selfHostedOk();
    expect((await import('../lib/device-keys/connect-page')).CONNECT_SCRIPT).toContain("'This account is suspended. Contact your administrator.'");
  });
});

describe('middleware CORS on /api', () => {
  const call = async (origin: string | null, path = '/api/as/pubkey') => {
    const { middleware } = await import('../middleware');
    const headers: Record<string, string> = {};
    if (origin) headers.origin = origin;
    return middleware(new NextRequest(`http://localhost${path}`, { headers }));
  };
  it('hosted: middleware adds no CORS header (next.config keeps its `*`)', async () => {
    prodEnv('master');
    const res = await call('https://evil.test');
    expect(res.headers.get('access-control-allow-origin')).toBeNull();
  });
  it('self-hosted: public origin and phone app origin are echoed, others get nothing', async () => {
    selfHostedOk();
    vi.stubEnv('SUVEREN_DEVICE_KEYS', 'on');
    vi.stubEnv('SUVEREN_APP_ORIGIN', 'https://approve.example-company.test');
    expect((await call('https://as.example-company.test')).headers.get('access-control-allow-origin')).toBe('https://as.example-company.test');
    expect((await call('https://approve.example-company.test')).headers.get('access-control-allow-origin')).toBe('https://approve.example-company.test');
    // next.config's `*` cannot be deleted from middleware, so others get the public origin (matches nobody else).
    const other = await call('https://evil.test');
    expect(other.headers.get('vary')).toContain('Origin');
    expect(other.headers.get('access-control-allow-origin')).toBe('https://as.example-company.test');
    const sandboxed = await call('null');
    expect(sandboxed.headers.get('access-control-allow-origin')).toBe('https://as.example-company.test');
  });
  it('self-hosted: the phone app origin is allowed only while device keys are on', async () => {
    selfHostedOk();
    vi.stubEnv('SUVEREN_APP_ORIGIN', 'https://approve.example-company.test');
    vi.stubEnv('SUVEREN_DEVICE_KEYS', '');
    const off = await call('https://approve.example-company.test');
    expect(off.headers.get('access-control-allow-origin')).toBe('https://as.example-company.test');
    vi.stubEnv('SUVEREN_DEVICE_KEYS', 'on');
    expect((await call('https://approve.example-company.test')).headers.get('access-control-allow-origin')).toBe('https://approve.example-company.test');
  });
  it('self-hosted: Vary: Origin on every /api answer, also the own origin and no Origin at all', async () => {
    selfHostedOk();
    for (const o of ['https://as.example-company.test', null, 'https://evil.test']) {
      expect((await call(o)).headers.get('vary')).toMatch(/(^|, )Origin/);
    }
  });
  it('hosted twin: no Vary added by middleware', async () => {
    prodEnv('master');
    expect((await call('https://evil.test')).headers.get('vary')).toBeNull();
  });
  it('self-hosted: non-api paths untouched', async () => {
    selfHostedOk();
    const res = await call('https://evil.test', '/login');
    expect(res.headers.get('access-control-allow-origin')).toBeNull();
  });
});
