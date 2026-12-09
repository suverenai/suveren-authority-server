/**
 * Self-hosted step 2: a self-hosted install never contacts suveren.ai or GitHub and never presents
 * itself as suveren.ai. The hosted edition (SUVEREN_EDITION unset) must behave exactly as before:
 * every self-hosted case below has a hosted twin that pins the old value.
 */
import { describe, it, expect, beforeEach, afterEach, vi } from 'vitest';
import { NextRequest } from 'next/server';

function prodEnv(edition: '' | 'self-hosted') {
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
  vi.stubEnv('NEXT_PUBLIC_SITE_URL', '');
  vi.stubEnv('SUVEREN_ISSUER_NAME', '');
  vi.stubEnv('SUVEREN_PROFILE_SOURCE', '');
  vi.stubEnv('HAP_PROFILE_SOURCES', '');
  vi.stubEnv('VERCEL_ENV', '');
  vi.stubEnv('VERCEL_URL', '');
}
function selfHostedOk() {
  prodEnv('self-hosted');
  vi.stubEnv('NEXT_PUBLIC_SITE_URL', 'https://as.example-company.test');
  vi.stubEnv('SUVEREN_ISSUER_NAME', 'Example Company');
}

beforeEach(() => vi.resetModules());
afterEach(() => vi.unstubAllEnvs());

describe('SITE_URL / ISSUER_NAME', () => {
  it('hosted: unchanged defaults', async () => {
    prodEnv('');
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
    expect(msg).toMatch(/NEXT_PUBLIC_SITE_URL/);
    expect(msg).toMatch(/SUVEREN_ISSUER_NAME/);
    expect(msg.match(/^ {2}- /gm)).toHaveLength(2);
  });
  it('refuses a non-https public address', async () => {
    selfHostedOk();
    vi.stubEnv('NEXT_PUBLIC_SITE_URL', 'http://as.example-company.test');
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
    vi.stubEnv('HAP_PROFILE_SOURCES', '[{"name":"own","url":"https://git.example-company.test/profiles"}]');
    const { validateConfig } = await import('../lib/config');
    expect(() => validateConfig()).not.toThrow();
  });
  it('hosted: none of these are required, and both keys set is not an error (unchanged)', async () => {
    prodEnv('');
    vi.stubEnv('SUVEREN_SIGNING_KEY_FILE', '/run/secrets/key');
    const { validateConfig } = await import('../lib/config');
    expect(() => validateConfig()).not.toThrow();
  });
});

describe('signing key precedence', () => {
  it('self-hosted: both set is an error at key load', async () => {
    selfHostedOk();
    vi.stubEnv('SUVEREN_SIGNING_KEY_FILE', '/run/secrets/key');
    const { getKeyPair } = await import('../lib/keys');
    await expect(getKeyPair()).rejects.toThrow(/Both SP_PRIVATE_KEY and SUVEREN_SIGNING_KEY_FILE/);
  });
  it('hosted: SP_PRIVATE_KEY still wins silently', async () => {
    prodEnv('');
    vi.stubEnv('SUVEREN_SIGNING_KEY_FILE', '/does/not/exist');
    const { getKeyPair } = await import('../lib/keys');
    await expect(getKeyPair()).resolves.toBeTruthy();
  });
});

describe('profile source', () => {
  it('hosted default: remote with the GitHub source', async () => {
    prodEnv('');
    const f = await import('../lib/profile-fetcher');
    expect(f.getProfileSourceMode()).toBe('remote');
    expect(f.getProfileSources()[0].url).toContain('github.com');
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
  const req = () => new Request('http://x/', { headers: { 'x-forwarded-for': '203.0.113.9, 10.0.0.1', 'x-real-ip': '198.51.100.2' } });
  it('hosted: trusted as before', async () => {
    prodEnv('');
    const { callerKey } = await import('../lib/rate-limit');
    expect(callerKey(req())).toBe('203.0.113.9');
  });
  it('self-hosted: ignored without SUVEREN_TRUSTED_PROXY', async () => {
    selfHostedOk();
    vi.stubEnv('SUVEREN_TRUSTED_PROXY', '');
    const { callerKey } = await import('../lib/rate-limit');
    expect(callerKey(req())).toBe('unknown');
  });
  it('self-hosted: trusted with SUVEREN_TRUSTED_PROXY=1', async () => {
    selfHostedOk();
    vi.stubEnv('SUVEREN_TRUSTED_PROXY', '1');
    const { callerKey } = await import('../lib/rate-limit');
    expect(callerKey(req())).toBe('203.0.113.9');
  });
});

describe('texts that named Suveren support', () => {
  it('hosted: the mail texts are byte-identical to before', async () => {
    prodEnv('');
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
    prodEnv('');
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
    prodEnv('');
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
    prodEnv('');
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
    expect(other.headers.get('access-control-allow-origin')).toBe('https://as.example-company.test');
    const sandboxed = await call('null');
    expect(sandboxed.headers.get('access-control-allow-origin')).toBe('https://as.example-company.test');
  });
  it('self-hosted: non-api paths untouched', async () => {
    selfHostedOk();
    const res = await call('https://evil.test', '/login');
    expect(res.headers.get('access-control-allow-origin')).toBeNull();
  });
});
