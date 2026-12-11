/**
 * Self-hosted edition behaviour: public
 * registration is off. The refusal case (404 when SUVEREN_EDITION=self-hosted)
 * matters more than the happy path, which every existing test already covers
 * indirectly by registering successfully on master/dev.
 */
import { describe, it, expect, beforeEach, afterEach, vi } from 'vitest';
import { NextRequest } from 'next/server';

describe('POST /api/auth/register — self-hosted edition', () => {
  beforeEach(() => {
    vi.resetModules();
  });
  afterEach(() => {
    vi.unstubAllEnvs();
  });

  it('404s when SUVEREN_EDITION=self-hosted', async () => {
    vi.stubEnv('SUVEREN_EDITION', 'self-hosted');
    const { POST } = await import('../app/api/auth/register/route');
    const req = new NextRequest('http://localhost/api/auth/register', {
      method: 'POST',
      body: JSON.stringify({ name: 'A', email: 'a@b.com' }),
      headers: { 'content-type': 'application/json' },
    });
    const res = await POST(req);
    expect(res.status).toBe(404);
  });

  it('ALLOW_REGISTRATION=false (master, existing behaviour) also 404s', async () => {
    vi.stubEnv('SUVEREN_EDITION', 'master');
    vi.stubEnv('ALLOW_REGISTRATION', 'false');
    const { POST } = await import('../app/api/auth/register/route');
    const req = new NextRequest('http://localhost/api/auth/register', {
      method: 'POST',
      body: JSON.stringify({ name: 'A', email: 'a@b.com' }),
      headers: { 'content-type': 'application/json' },
    });
    const res = await POST(req);
    expect(res.status).toBe(404);
  });

  for (const [multi, status] of [['', 404], ['off', 404], ['on', 400]] as const) {
    it(`SUVEREN_MULTI_COMPANY=${JSON.stringify(multi)}: the registration route answers ${status}`, async () => {
      vi.stubEnv('SUVEREN_EDITION', '');
      vi.stubEnv('SUVEREN_MULTI_COMPANY', multi);
      vi.stubEnv('ALLOW_REGISTRATION', '');
      const { POST } = await import('../app/api/auth/register/route');
      // An empty body: a server with registration refuses it as invalid (400), one without has no route (404).
      const res = await POST(new NextRequest('http://localhost/api/auth/register', { method: 'POST', body: '{}', headers: { 'content-type': 'application/json' } }));
      expect(res.status).toBe(status);
    });
  }

  it('SUVEREN_EDITION=self-hosted cannot be overridden by ALLOW_REGISTRATION=true', async () => {
    vi.stubEnv('SUVEREN_EDITION', 'self-hosted');
    vi.stubEnv('ALLOW_REGISTRATION', 'true');
    const { ALLOW_REGISTRATION } = await import('../lib/config');
    expect(ALLOW_REGISTRATION).toBe(false);
  });
});
