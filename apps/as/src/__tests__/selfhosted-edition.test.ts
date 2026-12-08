/**
 * Self-hosted edition behaviour (doc/self-hosted-as.md §3): public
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
    vi.stubEnv('SUVEREN_EDITION', '');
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

  it('SUVEREN_EDITION=self-hosted cannot be overridden by ALLOW_REGISTRATION=true', async () => {
    vi.stubEnv('SUVEREN_EDITION', 'self-hosted');
    vi.stubEnv('ALLOW_REGISTRATION', 'true');
    const { ALLOW_REGISTRATION } = await import('../lib/config');
    expect(ALLOW_REGISTRATION).toBe(false);
  });
});
