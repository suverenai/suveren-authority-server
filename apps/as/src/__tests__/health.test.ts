/**
 * /api/health — item 7. The 503 case matters more than the 200 case: a
 * container orchestrator only needs one signal to act on (restart / stop
 * routing traffic), and this route is the one place that signal is decided.
 */
import { describe, it, expect, vi, afterEach } from 'vitest';

vi.mock('../lib/db', () => ({
  pingStore: vi.fn(),
}));
vi.mock('../lib/keys', () => ({
  getPublicKeyHex: vi.fn(),
}));
vi.mock('../lib/config', () => ({
  validateConfig: vi.fn(),
}));

import { pingStore } from '../lib/db';
import { getPublicKeyHex } from '../lib/keys';
import { validateConfig } from '../lib/config';
import { GET } from '../app/api/health/route';

describe('GET /api/health', () => {
  afterEach(() => {
    vi.resetAllMocks();
  });

  it('200 + status ok when every check passes', async () => {
    vi.mocked(pingStore).mockResolvedValue(true);
    vi.mocked(getPublicKeyHex).mockResolvedValue('ab'.repeat(32));
    vi.mocked(validateConfig).mockReturnValue(undefined);

    const res = await GET();
    const body = await res.json();
    expect(res.status).toBe(200);
    expect(body).toMatchObject({ status: 'ok', checks: { store: true, signingKey: true, config: true } });
  });

  it('reports the released version from apps/as/package.json', async () => {
    vi.mocked(pingStore).mockResolvedValue(true);
    vi.mocked(getPublicKeyHex).mockResolvedValue('ab'.repeat(32));
    vi.mocked(validateConfig).mockReturnValue(undefined);

    const { version } = (await import('../../package.json')).default as { version: string };
    const body = await (await GET()).json();
    expect(version).toMatch(/^\d+\.\d+\.\d+$/);
    expect(body.version).toBe(version);
  });

  it('503 when the store is unreachable', async () => {
    vi.mocked(pingStore).mockResolvedValue(false);
    vi.mocked(getPublicKeyHex).mockResolvedValue('ab'.repeat(32));
    vi.mocked(validateConfig).mockReturnValue(undefined);

    const res = await GET();
    const body = await res.json();
    expect(res.status).toBe(503);
    expect(body.checks.store).toBe(false);
  });

  it('503 when the signing key cannot be loaded', async () => {
    vi.mocked(pingStore).mockResolvedValue(true);
    vi.mocked(getPublicKeyHex).mockRejectedValue(new Error('no key'));
    vi.mocked(validateConfig).mockReturnValue(undefined);

    const res = await GET();
    const body = await res.json();
    expect(res.status).toBe(503);
    expect(body.checks.signingKey).toBe(false);
  });

  it('503 when config validation fails', async () => {
    vi.mocked(pingStore).mockResolvedValue(true);
    vi.mocked(getPublicKeyHex).mockResolvedValue('ab'.repeat(32));
    vi.mocked(validateConfig).mockImplementation(() => {
      throw new Error('bad config');
    });

    const res = await GET();
    const body = await res.json();
    expect(res.status).toBe(503);
    expect(body.checks.config).toBe(false);
  });

  it('never leaks key material or config values — only booleans', async () => {
    vi.mocked(pingStore).mockResolvedValue(true);
    vi.mocked(getPublicKeyHex).mockResolvedValue('ab'.repeat(32));
    vi.mocked(validateConfig).mockReturnValue(undefined);

    const res = await GET();
    const text = await res.text();
    expect(text).not.toContain('ab'.repeat(32));
  });
});

describe('GET /api/health approve_app', () => {
  afterEach(() => {
    vi.resetAllMocks();
    vi.unstubAllEnvs();
  });

  function healthy() {
    vi.mocked(pingStore).mockResolvedValue(true);
    vi.mocked(getPublicKeyHex).mockResolvedValue('ab'.repeat(32));
    vi.mocked(validateConfig).mockReturnValue(undefined);
  }

  it('hosted (no app baked in): exactly the old keys, no approve_app', async () => {
    healthy();
    vi.stubEnv('SUVEREN_APPROVE_APP_SHA', '');
    const body = await (await GET()).json();
    expect(Object.keys(body)).toEqual(['status', 'version', 'checks', 'timestamp']);
  });

  it('self-hosted image: reports the gateway ref and sha the app was built from', async () => {
    healthy();
    vi.stubEnv('SUVEREN_APPROVE_APP_SHA', 'a'.repeat(40));
    vi.stubEnv('SUVEREN_APPROVE_APP_REF', 'v0.54.0');
    const body = await (await GET()).json();
    expect(body.approve_app).toEqual({ ref: 'v0.54.0', sha: 'a'.repeat(40) });
    expect(body.version).toBeTruthy();
    expect(body.checks).toEqual({ store: true, signingKey: true, config: true });
  });
});
