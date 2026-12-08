/**
 * instrumentation.ts's register() — the exit is the whole point of "refuses
 * to start" (doc/self-hosted-as.md §6). Reproduced without this fix: a
 * rejection from register() does NOT crash next@14.2.35's `next start` on
 * its own — it logs "Failed to prepare server Error: …" and the process
 * keeps running, serving 500 on every request. See the coordinator review
 * this fix responds to, and the commit message for the exact repro command.
 */
import { describe, it, expect, vi, afterEach } from 'vitest';

vi.mock('../lib/config', () => ({
  validateConfig: vi.fn(),
}));

import { validateConfig } from '../lib/config';
import { register } from '../instrumentation';

describe('instrumentation.ts — register()', () => {
  afterEach(() => {
    vi.resetAllMocks();
    vi.unstubAllEnvs();
  });

  it('EXITS the process (code 1) when validateConfig() throws', async () => {
    vi.stubEnv('NEXT_RUNTIME', 'nodejs');
    vi.mocked(validateConfig).mockImplementation(() => {
      throw new Error('[AS] Refusing to start — invalid configuration:\n  - No signing key');
    });
    const exitSpy = vi.spyOn(process, 'exit').mockImplementation(() => undefined as never);
    const errorSpy = vi.spyOn(console, 'error').mockImplementation(() => {});

    await register();

    expect(exitSpy).toHaveBeenCalledWith(1);
    expect(errorSpy).toHaveBeenCalledWith(expect.stringContaining('Refusing to start'));
  });

  it('does NOT exit when validateConfig() passes (happy path / dev / build-guard cases)', async () => {
    vi.stubEnv('NEXT_RUNTIME', 'nodejs');
    vi.mocked(validateConfig).mockReturnValue(undefined);
    const exitSpy = vi.spyOn(process, 'exit').mockImplementation(() => undefined as never);

    await register();

    expect(exitSpy).not.toHaveBeenCalled();
  });

  it('does nothing on a non-nodejs runtime (edge instrumentation) — never calls validateConfig or exits', async () => {
    vi.stubEnv('NEXT_RUNTIME', 'edge');
    const exitSpy = vi.spyOn(process, 'exit').mockImplementation(() => undefined as never);

    await register();

    expect(validateConfig).not.toHaveBeenCalled();
    expect(exitSpy).not.toHaveBeenCalled();
  });
});
