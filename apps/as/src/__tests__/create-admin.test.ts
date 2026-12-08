/**
 * create-admin.ts — first-admin bootstrap (doc/self-hosted-as.md §6).
 * The refusal case (email already registered) matters more than the happy
 * path: rerunning the installer's bootstrap step must not silently mint a
 * second account under the same email.
 */
import { describe, it, expect, vi } from 'vitest';
import { parseArgs, createAdmin, type CreateAdminDeps } from '../../scripts/create-admin';

describe('create-admin.ts — parseArgs', () => {
  it('reads --name and --email', () => {
    expect(parseArgs(['--name', 'Ops', '--email', 'ops@example.com'])).toEqual({
      name: 'Ops',
      email: 'ops@example.com',
    });
  });

  it('leaves missing flags undefined', () => {
    expect(parseArgs(['--name', 'Ops'])).toEqual({ name: 'Ops', email: undefined });
    expect(parseArgs([])).toEqual({ name: undefined, email: undefined });
  });
});

describe('create-admin.ts — createAdmin', () => {
  function fakeDeps(existingByEmail: Record<string, { id: string }> = {}): CreateAdminDeps {
    const registered: { name: string; email: string }[] = [];
    return {
      getUserByEmail: vi.fn(async (email: string) =>
        existingByEmail[email] ? ({ id: existingByEmail[email].id } as never) : undefined,
      ) as CreateAdminDeps['getUserByEmail'],
      registerUser: vi.fn(async (name: string, email: string) => {
        registered.push({ name, email });
        return { user: { id: `new-${registered.length}`, name, email } as never };
      }) as CreateAdminDeps['registerUser'],
      generateApiKey: vi.fn(async (userId: string) => `key-for-${userId}`) as CreateAdminDeps['generateApiKey'],
    };
  }

  it('creates a user and prints its id + key exactly once (happy path)', async () => {
    const deps = fakeDeps();
    const result = await createAdmin('Ops', 'ops@example.com', deps);
    expect(result.ok).toBe(true);
    expect(result.userId).toBe('new-1');
    expect(result.apiKey).toBe('key-for-new-1');
    expect(result.message).toContain('ADMIN_USER_IDS');
    expect(deps.registerUser).toHaveBeenCalledWith('Ops', 'ops@example.com');
    expect(deps.generateApiKey).toHaveBeenCalledWith('new-1');
  });

  it('lowercases and trims the email before checking/registering', async () => {
    const deps = fakeDeps();
    await createAdmin('Ops', '  OPS@Example.com  ', deps);
    expect(deps.getUserByEmail).toHaveBeenCalledWith('ops@example.com');
    expect(deps.registerUser).toHaveBeenCalledWith('Ops', 'ops@example.com');
  });

  it('REFUSES when the email is already registered — no second account, no key generated', async () => {
    const deps = fakeDeps({ 'ops@example.com': { id: 'existing-id' } });
    const result = await createAdmin('Ops', 'ops@example.com', deps);
    expect(result.ok).toBe(false);
    expect(result.message).toContain('existing-id');
    expect(result.message).toContain('already registered');
    expect(deps.registerUser).not.toHaveBeenCalled();
    expect(deps.generateApiKey).not.toHaveBeenCalled();
  });
});
