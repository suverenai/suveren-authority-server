/**
 * `replaces` is checked, not just stored: a mandate can only stand in for one of
 * the same person, workspace and area, and only once. Each refusal is a real way
 * to misuse it: replacing a colleague's mandate, moving a mandate to another
 * workspace, or quietly turning one area into another.
 */
import { describe, it, expect, vi, beforeEach } from 'vitest';
import * as store from '../lib/authz-store';
import { replacesRefusal } from '../lib/replaces-check';

const OLD = { createdBy: 'alice', groupId: 'g1', profileId: 'x/sales@0.3' };
const REQUEST = { authorizationId: 'authz_new', userId: 'alice', groupId: 'g1', profileId: 'x/sales@0.4' };

beforeEach(() => {
  vi.restoreAllMocks();
  vi.spyOn(store, 'getAuthorization').mockResolvedValue(OLD as never);
  vi.spyOn(store, 'listReplacementsOf').mockResolvedValue([]);
  vi.spyOn(store, 'getAuthzRevocation').mockResolvedValue(null);
});

describe('replaces', () => {
  it('passes for the same person, workspace and area, also on a newer version', async () => {
    expect(await replacesRefusal('authz_old', REQUEST)).toBeNull();
  });
  it('refuses a mandate that does not exist', async () => {
    vi.spyOn(store, 'getAuthorization').mockResolvedValue(null);
    expect(await replacesRefusal('authz_old', REQUEST)).toMatchObject({ code: 'REPLACES_INVALID' });
  });
  it('refuses another person\'s mandate', async () => {
    expect(await replacesRefusal('authz_old', { ...REQUEST, userId: 'bob' })).toMatchObject({ code: 'REPLACES_INVALID' });
  });
  it('refuses another workspace', async () => {
    expect(await replacesRefusal('authz_old', { ...REQUEST, groupId: 'g2' })).toMatchObject({ code: 'REPLACES_INVALID' });
  });
  it('refuses another area', async () => {
    expect(await replacesRefusal('authz_old', { ...REQUEST, profileId: 'x/email@0.9' })).toMatchObject({ code: 'REPLACES_INVALID' });
  });
  it('refuses a second replacement of the same mandate', async () => {
    vi.spyOn(store, 'listReplacementsOf').mockResolvedValue(['authz_other']);
    expect(await replacesRefusal('authz_old', REQUEST)).toMatchObject({ code: 'REPLACES_INVALID', message: expect.stringContaining('authz_other') });
  });
  it('allows the same replacement retried, and a replacement after the earlier one was revoked', async () => {
    vi.spyOn(store, 'listReplacementsOf').mockResolvedValue(['authz_new']);
    expect(await replacesRefusal('authz_old', REQUEST)).toBeNull();
    vi.spyOn(store, 'listReplacementsOf').mockResolvedValue(['authz_other']);
    vi.spyOn(store, 'getAuthzRevocation').mockResolvedValue({ revokedAt: 1 } as never);
    expect(await replacesRefusal('authz_old', REQUEST)).toBeNull();
  });
});
