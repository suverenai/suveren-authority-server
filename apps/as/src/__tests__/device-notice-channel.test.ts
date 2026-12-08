/**
 * M2: the device-notice seams are wired in production. Loading a module that raises notices installs the channel; each kind
 * goes to the person's phones as a push with the kind only (push.ts notifyDeviceNotice), never a label or an id.
 */
import { describe, it, expect, vi } from 'vitest';

const pushed: Array<{ userId: string; keys: string[]; kind: string }> = [];
vi.mock('../lib/device-keys/push', async (orig) => ({
  ...(await orig<typeof import('../lib/device-keys/push')>()),
  notifyDeviceNotice: vi.fn(async (userId: string, keys: string[], kind: string) => { pushed.push({ userId, keys, kind }); return 1; }),
}));

// Importing a module that raises notices installs the production channel (no test sink is set here).
await import('../lib/device-keys/chain-store');
const { notifyDevicesOfRootSignedEntry, notifyDevicesOfStagedRecovery, notifyIdentityReset } = await import('../lib/device-keys/device-notices');
const { noticePayload } = await import('../lib/device-keys/push');

describe('the device-notice channel in production', () => {
  it('a root-signed entry, a staged recovery and a new-identity request each push their kind to the devices that were active', async () => {
    await notifyDevicesOfRootSignedEntry({ userId: 'u1', op: 'set', seq: 1, entryHash: 'sha256:x', recipientKeyIds: ['k1', 'k2'], removedKeyIds: [], targetLabel: '<b>Mac</b>' });
    await notifyDevicesOfStagedRecovery({ userId: 'u1', op: 'set', entryHash: 'sha256:y', recipientKeyIds: ['k1'] });
    await notifyIdentityReset({ userId: 'u1', kind: 'requested', resetId: 'r', effectiveAt: 1, recipientKeyIds: ['k2'], accountEmail: 'a@b.c' });
    expect(pushed).toEqual([
      { userId: 'u1', keys: ['k1', 'k2'], kind: 'devices-changed' },
      { userId: 'u1', keys: ['k1'], kind: 'recovery-started' },
      { userId: 'u1', keys: ['k2'], kind: 'identity-reset' },
    ]);
  });

  it('the push carries the kind only: no label, no id, nothing from the entry', () => {
    expect(JSON.parse(noticePayload('devices-changed').toString())).toEqual({ notice: 'devices-changed' });
  });
});
