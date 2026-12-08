/**
 * Tests for Phase 1 pubkey-store:
 *   - setPubkey / getPubkey / deletePubkey / getPubkeysForUsers
 */

import { describe, it, expect, beforeEach } from 'vitest';
import {
  setPubkey,
  getPubkey,
  deletePubkey,
  getPubkeysForUsers,
  resetPubkeyStore,
} from '../lib/pubkey-store';

beforeEach(async () => {
  await resetPubkeyStore();
});

describe('setPubkey / getPubkey', () => {
  it('returns null for an unregistered user', async () => {
    const result = await getPubkey('alice');
    expect(result).toBeNull();
  });

  it('returns the key after registration', async () => {
    await setPubkey('alice', 'base64encodedkey==');
    const result = await getPubkey('alice');
    expect(result).toBe('base64encodedkey==');
  });

  it('overwrites the key on rotation', async () => {
    await setPubkey('alice', 'oldkey');
    await setPubkey('alice', 'newkey');
    expect(await getPubkey('alice')).toBe('newkey');
  });

  it('keeps keys for different users independent', async () => {
    await setPubkey('alice', 'alice-key');
    await setPubkey('bob', 'bob-key');
    expect(await getPubkey('alice')).toBe('alice-key');
    expect(await getPubkey('bob')).toBe('bob-key');
  });
});

describe('deletePubkey', () => {
  it('removes a registered key', async () => {
    await setPubkey('alice', 'alice-key');
    await deletePubkey('alice');
    expect(await getPubkey('alice')).toBeNull();
  });

  it('is a no-op for an unregistered user', async () => {
    await expect(deletePubkey('nobody')).resolves.toBeUndefined();
  });
});

describe('getPubkeysForUsers', () => {
  it('returns empty object when no users have keys', async () => {
    const result = await getPubkeysForUsers(['alice', 'bob']);
    expect(result).toEqual({});
  });

  it('returns only users that have registered keys', async () => {
    await setPubkey('alice', 'alice-key');
    // bob has no key
    const result = await getPubkeysForUsers(['alice', 'bob']);
    expect(result).toEqual({ alice: 'alice-key' });
  });

  it('returns all users when all have keys', async () => {
    await setPubkey('alice', 'alice-key');
    await setPubkey('bob', 'bob-key');
    const result = await getPubkeysForUsers(['alice', 'bob']);
    expect(result).toEqual({ alice: 'alice-key', 'bob': 'bob-key' });
  });

  it('returns empty object for empty input', async () => {
    const result = await getPubkeysForUsers([]);
    expect(result).toEqual({});
  });
});
