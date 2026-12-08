/**
 * Verification-email resend cooldown + pending-token lookup.
 *
 * Backs the register-route change: a pending registration now re-sends the
 * verification email (instead of a 24h 409 lockout), throttled by a 5-minute
 * cooldown so it can't be used to mail-bomb an address. Exercises the
 * in-memory store path (no Redis configured in tests).
 */
import { describe, it, expect } from 'vitest';
import {
  createPendingRegistration,
  getPendingTokenByEmail,
  resendCooldownRemaining,
  startResendCooldown,
  getPendingRegistrations,
  deletePendingByEmail,
} from '../lib/registration-store';

describe('pending-token lookup', () => {
  it('returns the token for an email with a pending registration, null otherwise', async () => {
    const email = 'resend-a@test.local';
    expect(await getPendingTokenByEmail(email)).toBeNull();
    const token = await createPendingRegistration(email, 'A');
    expect(await getPendingTokenByEmail(email)).toBe(token);
    expect(await getPendingTokenByEmail('nobody@test.local')).toBeNull();
  });
});

describe('resend cooldown', () => {
  it('is 0 before any send, then ~5 min after starting, gating re-sends', async () => {
    const email = 'resend-b@test.local';
    expect(await resendCooldownRemaining(email)).toBe(0); // first send allowed

    await startResendCooldown(email);
    const remaining = await resendCooldownRemaining(email);
    expect(remaining).toBeGreaterThan(0);
    expect(remaining).toBeLessThanOrEqual(300); // 5-minute window
  });

  it('is per-email — one address in cooldown does not block another', async () => {
    await startResendCooldown('resend-c@test.local');
    expect(await resendCooldownRemaining('resend-d@test.local')).toBe(0);
  });
});

describe('admin pending-registration visibility', () => {
  it('lists pending registrations and clears one by email', async () => {
    const email = 'admin-pending@test.local';
    await createPendingRegistration(email, 'Pending Person');

    const before = await getPendingRegistrations();
    expect(before.some(p => p.email === email)).toBe(true);

    await deletePendingByEmail(email);

    const after = await getPendingRegistrations();
    expect(after.some(p => p.email === email)).toBe(false);
    expect(await getPendingTokenByEmail(email)).toBeNull();
  });
});
