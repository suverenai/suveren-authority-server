/**
 * computeAttestationStatus — conformance.
 *
 * Pins the zombie-row fix: the stores return only LIVE attestations (Redis
 * TTL-evicts lapsed blobs; both backends filter `expiresAt > now`), so a
 * once-complete frame whose attestations have all lapsed arrives here with an
 * EMPTY array. It must classify as 'expired' — before the fix it reported
 * 'active' forever off its persistent metadata, which is how the SP dashboard
 * showed "5 active" while only 2 frames still had live attestations.
 */
import { describe, it, expect } from 'vitest';
import { computeAttestationStatus } from '@/lib/auth-status';

const NOW = 1_800_000_000;
const live = { expiresAt: NOW + 3600 };
const lapsed = { expiresAt: NOW - 3600 };

describe('computeAttestationStatus', () => {
  it('revoked wins over everything', () => {
    expect(computeAttestationStatus({ revoked: true, attestations: [live], isComplete: true }, NOW)).toBe('revoked');
    expect(computeAttestationStatus({ revoked: true, attestations: [], isComplete: false }, NOW)).toBe('revoked');
  });

  it('complete + at least one live attestation → active', () => {
    expect(computeAttestationStatus({ revoked: false, attestations: [live], isComplete: true }, NOW)).toBe('active');
  });

  it('ZOMBIE-ROW REGRESSION: complete + EMPTY attestation list → expired (all lapsed and store-evicted)', () => {
    expect(computeAttestationStatus({ revoked: false, attestations: [], isComplete: true }, NOW)).toBe('expired');
  });

  it('complete + all attestations lapsed (unfiltered caller) → expired', () => {
    expect(computeAttestationStatus({ revoked: false, attestations: [lapsed, lapsed], isComplete: true }, NOW)).toBe('expired');
  });

  it('incomplete + no attestations → pending (never attested, not expired)', () => {
    expect(computeAttestationStatus({ revoked: false, attestations: [], isComplete: false }, NOW)).toBe('pending');
  });

  it('incomplete + some live attestations → pending (awaiting remaining approvers)', () => {
    expect(computeAttestationStatus({ revoked: false, attestations: [live], isComplete: false }, NOW)).toBe('pending');
  });

  it('incomplete + only lapsed attestations (unfiltered caller) → expired', () => {
    expect(computeAttestationStatus({ revoked: false, attestations: [lapsed], isComplete: false }, NOW)).toBe('expired');
  });

  it('boundary: expiresAt === now counts as lapsed', () => {
    expect(computeAttestationStatus({ revoked: false, attestations: [{ expiresAt: NOW }], isComplete: true }, NOW)).toBe('expired');
  });
});
