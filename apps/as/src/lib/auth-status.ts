/**
 * Single source of truth for mandate status on the AS.
 *
 * Two server-side surfaces classify mandates by the same rules:
 *   - GET /api/mandates/mine        — used by every gateway UI surface
 *   - /dashboard/mandates (page.tsx) — used by the AS's own dashboard
 *
 * Without this module, both files duplicated the revoke/expiry/complete
 * branching inline. They agreed when written, but quietly drifted any
 * time one side got patched. Anything new that needs to derive a
 * status — e.g. a future bulk-export endpoint, a status webhook —
 * must call `computeAttestationStatus` instead of rolling its own.
 */
export type AttestationStatus = 'active' | 'pending' | 'expired' | 'revoked';

export interface ComputeStatusInput {
  revoked: boolean;
  attestations: { expiresAt: number }[];
  isComplete: boolean;
}

export function computeAttestationStatus(input: ComputeStatusInput, now: number): AttestationStatus {
  if (input.revoked) return 'revoked';
  const hasLive = input.attestations.some(a => a.expiresAt > now);
  // The stores return only LIVE attestations — blobs are retained past expiry
  // (authz-store → publishAuthzAttestation), so this rests on
  // getAuthzAttestations' `expiresAt > now` filter — so a once-complete
  // frame with no live attestation left has fully lapsed. Before this branch,
  // such frames skipped the (then-unreachable) all-expired rule below and
  // reported 'active' forever off their persistent metadata — zombie rows.
  if (input.isComplete && !hasLive) return 'expired';
  // Defensive: preserves the original rule for any caller that passes an
  // unfiltered attestation list.
  if (input.attestations.length > 0 && !hasLive) return 'expired';
  if (input.isComplete) return 'active';
  return 'pending';
}
