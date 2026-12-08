/**
 * Shared helper for unit-style ticket-route tests that seed an
 * authorization record directly (bypassing POST /api/as/mandate) and need
 * a REAL, verifiable v0.7 mandate blob behind it -- the ticket route
 * (`api/as/ticket/route.ts`) decodes the blob and verifies its Ed25519
 * signature via hap-core's `verifyMandateSignature`, restricted to THIS
 * process's own issuer DID. The blob must therefore be signed with the
 * same key the ticket route will verify against: this process's real
 * `lib/keys.ts` (getPrivateKeyBytes/getIssuerDid), not a mock.
 *
 * Replaces each test file's own copy of this helper (pre-v0.7 they each
 * hand-built an AttestationPayload + encodeAttestationBlob + signPayload).
 */
import {
  computeProfileHash,
  signMandate,
  encodeMandateBlob,
  type AgentProfile,
  type MandatePayload,
  type Mandate,
} from '@humanagencyp/hap-core';
import { getPrivateKeyBytes, getIssuerDid } from '../../lib/keys';

export interface VerifyingMandateOptions {
  commitmentMode?: 'automatic' | 'review' | 'review_above_cap';
  ownerDid?: string;
  intentHash?: string;
  aboveCapCaps?: Record<string, number>;
  aboveCapApprovers?: string[];
  /** v0.8: the signed approvals count (above_cap_approvals). */
  aboveCapApprovals?: number;
  /**
   * The mandate's protocol version. Default '0.7': the seeded stores these
   * tests build are the v0.7 world (user-id approvers, the pre-0.8 proposal
   * shape), which the AS still exercises while SUVEREN_HAP_V08_ONLY is off.
   * hap-core's PROTOCOL_VERSION is '0.8' since 0.13.0 — a test that wants
   * the v0.8 rules says so explicitly.
   */
  version?: '0.7' | '0.8';
  /** Name the mandate id (default: a random one). */
  mandateId?: string;
}

/** Build + sign a real, independently-verifiable v0.7 mandate blob. */
export async function buildVerifyingMandateBlob(
  profile: AgentProfile,
  boundsHash: string,
  scopeHash: string,
  expiresAt: number,
  opts: VerifyingMandateOptions = {},
): Promise<string> {
  const issuer = await getIssuerDid();
  const payload: MandatePayload = {
    mandate_id: opts.mandateId ?? crypto.randomUUID(),
    version: opts.version ?? '0.7',
    profile_id: profile.id,
    bounds_hash: boundsHash,
    scope_hash: scopeHash,
    execution_context_hash: 'sha256:ec',
    profile_hash: computeProfileHash(profile),
    issuer,
    mandate_owners: [{ did: opts.ownerDid ?? 'did:test:alice' }],
    gate_content_hashes: { intent: opts.intentHash ?? 'sha256:intent' },
    commitment_mode: opts.commitmentMode ?? 'automatic',
    ...(opts.commitmentMode === 'review_above_cap' || opts.aboveCapCaps !== undefined
      ? {
          above_cap_caps: opts.aboveCapCaps ?? {},
          above_cap_approvers: opts.aboveCapApprovers ?? [],
          ...(opts.aboveCapApprovals !== undefined ? { above_cap_approvals: opts.aboveCapApprovals } : {}),
        }
      : {}),
    issued_at: Math.floor(Date.now() / 1000),
    expires_at: expiresAt,
  };
  const mandate: Mandate = await signMandate(payload, await getPrivateKeyBytes());
  return encodeMandateBlob(mandate);
}
