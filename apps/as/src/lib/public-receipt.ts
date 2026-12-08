import { getReceipt } from './receipts-store';
import { verifyTicketPayload } from './keys';
import { ISSUER_NAME } from './config';
import { ticketSignedSubset } from './ticket-signed-subset';

/**
 * Public, redacted view of an ExecutionReceipt — safe to expose to anyone with
 * the link (e.g. an email recipient verifying a "Verified by Suveren" footer).
 *
 * DELIBERATELY OMITS the private fields a receipt carries: `userId`, `groupId`,
 * `cumulativeState` (leaks usage volume), `limits`, the raw `executionContext`
 * (recipients/amounts), `path`, the full `attestationHash`, and the `signature`.
 * Only the fields below ever reach the public surface.
 */
export interface PublicReceiptView {
  id: string;
  profileId: string;
  actionType: string | null;
  action: string;
  timestamp: number; // unix seconds
  boundsHashShort: string; // truncated content address — enough to reference, not to correlate
  issuer: string;
  signatureValid: boolean;
  /**
   * v0.5 Content Provenance. The full signed content fingerprint + how to
   * reproduce it. Safe to expose: a hash reveals nothing about the content
   * unless the verifier already holds that content to compare — which is
   * exactly the Level-2 check. Null when the profile declares no content_binding.
   */
  contentHash: string | null;
  contentBinding: { version: string; kind: 'jcs' | 'text'; fields?: string[] } | null;
  /**
   * v0.6 Identity Assurance — the disclosed verified identity of the owner, when
   * the authorization disclosed a `high` identity. Null when pseudonymous.
   */
  identity: { name: string; method: 'as_vouched' | 'eudi'; trust_root: 'as' | 'external'; verifier: string } | null;
}

function shortHash(h: string | undefined): string {
  if (!h) return '';
  const v = h.startsWith('sha256:') ? h.slice('sha256:'.length) : h;
  return v.slice(0, 12);
}

/**
 * Look up a receipt by id, re-verify its Ed25519 signature, and return the
 * redacted public projection. Returns null if no such receipt exists.
 */
export async function getPublicReceiptView(id: string): Promise<PublicReceiptView | null> {
  const receipt = await getReceipt(id);
  if (!receipt) return null;

  // v0.7 tickets are signed over the EXACT wire TicketPayload shape (see
  // api/as/ticket/route.ts) — a strict subset of this storage row that
  // excludes AS-internal-only fields (`path`, `identity`). Pre-v0.7 tickets
  // (no `mandateId`) were signed over the whole row minus `signature`.
  const { signature, ...wholeRow } = receipt;
  const rest = ticketSignedSubset(wholeRow);
  const signatureValid =
    typeof signature === 'string' && signature.length > 0
      ? await verifyTicketPayload(rest, signature, !receipt.mandateId)
      : false;

  return {
    id: receipt.id,
    profileId: receipt.profileId,
    actionType: receipt.actionType ?? null,
    action: receipt.action,
    timestamp: receipt.timestamp,
    boundsHashShort: shortHash(receipt.authorizationId ?? receipt.attestationHash ?? ""),
    issuer: ISSUER_NAME,
    signatureValid,
    contentHash: receipt.contentHash ?? null,
    contentBinding: receipt.contentBinding ?? null,
    identity: receipt.identity ?? null,
  };
}
