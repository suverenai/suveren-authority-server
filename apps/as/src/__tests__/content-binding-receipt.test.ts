/**
 * Content Provenance (HAP v0.5 Level 2) — the signed-binding guarantee, end to end.
 *
 * Proves the property the whole feature exists for: a content hash the gateway
 * put in the receipt is (1) signed by the AS, (2) exposed on the public view so
 * a third party can read it, (3) reproducible by recomputing over the held
 * content, and (4) tamper-evident — editing the content breaks the match while
 * the signature stays valid (so "signed, but no longer matches" is detectable).
 *
 * Uses real signPayload + storeReceipt + the real public projection, plus the
 * published `canonicalize` as the independent verifier's hash function.
 */
import { describe, it, expect, beforeAll } from 'vitest';
import { createHash } from 'crypto';
import { canonicalize } from '@humanagencyp/hap-core';
import { getPublicReceiptView } from '../lib/public-receipt';
import { signPayload, verifyPayload } from '../lib/keys';
import { storeReceipt, type ExecutionReceipt } from '../lib/receipts-store';

// The record the agent wrote (a records/customers jcs payload).
const RECORD = { title: 'Q3 plan', type: 'note' };

/** Independent verifier: hash content exactly as hap-core's computeContentHash does. */
function recompute(payload: Record<string, unknown>): string {
  return `sha256:${createHash('sha256').update(canonicalize(payload), 'utf8').digest('hex')}`;
}

const CONTENT_HASH = recompute(RECORD);

function receiptWithBinding(): Omit<ExecutionReceipt, 'signature'> {
  return {
    id: 'rcpt-content-1',
    groupId: 'grp-1',
    userId: 'user-1',
    attestationHash: 'sha256:deadbeef00112233',
    profileId: 'records@0.4',
    path: 'github.com/humanagencyprotocol/hap-profiles/records@0.4',
    action: 'records__create_record',
    actionType: 'write',
    executionContext: { action_type: 'write' },
    cumulativeState: { daily: { amount: 0, count: 1 }, monthly: { amount: 0, count: 1 } },
    limits: {} as ExecutionReceipt['limits'],
    timestamp: 1_780_000_001,
    contentHash: CONTENT_HASH,
    contentBinding: { version: '1', kind: 'jcs' },
  };
}

beforeAll(async () => {
  const base = receiptWithBinding();
  const signature = await signPayload(base);
  await storeReceipt({ ...base, signature });
});

describe('content binding — signed and exposed', () => {
  it('matches the pinned hap-core jcs vector (cross-impl agreement)', () => {
    expect(CONTENT_HASH).toBe('sha256:82c28e63f951c1ac68080788fda46be42b2128f80c43dbc01d5c3b160a09717f');
  });

  it('exposes contentHash + contentBinding on the public view, signature valid', async () => {
    const view = await getPublicReceiptView('rcpt-content-1');
    expect(view).not.toBeNull();
    expect(view!.signatureValid).toBe(true);
    expect(view!.contentHash).toBe(CONTENT_HASH);
    expect(view!.contentBinding).toEqual({ version: '1', kind: 'jcs' });
  });

  it('a verifier holding the content reproduces the signed hash', async () => {
    const view = await getPublicReceiptView('rcpt-content-1');
    expect(recompute(RECORD)).toBe(view!.contentHash);
  });

  it('an edited record no longer matches the signed hash (tamper-evident)', async () => {
    const view = await getPublicReceiptView('rcpt-content-1');
    expect(recompute({ ...RECORD, title: 'Q4 plan' })).not.toBe(view!.contentHash);
  });
});

describe('content binding — bound into the signature', () => {
  it('the signature covers contentHash (flipping it fails verification)', async () => {
    const base = receiptWithBinding();
    const signature = await signPayload(base);
    // Same payload but a different contentHash must NOT verify against the signature.
    const tampered = { ...base, contentHash: recompute({ ...RECORD, title: 'tampered' }) };
    expect(await verifyPayload(base, signature)).toBe(true);
    expect(await verifyPayload(tampered, signature)).toBe(false);
  });
});
