/**
 * Public receipt view — redaction + signature verification.
 *
 * This is the one place a receipt touches the public internet (the /r/:id verify
 * page + GET /api/as/public-receipt/:id). These tests pin the two guarantees:
 *   1. The projection NEVER leaks private fields (userId, groupId, cumulativeState,
 *      limits, executionContext, path, signature).
 *   2. The signature is genuinely re-verified — valid for an intact receipt,
 *      false for a tampered one.
 *
 * Uses real signPayload + storeReceipt (in-memory fallback) + an ephemeral key
 * (NODE_ENV=test), so verification is exercised for real, not mocked.
 */
import { describe, it, expect, beforeAll } from 'vitest';
import { getPublicReceiptView } from '../lib/public-receipt';
import { signPayload } from '../lib/keys';
import { storeReceipt, type ExecutionReceipt } from '../lib/receipts-store';

const SECRETS = {
  userId: 'user-secret-abc123',
  groupId: 'grp-secret-xyz',
  recipientA: 'alice@private.example',
  recipientB: 'bob@private.example',
};

const PUBLIC_FIELDS = [
  'id',
  'profileId',
  'actionType',
  'action',
  'timestamp',
  'boundsHashShort',
  'issuer',
  'signatureValid',
  'contentHash',
  'contentBinding',
  'identity',
].sort();

function baseReceipt(overrides: Partial<ExecutionReceipt> = {}): Omit<ExecutionReceipt, 'signature'> {
  return {
    id: 'rcpt-redaction-1',
    groupId: SECRETS.groupId,
    userId: SECRETS.userId,
    attestationHash: 'sha256:abcdef0123456789aaaabbbb',
    profileId: 'email@0.4',
    path: 'github.com/humanagencyprotocol/hap-profiles/email@0.4',
    action: 'gmail__send_message',
    actionType: 'send',
    executionContext: {
      recipient_count: 2,
      allowed_recipients: `${SECRETS.recipientA},${SECRETS.recipientB}`,
      action_type: 'send',
    },
    cumulativeState: { daily: { amount: 0, count: 3 }, monthly: { amount: 0, count: 9 } },
    limits: {} as ExecutionReceipt['limits'],
    timestamp: 1_780_000_000,
    ...overrides,
  };
}

async function sign(base: Omit<ExecutionReceipt, 'signature'>): Promise<ExecutionReceipt> {
  // Mirrors the receipt route: sign the object with the signature field absent.
  const signature = await signPayload(base);
  return { ...base, signature };
}

beforeAll(async () => {
  // A valid, intact receipt.
  await storeReceipt(await sign(baseReceipt()));

  // A tampered receipt: signed, then `action` mutated after signing.
  const t = baseReceipt({ id: 'rcpt-tampered' });
  const signature = await signPayload(t);
  await storeReceipt({ ...t, action: 'records__create_record', signature });
});

describe('getPublicReceiptView — redaction', () => {
  it('returns only the whitelisted public fields', async () => {
    const view = await getPublicReceiptView('rcpt-redaction-1');
    expect(view).not.toBeNull();
    expect(Object.keys(view!).sort()).toEqual(PUBLIC_FIELDS);
  });

  it('never leaks any private field name or value', async () => {
    const view = await getPublicReceiptView('rcpt-redaction-1');
    expect(view).not.toBeNull();
    const rec = view as unknown as Record<string, unknown>;
    // explicit field checks
    for (const k of ['userId', 'groupId', 'cumulativeState', 'limits', 'executionContext', 'path', 'signature']) {
      expect(rec[k]).toBeUndefined();
    }
    // value-level leak check (recipients, ids) anywhere in the serialized view
    const blob = JSON.stringify(view);
    for (const secret of Object.values(SECRETS)) {
      expect(blob).not.toContain(secret);
    }
  });

  it('exposes the expected safe values (incl. truncated bounds hash)', async () => {
    const view = await getPublicReceiptView('rcpt-redaction-1');
    expect(view).toMatchObject({
      id: 'rcpt-redaction-1',
      profileId: 'email@0.4',
      actionType: 'send',
      action: 'gmail__send_message',
      timestamp: 1_780_000_000,
      issuer: 'suveren.ai',
      boundsHashShort: 'abcdef012345', // first 12 after the sha256: prefix
    });
  });
});

describe('getPublicReceiptView — signature verification', () => {
  it('reports signatureValid:true for an intact receipt', async () => {
    const view = await getPublicReceiptView('rcpt-redaction-1');
    expect(view!.signatureValid).toBe(true);
  });

  it('reports signatureValid:false for a tampered receipt', async () => {
    const view = await getPublicReceiptView('rcpt-tampered');
    expect(view).not.toBeNull();
    expect(view!.signatureValid).toBe(false);
  });

  it('returns null for an unknown id', async () => {
    expect(await getPublicReceiptView('does-not-exist')).toBeNull();
  });
});
