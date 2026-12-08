/**
 * Release tickets issued BEFORE the v0.7 wire switch (2026-10-09) must stay
 * findable and verifiable — found on the live site 2026-10-10: the website's
 * "Released under Suveren.ai" badge said "No receipt found for this build".
 *
 * Two pre-switch properties the v0.7 code no longer understood, both used
 * here exactly as they exist in production:
 *  - the deploy profiles 0.7–0.10 opt in with `receipt_lookup: true` (the
 *    pre-v0.7 name of `ticket_lookup`) — the earlier route test mocked the
 *    NEW name onto deploy@0.7, which is why nothing caught this;
 *  - the signature is STANDARD base64 (with + / =), which `fromBase64Url`
 *    rejects, so `signatureValid` read false for every genuine old ticket.
 */
import { describe, it, expect, beforeAll, vi } from 'vitest';
import { NextRequest } from 'next/server';
import { sign, createPrivateKey } from 'crypto';
import { canonicalize } from '@humanagencyp/hap-core';
import { GET } from '../app/api/as/tickets/by-content/[hash]/route';
import { getPrivateKeyBytes, verifyTicketPayload } from '../lib/keys';
import { storeReceipt, type ExecutionReceipt } from '../lib/receipts-store';
import { getPublicReceiptView } from '../lib/public-receipt';
import * as profilesModule from '../lib/profiles-store';

const HASH = 'sha256:' + 'e7'.repeat(32); // unique to this file — listings.test.ts uses 'c'×64 as "unknown content"
const DEPLOY_010 = 'github.com/humanagencyprotocol/hap-profiles/deploy@0.10';

/** PKCS#8 DER prefix for a raw 32-byte Ed25519 seed. */
const PKCS8_PREFIX = Buffer.from('302e020100300506032b657004220420', 'hex');

async function signStandardBase64(payload: object): Promise<string> {
  const seed = Buffer.from(await getPrivateKeyBytes());
  const key = createPrivateKey({ key: Buffer.concat([PKCS8_PREFIX, seed]), format: 'der', type: 'pkcs8' });
  return sign(null, Buffer.from(canonicalize(payload), 'utf8'), key).toString('base64');
}

function preV07(id: string): Omit<ExecutionReceipt, 'signature'> {
  return {
    id, groupId: 'g', userId: 'u',
    attestationHash: 'sha256:dead',
    profileId: DEPLOY_010, path: DEPLOY_010,
    action: 'deploy-github__release', actionType: 'release',
    executionContext: { action_type: 'release' },
    cumulativeState: { daily: { amount: 0, count: 1 }, monthly: { amount: 0, count: 1 } },
    limits: {} as ExecutionReceipt['limits'],
    timestamp: 1_791_000_000,
    contentHash: HASH,
    contentBinding: { version: '1', kind: 'text' },
  };
}

let oldSignature = '';

beforeAll(async () => {
  const body = preV07('pre-1');
  // Make sure the fixture really exercises the standard-base64 case.
  do {
    oldSignature = await signStandardBase64(body);
    if (!/[+/=]/.test(oldSignature)) body.timestamp += 1;
  } while (!/[+/=]/.test(oldSignature));
  await storeReceipt({ ...body, signature: oldSignature });

  vi.spyOn(profilesModule, 'resolveProfile').mockImplementation(async (id: string) => {
    // As the real deploy@0.10 declares it — the pre-v0.7 flag name.
    if (id === DEPLOY_010) return { id, version: '0.10', description: 'd', receipt_lookup: true } as never;
    return undefined;
  });
});

describe('pre-v0.7 release tickets', () => {
  it('are found by content under the old opt-in name, with a valid signature', { timeout: 30_000 }, async () => {
    const res = await GET(
      new NextRequest(`http://localhost/api/as/tickets/by-content/${encodeURIComponent(HASH)}`),
      { params: Promise.resolve({ hash: encodeURIComponent(HASH) }) },
    );
    expect(res.status).toBe(200);
    const body = await res.json();
    expect(body.tickets.map((t: { id: string }) => t.id)).toContain('pre-1');
    expect(body.tickets.find((t: { id: string }) => t.id === 'pre-1').signatureValid).toBe(true);
  });

  it('the public ticket view verifies the standard-base64 signature', async () => {
    const view = await getPublicReceiptView('pre-1');
    expect(view?.signatureValid).toBe(true);
  });

  it('an altered pre-v0.7 ticket still fails', async () => {
    const altered = { ...preV07('pre-1'), action: 'deploy-github__rollback' };
    expect(await verifyTicketPayload(altered, oldSignature, true)).toBe(false);
  });

  it('a v0.7 ticket never takes the standard-base64 path', async () => {
    // A base64url signature is not accepted as "pre-v0.7" just because it is passed so.
    expect(await verifyTicketPayload(preV07('x'), 'not+a+signature==', true)).toBe(false);
  });
});
