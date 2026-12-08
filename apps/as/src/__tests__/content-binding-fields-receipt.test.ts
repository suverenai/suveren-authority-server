/**
 * Content binding over a declared field subset (v0.6) — Authority Server side.
 *
 * The AS never sees content and never recomputes a hash. Its job here is
 * narrower and still load-bearing: the field list is the complete statement of
 * WHAT the hash covers, so it must be signed alongside the hash and exposed to
 * the public verifier. A scope that is recorded but unsigned would let anyone
 * re-present a receipt as binding fewer fields than it did.
 *
 * Independent verifier: the bound object is rebuilt here BY HAND from the
 * delivered values (not by calling hap-core's selectBoundFields), so this test
 * doubles as a cross-implementation check of the v2 rules — declared subset,
 * empty-is-absent, per-string text canonicalization, JCS.
 */
import { describe, it, expect, beforeAll, vi } from 'vitest';
import { createHash } from 'crypto';
import { NextRequest } from 'next/server';
import { canonicalize } from '@humanagencyp/hap-core';
import { getPublicReceiptView } from '../lib/public-receipt';
import { signPayload, verifyPayload } from '../lib/keys';
import { storeReceipt, type ExecutionReceipt } from '../lib/receipts-store';
import { POST as ticketPOST } from '../app/api/as/ticket/route';
import { mintAuthorizationId } from '../lib/authz-store';
import * as authModule from '../lib/auth';

const FIELDS = ['to', 'cc', 'subject', 'body'];

/** The email as the agent submitted it — note: no cc, and a bcc that is NOT bound. */
const SENT = {
  to: ['owner@example.com'],
  bcc: ['quiet@example.com'],
  subject: 'Q3 plan',
  body: 'Here is the plan.',
};

/** hap-core canonicalizeText, reimplemented — the independent verifier's copy. */
function canonicalizeText(input: string): string {
  return input
    .normalize('NFC')
    .replace(/\r\n?/g, '\n')
    .split('\n')
    .map((line) => line.replace(/[ \t]+$/, ''))
    .join('\n')
    .replace(/\n+$/, '');
}

/** Rebuild the bound object the v2 rules describe, then hash it. */
function recompute(delivered: Record<string, unknown>, fields = FIELDS): string {
  const bound: Record<string, unknown> = {};
  for (const field of fields) {
    const raw = delivered[field];
    if (typeof raw === 'string') {
      const text = canonicalizeText(raw);
      if (text !== '') bound[field] = text;
    } else if (Array.isArray(raw)) {
      const items = raw
        .map((v) => canonicalizeText(String(v)))
        .filter((v) => v !== '');
      if (items.length > 0) bound[field] = items;
    }
  }
  return `sha256:${createHash('sha256').update(canonicalize(bound), 'utf8').digest('hex')}`;
}

const CONTENT_HASH = recompute(SENT);

function receiptWithFieldBinding(): Omit<ExecutionReceipt, 'signature'> {
  return {
    id: 'rcpt-fields-1',
    groupId: 'grp-1',
    userId: 'user-1',
    attestationHash: 'sha256:deadbeef00112233',
    profileId: 'email@0.5',
    path: 'github.com/humanagencyprotocol/hap-profiles/email@0.5',
    action: 'gmail__send_message',
    actionType: 'send',
    executionContext: { action_type: 'send' },
    cumulativeState: { daily: { amount: 0, count: 1 }, monthly: { amount: 0, count: 1 } },
    limits: {} as ExecutionReceipt['limits'],
    timestamp: 1_780_000_002,
    contentHash: CONTENT_HASH,
    contentBinding: { version: '2', kind: 'jcs', fields: FIELDS },
  };
}

beforeAll(async () => {
  const base = receiptWithFieldBinding();
  const signature = await signPayload(base);
  await storeReceipt({ ...base, signature });
});

describe('field binding — the scope is published with the hash', () => {
  it('exposes fields on the public view, so a verifier knows what to reproduce', async () => {
    const view = await getPublicReceiptView('rcpt-fields-1');
    expect(view).not.toBeNull();
    expect(view!.signatureValid).toBe(true);
    expect(view!.contentBinding).toEqual({ version: '2', kind: 'jcs', fields: FIELDS });
  });

  it('a recipient rebuilding the object from what they received reproduces the hash', async () => {
    const view = await getPublicReceiptView('rcpt-fields-1');
    // What the recipient actually holds: no bcc (they cannot see it), and a
    // delivered body with CRLF endings and trailing whitespace.
    const delivered = {
      to: ['owner@example.com'],
      subject: 'Q3 plan',
      body: 'Here is the plan.  \r\n',
    };
    expect(recompute(delivered)).toBe(view!.contentHash);
  });

  it('THE FIX: an approved message delivered elsewhere no longer matches', async () => {
    const view = await getPublicReceiptView('rcpt-fields-1');
    const redirected = { ...SENT, to: ['attacker@evil.com'] };
    expect(recompute(redirected)).not.toBe(view!.contentHash);
  });

  it('a silently added cc no longer matches', async () => {
    const view = await getPublicReceiptView('rcpt-fields-1');
    expect(recompute({ ...SENT, cc: ['attacker@evil.com'] })).not.toBe(view!.contentHash);
  });
});

describe('field binding — bound into the signature', () => {
  it('the signature covers `fields` — the claimed scope cannot be narrowed after the fact', async () => {
    const base = receiptWithFieldBinding();
    const signature = await signPayload(base);
    const narrowed = {
      ...base,
      contentBinding: { version: '2', kind: 'jcs' as const, fields: ['body'] },
    };
    expect(await verifyPayload(base, signature)).toBe(true);
    expect(await verifyPayload(narrowed, signature)).toBe(false);
  });
});

// ── Wire-shape validation (fails closed before anything is signed) ───────────

function malformedRequest(fields: unknown): NextRequest {
  return new NextRequest('http://localhost/api/as/ticket', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', 'X-API-Key': 'test-api-key' },
    body: JSON.stringify({
      authorizationId: mintAuthorizationId(),
      profileId: 'email@0.5',
      action: 'gmail__send_message',
      actionType: 'send', // required since A1 — absence would 400 before the binding-shape check under test
      contentHash: CONTENT_HASH,
      contentBinding: { version: '2', kind: 'jcs', fields },
    }),
  });
}

describe('POST /api/as/ticket — contentBinding.fields shape', () => {
  beforeAll(() => {
    vi.spyOn(authModule, 'requireAuth').mockResolvedValue({
      userId: 'alice',
      user: { id: 'alice', name: 'alice', email: 'alice@test.com', apiKeyHash: 'x', did: 'did:test:alice' },
      did: 'did:test:alice',
      authMode: 'apikey',
    } as never);
  });

  it.each([
    ['not an array', 'to,cc'],
    ['empty', []],
    ['a non-string entry', ['to', 7]],
    ['an empty-string entry', ['to', '']],
    ['duplicates', ['to', 'to']],
  ])('rejects %s before signing anything', async (_label, fields) => {
    const res = await ticketPOST(malformedRequest(fields));
    expect(res.status).toBe(400);
    const body = await res.json();
    expect(body.errors[0].code).toBe('MALFORMED_CONTENT_BINDING');
    expect(body.errors[0].field).toBe('contentBinding.fields');
  });
});
