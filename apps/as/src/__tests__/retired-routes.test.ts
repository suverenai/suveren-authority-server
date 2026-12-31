/**
 * v0.7 hard switch — every retired internal API path answers 410 with the
 * standard refusal envelope (protocol.md -> Error Codes: "A code emitted by
 * the AS on the wire MUST appear in the `{ approved:false, errors:[{ code }]
 * }` envelope"), naming the replacement path and reusing the canonical
 * `VERSION_UNSUPPORTED` code — a gateway still calling one of these paths
 * supports no version this AS still serves there, which is exactly what
 * `VERSION_UNSUPPORTED` means. No alias: none of these ever falls through to
 * old behaviour.
 */
import { describe, it, expect } from 'vitest';
import { NextRequest } from 'next/server';
import { POST as attestPOST } from '../app/api/as/attest/route';
import { POST as receiptPOST } from '../app/api/as/receipt/route';
import { POST as verifyReceiptPOST } from '../app/api/as/verify-receipt/route';
import { GET as attestationsGET } from '../app/api/attestations/route';
import { GET as attestationsMineGET } from '../app/api/attestations/mine/route';
import { GET as attestationsPendingGET } from '../app/api/attestations/pending/route';
import { GET as groupAttestationsGET } from '../app/api/groups/[id]/attestations/route';
import { GET as groupReceiptsGET } from '../app/api/groups/[id]/receipts/route';
import { GET as receiptByIdGET } from '../app/api/receipts/[id]/route';
import { GET as receiptsMineGET } from '../app/api/receipts/mine/route';
import { GET as receiptsExportGET } from '../app/api/receipts/export/route';

function assertEnvelope(res: Response, expectedReplacement: string) {
  return res.json().then((body) => {
    expect(res.status).toBe(410);
    expect(body).toEqual({
      approved: false,
      errors: [
        {
          code: 'VERSION_UNSUPPORTED',
          message: 'This gateway is too old for this Authority Server — update the gateway.',
          replacement: expectedReplacement,
        },
      ],
    });
  });
}

const url = 'http://localhost/retired';

describe('Retired v0.7 routes — 410 with the standard refusal envelope', () => {
  it('POST /api/as/attest -> /api/as/mandate', async () => {
    await assertEnvelope(await attestPOST(new NextRequest(url, { method: 'POST' })), '/api/as/mandate');
  });

  it('POST /api/as/receipt -> /api/as/ticket', async () => {
    await assertEnvelope(await receiptPOST(new NextRequest(url, { method: 'POST' })), '/api/as/ticket');
  });

  it('POST /api/as/verify-receipt -> /api/as/verify-ticket', async () => {
    await assertEnvelope(await verifyReceiptPOST(new NextRequest(url, { method: 'POST' })), '/api/as/verify-ticket');
  });

  it('GET /api/attestations -> /api/mandates', async () => {
    await assertEnvelope(await attestationsGET(new NextRequest(url)), '/api/mandates');
  });

  it('GET /api/attestations/mine -> /api/mandates/mine', async () => {
    await assertEnvelope(await attestationsMineGET(new NextRequest(url)), '/api/mandates/mine');
  });

  it('GET /api/attestations/pending -> /api/mandates/pending', async () => {
    await assertEnvelope(await attestationsPendingGET(new NextRequest(url)), '/api/mandates/pending');
  });

  it('GET /api/groups/:id/attestations -> /api/groups/:id/mandates', async () => {
    await assertEnvelope(
      await groupAttestationsGET(new NextRequest(url), { params: Promise.resolve({ id: 'g1' }) }),
      '/api/groups/g1/mandates',
    );
  });

  it('GET /api/groups/:id/receipts -> /api/groups/:id/tickets', async () => {
    await assertEnvelope(
      await groupReceiptsGET(new NextRequest(url), { params: Promise.resolve({ id: 'g1' }) }),
      '/api/groups/g1/tickets',
    );
  });

  it('GET /api/receipts/:id -> /api/tickets/:id', async () => {
    await assertEnvelope(
      await receiptByIdGET(new NextRequest(url), { params: Promise.resolve({ id: 'r1' }) }),
      '/api/tickets/r1',
    );
  });

  it('GET /api/receipts/mine -> /api/tickets/mine', async () => {
    await assertEnvelope(await receiptsMineGET(new NextRequest(url)), '/api/tickets/mine');
  });

  it('GET /api/receipts/export -> /api/tickets/export', async () => {
    await assertEnvelope(await receiptsExportGET(new NextRequest(url)), '/api/tickets/export');
  });
});
