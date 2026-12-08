import { NextRequest, NextResponse } from 'next/server';
import { ensureInit } from '@/lib/init';
import { requireAuth, AuthError, authErrorOr401 } from '@/lib/auth';
import {
  getUserReceiptPage,
  MAX_HISTORY_DAYS,
  type ExecutionReceipt,
} from '@/lib/receipts-store';
import {
  getUserAuthorizationIds,
  getAuthorization,
  getAuthzAttestations,
  getAuthzRevocation,
} from '@/lib/authz-store';
import { getPublicKeyHex, getIssuerDid } from '@/lib/keys';
import { SITE_URL } from '@/shared/config';
import { rateLimit } from '@/lib/rate-limit';
import { getProposal, type Proposal } from '@/lib/proposal-store';

/**
 * MUST be dynamic. This route touches Postgres (lib/db.ts) — without
 * this, `next build` prerenders it as a static response (see
 * api/as/pubkey/route.ts for the canonical example of the failure mode:
 * a build-time snapshot served forever instead of a live answer), and a
 * `next build` run with no reachable database (Docker image build, a
 * Vercel preview build) fails outright trying to connect.
 */
export const dynamic = 'force-dynamic';

/**
 * An export walks up to MAX_HISTORY_DAYS of per-day indexes — the most
 * expensive read on the receipt surface. Authenticated, so the limit is per
 * user (not per IP): generous for humans re-downloading, a wall for a loop.
 */
const LIMIT = 6;
const WINDOW_SECONDS = 3600;

/**
 * GET /api/tickets/export — subject export of evidence (v0.7; moved from
 * GET /api/receipts/export, which now answers 410).
 *
 * The ticket-verification guarantee is holder-relative: whoever holds the
 * complete signed ticket and the issuer key can verify offline, without this
 * server's cooperation. This endpoint makes the authenticated user such a
 * holder for their own history: every signed ticket issued under their
 * authorizations, every mandate blob behind those grants (including any
 * E2EE intent ciphertext — opaque to this server, readable to the subject
 * with their local keys), revocation records, and the issuer public key.
 * The bundle is self-contained: it verifies with no further request to us.
 *
 * See content/0.6/review.md → "Subject custody and export of evidence".
 */
export async function GET(request: NextRequest) {
  await ensureInit();

  try {
    const auth = await requireAuth(request);

    const { ok, retryAfter } = await rateLimit(`receipt-export:${auth.userId}`, LIMIT, WINDOW_SECONDS);
    if (!ok) {
      return NextResponse.json(
        { error: 'Too many export requests. Try again later.' },
        { status: 429, headers: { 'Retry-After': String(retryAfter) } },
      );
    }

    // Every ticket issued to this user, walking the per-day index back to
    // the floor. The per-page limit is effectively "the whole window" — an
    // export must not stop early.
    const tickets: ExecutionReceipt[] = [];
    let before: string | undefined;
    do {
      const page = await getUserReceiptPage(auth.userId, {
        before,
        limit: Number.MAX_SAFE_INTEGER,
      });
      tickets.push(...page.receipts);
      before = page.nextBefore ?? undefined;
    } while (before);

    // Review-path approvals: a ticket binds its proposalId into the signed
    // payload, but the proposal itself — the exact approved toolArgs, who
    // approved, when — is separate evidence. Export every proposal the
    // user's tickets reference.
    //
    // Device keys step 17 (retention, DEC-22; v0.8 Proposals rule 11), switch
    // on: an encrypted proposal's ciphertext is deleted once its ticket is
    // issued, so it exports with `content: null` — same shape, the same
    // `contentHash` (the fingerprint the ticket binds), the decision as before.
    // That is intended: the content itself is in the submitting gateway's own
    // archive, not on the Authority Server.
    const proposals: Proposal[] = [];
    const proposalIds = [...new Set(tickets.map(r => r.proposalId).filter(Boolean))] as string[];
    for (const id of proposalIds) {
      const p = await getProposal(id);
      if (p) proposals.push(p);
    }

    // Every grant indexed to this user: the stored record, the signed
    // mandate blobs, and any revocation (authority ending is evidence too).
    const authorizations = [];
    for (const id of await getUserAuthorizationIds(auth.userId)) {
      const record = await getAuthorization(id);
      if (!record) continue;
      authorizations.push({
        record,
        mandates: await getAuthzAttestations(id),
        revocation: await getAuthzRevocation(id),
      });
    }

    const exportedAt = Math.floor(Date.now() / 1000);
    const body = {
      format: 'hap-evidence-export/1',
      exportedAt,
      // No silent caps: the day-indexed walk reaches this many days back.
      coverageDays: MAX_HISTORY_DAYS,
      issuer: { url: SITE_URL, publicKey: await getPublicKeyHex(), did: await getIssuerDid() },
      subject: { userId: auth.userId, did: auth.did },
      tickets,
      proposals,
      authorizations,
    };

    const date = new Date(exportedAt * 1000).toISOString().slice(0, 10);
    return NextResponse.json(body, {
      headers: {
        'Content-Disposition': `attachment; filename="suveren-evidence-export-${date}.json"`,
        'Cache-Control': 'no-store',
      },
    });
  } catch (error) {
    if (error instanceof AuthError) return authErrorOr401(error);
    return NextResponse.json({ error: 'Internal server error' }, { status: 500 });
  }
}
