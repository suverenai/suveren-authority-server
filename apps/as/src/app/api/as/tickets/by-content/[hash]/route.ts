/**
 * GET /api/as/tickets/by-content/:hash — find tickets by what they bind.
 * (v0.7; moved from /api/as/receipts/by-content/:hash, which now 308s here
 * -- Group B: existing public links must keep working.)
 *
 * Public and unauthenticated, like `/api/as/public-ticket/:id`, and for the
 * same reason: the person holding a delivered message or a released artifact
 * has no API key.
 *
 * Every other lookup needs the ticket id, which most consequential actions
 * cannot carry — a released build was built before its ticket existed, a
 * content-addressed artifact would change identity if the id were added, and a
 * forwarded message has usually lost the footer. Here the caller supplies the
 * HASH of what they hold, and the AS answers which tickets bind it. The AS
 * still never sees content: it matches a hash against one it already stored.
 *
 * See doc/receipt-lookup-by-content.md.
 *
 * Three properties this route has to get right:
 *
 * 1. **Opt-in per profile.** The endpoint is a confirmation oracle — given a
 *    guess it says whether that content was authorized. For low-entropy
 *    bindings that is disclosure, so a ticket is only discoverable when its
 *    profile sets `ticket_lookup` (renamed from `receipt_lookup` in v0.7).
 *
 * 2. **Undeclared and absent must look identical.** A ticket whose profile has
 *    not opted in produces 404, exactly as if nothing matched. Saying "found,
 *    but hidden" would rebuild the oracle we just closed.
 *
 * 3. **Every match, newest first.** A rollback re-promotes an artifact already
 *    released, so one content hash legitimately has several tickets. Returning
 *    one would hide the later event.
 */

import { NextRequest, NextResponse } from 'next/server';
import { ensureInit } from '@/lib/init';
import { getReceiptsByContentHash } from '@/lib/receipts-store';
import { getPublicReceiptView } from '@/lib/public-receipt';
import { resolveProfile } from '@/lib/profiles-store';
import { rateLimit, callerKey } from '@/lib/rate-limit';

const HASH_RE = /^sha256:[0-9a-f]{64}$/;

/** Public, unauthenticated, and an oracle — volume is the only control left. */
const LIMIT = 30;
const WINDOW_SECONDS = 60;

export async function GET(
  request: NextRequest,
  { params }: { params: Promise<{ hash: string }> },
) {
  await ensureInit();

  try {
    const { hash } = await params;
    const contentHash = decodeURIComponent(hash);

    if (!HASH_RE.test(contentHash)) {
      return NextResponse.json(
        {
          error: 'contentHash must be formatted "sha256:<64 lowercase hex>".',
          hint: 'Hash the content yourself — never send the content itself.',
        },
        { status: 400 },
      );
    }

    const { ok, retryAfter } = await rateLimit(`by-content:${callerKey(request)}`, LIMIT, WINDOW_SECONDS);
    if (!ok) {
      return NextResponse.json(
        { error: 'Too many lookups. Try again shortly.' },
        { status: 429, headers: { 'Retry-After': String(retryAfter) } },
      );
    }

    const matches = await getReceiptsByContentHash(contentHash);

    // Keep only tickets whose profile opted in. Done per ticket rather than
    // once, because one hash can span profiles in principle and the flag is the
    // profile's statement about its own binding.
    const views = [];
    for (const receipt of matches) {
      const profile = await resolveProfile(receipt.profileId);
      // `receipt_lookup` is the same opt-in under its pre-v0.7 name: release
      // tickets issued under deploy@0.7–0.10 must stay findable.
      const optedIn = profile?.ticket_lookup === true
        || (profile as { receipt_lookup?: unknown } | null)?.receipt_lookup === true;
      if (!optedIn) continue;
      const view = await getPublicReceiptView(receipt.id);
      if (view) views.push(view);
    }

    if (views.length === 0) {
      return NextResponse.json(
        {
          error: 'No ticket found for this content.',
          // Said plainly because the alternative reading is a false accusation:
          // a mismatched canonicalization and an unauthorized action are
          // indistinguishable from out here, and only one of them is a problem.
          note:
            'This means no ticket issued here binds exactly this content. It does not by itself ' +
            'mean the action was unauthorized — canonicalizing the content differently produces ' +
            'the same result. Check the canonicalization the profile declares before drawing a ' +
            'conclusion.',
        },
        { status: 404 },
      );
    }

    return NextResponse.json({ tickets: views });
  } catch (error) {
    console.error('[AS] Ticket lookup by content error:', error);
    return NextResponse.json({ error: 'Internal server error' }, { status: 500 });
  }
}
