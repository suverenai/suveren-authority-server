import { NextRequest, NextResponse } from 'next/server';
import { ensureInit } from '@/lib/init';
import { requireAuth, AuthError, authErrorOr401 } from '@/lib/auth';
import { getPubkey } from '@/lib/pubkey-store';
import { getUserById, getUserByDid } from '@/lib/users';
import { awaitingReconfirmationAnywhere, RECONFIRMATION_MESSAGE } from '@/lib/device-keys/approver-confirmation';

/**
 * GET /api/users/:userId/pubkey
 *
 * Fetch any registered user's E2EE public key (the v0.8 *reader key*).
 * Requires authentication — gated to prevent unauthenticated key harvesting.
 *
 * Response: `{ userId, pubkey, did? }`. `did` is additive (v0.8, protocol.md →
 * Proposals, rule 2): the account's CURRENT DID — the one a v0.8 mandate names
 * in `mandate_owners` / `above_cap_approvers` (accounts are moved to a
 * key-bearing did:key by `ensureKeyBearingDid` before a 0.8 mandate can name
 * them), so a gateway can name a proposal's readers by DID. The path
 * segment may also be a DID (`did:…`) — the same lookup from the other side,
 * for a signed decider the gateway knows only by DID. The response shape for
 * an account-id lookup is otherwise unchanged.
 */
export async function GET(request: NextRequest, props: { params: Promise<{ userId: string }> }) {
  const params = await props.params;
  await ensureInit();

  try {
    await requireAuth(request);
    // Next may hand the segment over still percent-encoded (a DID's colons).
    let raw = params.userId;
    try { raw = decodeURIComponent(raw); } catch { /* not encoded */ }

    const user = raw.startsWith('did:') ? await getUserByDid(raw) : await getUserById(raw);
    const userId = user?.id ?? raw;
    if (raw.startsWith('did:') && !user) {
      return NextResponse.json({ error: 'No public key registered for this user' }, { status: 404 });
    }

    // No key to encrypt to for a member awaiting a team admin's re-confirmation (their own lookup is unaffected).
    const caller = await requireAuth(request);
    if (userId !== caller.userId && (await awaitingReconfirmationAnywhere(userId))) {
      return NextResponse.json({ error: RECONFIRMATION_MESSAGE, code: 'APPROVER_RECONFIRMATION_REQUIRED' }, { status: 409 });
    }
    const pubkey = await getPubkey(userId);
    if (!pubkey) {
      return NextResponse.json({ error: 'No public key registered for this user' }, { status: 404 });
    }

    return NextResponse.json({ userId, pubkey, ...(user?.did ? { did: user.did } : {}) });
  } catch (error) {
    if (error instanceof AuthError) return authErrorOr401(error);
    return NextResponse.json({ error: 'Internal server error' }, { status: 500 });
  }
}
