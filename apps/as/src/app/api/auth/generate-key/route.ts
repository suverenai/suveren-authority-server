import { NextRequest, NextResponse } from 'next/server';
import { ensureInit } from '@/lib/init';
import { validateSession } from '@/lib/session';
import { generateApiKey } from '@/lib/users';
import { apiKeyRetireEnabled } from '@/lib/device-keys/flag';
import { RETIRED_KEY_TEXT } from '@/lib/device-keys/passkey-texts';
import { AuthError, authErrorOr401, refuseEmailLinkWrite, refuseCrossSiteCookieWrite } from '@/lib/auth';

/**
 * MUST be dynamic. This route touches Postgres (lib/db.ts) — without
 * this, `next build` prerenders it as a static response (see
 * api/as/pubkey/route.ts for the canonical example of the failure mode:
 * a build-time snapshot served forever instead of a live answer), and a
 * `next build` run with no reachable database (Docker image build, a
 * Vercel preview build) fails outright trying to connect.
 */
export const dynamic = 'force-dynamic';

export async function POST(request: NextRequest) {
  await ensureInit();

  // Switch on: no new keys (410, like renew-key). Off: unchanged.
  if (apiKeyRetireEnabled()) return NextResponse.json({ error: RETIRED_KEY_TEXT }, { status: 410 });

  const sessionToken = request.cookies.get('hap-session')?.value;
  if (!sessionToken) {
    return NextResponse.json({ error: 'Not authenticated' }, { status: 401 });
  }

  const session = await validateSession(sessionToken);
  if (!session) {
    return NextResponse.json({ error: 'Invalid session' }, { status: 401 });
  }

  try {
    // Device keys: an email-link session of a chain account only reads.
    await refuseEmailLinkWrite({ authMode: 'session', sessionKind: session.kind, userId: session.userId }, 'POST');
    // Security review A6-5: a cookie write from this server's own pages only (requireAuth does the same for every other route).
    refuseCrossSiteCookieWrite({ authMode: 'session' }, request);
    const plainApiKey = await generateApiKey(session.userId);
    return NextResponse.json({ apiKey: plainApiKey });
  } catch (error) {
    if (error instanceof AuthError) return authErrorOr401(error);
    if (error instanceof Error && error.message === 'API key already generated') {
      return NextResponse.json({ error: 'API key already generated. Use renew if you need a new one.' }, { status: 409 });
    }
    return NextResponse.json({ error: 'Internal server error' }, { status: 500 });
  }
}
