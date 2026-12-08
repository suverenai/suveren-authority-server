import { NextRequest, NextResponse } from 'next/server';
import { relativeRedirect } from '@/lib/relative-redirect';
import { ensureInit } from '@/lib/init';
import { consumeLoginToken } from '@/lib/registration-store';
import { createSession } from '@/lib/session';
import { getUserById } from '@/lib/users';

/**
 * MUST be dynamic. This route touches Postgres (lib/db.ts) — without
 * this, `next build` prerenders it as a static response (see
 * api/as/pubkey/route.ts for the canonical example of the failure mode:
 * a build-time snapshot served forever instead of a live answer), and a
 * `next build` run with no reachable database (Docker image build, a
 * Vercel preview build) fails outright trying to connect.
 */
export const dynamic = 'force-dynamic';

export async function GET(request: NextRequest) {
  await ensureInit();

  const token = request.nextUrl.searchParams.get('token');
  if (!token) {
    return relativeRedirect('/login?error=missing-token');
  }

  const userId = await consumeLoginToken(token);
  if (!userId) {
    return relativeRedirect('/login?error=link-expired');
  }

  const user = await getUserById(userId);
  if (!user) {
    return relativeRedirect('/login?error=account-not-found');
  }

  const sessionToken = await createSession(user.id, 'email-link', 'email-link');
  const secure = process.env.NODE_ENV === 'production' ? '; Secure' : '';
  // Relative: behind a TLS-terminating proxy request.url is http://host (lib/relative-redirect.ts).
  const getStartedUrl = '/get-started';

  // Use 302 redirect (not 307) with Set-Cookie — most reliable cross-browser
  return new Response(null, {
    status: 302,
    headers: {
      'Location': getStartedUrl,
      'Set-Cookie': `hap-session=${sessionToken}; Path=/; Max-Age=${60 * 60 * 24 * 7}; HttpOnly; SameSite=Lax${secure}`,
      'Cache-Control': 'no-store',
    },
  });
}
