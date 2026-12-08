import { NextRequest, NextResponse } from 'next/server';
import { relativeRedirect, localPath } from '@/lib/relative-redirect';
import { ensureInit } from '@/lib/init';
import { getUserByEmailCaseInsensitive, registerUser } from '@/lib/users';
import { deviceKeysEnabled } from '@/lib/device-keys/flag';
import { createPersonalWorkspace } from '@/lib/groups-store';
import { createSession } from '@/lib/session';
import {
  getPendingRegistration,
  deletePendingRegistration,
  addToWaitlist,
  consumeInviteCode,
  validateInviteCode,
} from '@/lib/registration-store';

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
    return relativeRedirect('/register?error=missing-token');
  }

  const pending = await getPendingRegistration(token);
  if (!pending) {
    return relativeRedirect('/register?error=invalid-token');
  }

  // Clean up the pending registration (single-use token)
  await deletePendingRegistration(token, pending.email);

  // Device keys on only (Connect can have made the account since the mail was sent): an existing account
  // is done. No second account, and the invite code is NOT used. With the flag off this route is unchanged.
  if (deviceKeysEnabled() && (await getUserByEmailCaseInsensitive(pending.email))) {
    return relativeRedirect('/login');
  }

  // Invite code flow: create account immediately
  if (pending.inviteCode) {
    const invite = await validateInviteCode(pending.inviteCode);
    if (!invite) {
      return relativeRedirect('/register?error=invite-expired');
    }

    await consumeInviteCode(pending.inviteCode, pending.email);
    const { user } = await registerUser(pending.name, pending.email);
    await createPersonalWorkspace(user.id, user.name);

    // Auto sign-in
    const sessionToken = await createSession(user.id, 'email-link', 'email-link');
    const response = relativeRedirect('/get-started');
    response.cookies.set('hap-session', sessionToken, {
      httpOnly: true,
      secure: process.env.NODE_ENV === 'production',
      sameSite: 'lax',
      path: '/',
      maxAge: 60 * 60 * 24 * 7, // 7 days
    });
    return response;
  }

  // Standard flow: add to waitlist (purpose travels along for admin triage).
  // Name/email ride the redirect so the booking page can prefill its form —
  // the registrant shouldn't have to type them a second time.
  await addToWaitlist(pending.email, pending.name, pending.purpose, pending.purposeNote, pending.details);
  const confirmed = new URL('/register/waitlisted', 'http://local');
  confirmed.searchParams.set('name', pending.name);
  confirmed.searchParams.set('email', pending.email);
  // v7 doors: neither gets the booking calendar. The leader is contacted by
  // email or phone; the AI-implementation lead gets the account activated
  // and an online demo. Legacy purposes keep the calendar flow.
  if (pending.purpose === 'leader_conversation') {
    confirmed.searchParams.set('flow', 'contact');
    if (pending.details?.phone) confirmed.searchParams.set('phone', '1');
  } else if (pending.purpose === 'ai_implementation') {
    confirmed.searchParams.set('flow', 'account');
    if (pending.details?.phone) confirmed.searchParams.set('phone', '1');
  }
  return relativeRedirect(localPath(confirmed));
}
