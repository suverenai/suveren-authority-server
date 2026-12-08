import { NextRequest, NextResponse } from 'next/server';
import { ensureInit } from '@/lib/init';
import { maybeSweepExpired } from '@/lib/housekeeping';
import { getUserByEmail, registerUser, generateApiKey } from '@/lib/users';
import { createPersonalWorkspace } from '@/lib/groups-store';
import {
  createPendingRegistration,
  getPendingTokenByEmail,
  getPendingRegistration,
  refreshPendingRegistration,
  resendCooldownRemaining,
  startResendCooldown,
  getWaitlistEntry,
  validateInviteCode,
  PURPOSE_KEYS,
  COMPANY_SIZE_KEYS,
  type RegistrationDetails,
} from '@/lib/registration-store';
import { sendVerificationEmail } from '@/lib/email';
import { ALLOW_REGISTRATION } from '@/lib/config';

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
 * Send the verification email, returning a clear 502 response (and logging the
 * underlying provider error) on failure instead of letting it bubble to a blank
 * 500. An email-provider misconfig (unverified sender, blocked IP, bad key)
 * should be diagnosable from the logs and actionable for the user.
 */
async function sendVerificationOrError(
  to: { email: string; name: string },
  token: string,
): Promise<NextResponse | null> {
  try {
    await sendVerificationEmail(to, token);
    return null;
  } catch (err) {
    console.error('[register] verification email send failed:', err);
    return NextResponse.json(
      { error: "We couldn't send the verification email right now. Please try again in a moment." },
      { status: 502 },
    );
  }
}

export async function POST(request: NextRequest) {
  await ensureInit();
  // Privacy page retention: expired registrations and rate-limit rows (lazy sweep, once a minute per process).
  await maybeSweepExpired();

  // Self-hosted (doc/self-hosted-as.md §3): no public registration. 404 (not
  // 403) — this endpoint doesn't exist for this edition, same as a route
  // that was never built, rather than confirming it's there but locked.
  if (!ALLOW_REGISTRATION) {
    return NextResponse.json({ error: 'Not found' }, { status: 404 });
  }

  try {
    const { name, email, inviteCode, purpose, purposeNote, company, companySize, phone } = await request.json();

    // Demo-registration purpose: optional for invite signups, validated when
    // present. Stored as a stable key; labels live in the UI.
    if (purpose !== undefined && !PURPOSE_KEYS.includes(purpose)) {
      return NextResponse.json({ error: 'Invalid purpose' }, { status: 400 });
    }
    const note = typeof purposeNote === 'string' ? purposeNote.trim().slice(0, 300) : undefined;

    // v7 form fields. Size is a stable key; company and phone are short free text.
    if (companySize !== undefined && !COMPANY_SIZE_KEYS.includes(companySize)) {
      return NextResponse.json({ error: 'Invalid company size' }, { status: 400 });
    }
    const details: RegistrationDetails = {};
    if (typeof company === 'string' && company.trim()) details.company = company.trim().slice(0, 120);
    if (companySize !== undefined) details.companySize = companySize;
    if (typeof phone === 'string' && phone.trim()) details.phone = phone.trim().slice(0, 40);
    const detailsOrUndefined = Object.keys(details).length ? details : undefined;

    // E2E test mode: create account directly without email verification or waitlist.
    // Only active when SUVEREN_TEST_DIRECT_REGISTER=true — never set this in production.
    if (process.env.SUVEREN_TEST_DIRECT_REGISTER === 'true') {
      if (!name || !email) {
        return NextResponse.json({ error: 'Name and email are required' }, { status: 400 });
      }
      const normalizedEmail = email.toLowerCase().trim();
      const existing = await getUserByEmail(normalizedEmail);
      if (existing) {
        return NextResponse.json({ error: 'This email is already registered.' }, { status: 409 });
      }
      const { user } = await registerUser(name, normalizedEmail);
      await createPersonalWorkspace(user.id, user.name);
      const plainApiKey = await generateApiKey(user.id);
      return NextResponse.json({
        user: { id: user.id, name: user.name, email: user.email, did: user.did },
        apiKey: plainApiKey,
      }, { status: 201 });
    }

    if (!name || !email) {
      return NextResponse.json(
        { error: 'Name and email are required' },
        { status: 400 },
      );
    }

    const normalizedEmail = email.toLowerCase().trim();

    // Already a registered user?
    const existing = await getUserByEmail(normalizedEmail);
    if (existing) {
      return NextResponse.json(
        { error: 'This email is already registered. Please sign in.' },
        { status: 409 },
      );
    }

    // Already on waitlist?
    const waitlisted = await getWaitlistEntry(normalizedEmail);
    if (waitlisted) {
      return NextResponse.json(
        { error: 'This email is already registered. We\'ll be in touch.' },
        { status: 409 },
      );
    }

    // Already has a pending verification? Re-send the link instead of blocking,
    // so a lost or deleted email isn't a 24h lockout. Throttled by a cooldown so
    // it can't be used to mail-bomb an address.
    const pendingToken = await getPendingTokenByEmail(normalizedEmail);
    if (pendingToken) {
      const wait = await resendCooldownRemaining(normalizedEmail);
      if (wait > 0) {
        return NextResponse.json(
          {
            error: `A verification email was just sent. Check your inbox and spam folder — you can request another in about ${Math.ceil(wait / 60)} min.`,
            retryAfterSeconds: wait,
          },
          { status: 429, headers: { 'Retry-After': String(wait) } },
        );
      }

      const existing = await getPendingRegistration(pendingToken);
      if (existing) {
        await refreshPendingRegistration(existing); // re-arm the 24h link validity
        const sendErr = await sendVerificationOrError({ email: normalizedEmail, name: existing.name }, pendingToken);
        if (sendErr) return sendErr; // don't start the cooldown if the send failed
        await startResendCooldown(normalizedEmail);
        return NextResponse.json(
          {
            message: 'Verification email re-sent. Please check your inbox.',
            requiresApproval: !existing.inviteCode,
          },
          { status: 200 },
        );
      }
      // The pending-email pointer was stale (token already expired) — fall
      // through and create a fresh registration below.
    }

    // Validate invite code if provided
    if (inviteCode) {
      const invite = await validateInviteCode(inviteCode);
      if (!invite) {
        return NextResponse.json(
          { error: 'Invalid or expired invite code' },
          { status: 400 },
        );
      }
    }

    // Create pending registration and send verification email
    const token = await createPendingRegistration(normalizedEmail, name, inviteCode, purpose, note || undefined, detailsOrUndefined);
    const sendErr = await sendVerificationOrError({ email: normalizedEmail, name }, token);
    if (sendErr) return sendErr;

    return NextResponse.json({
      message: 'Verification email sent. Please check your inbox.',
      requiresApproval: !inviteCode,
    }, { status: 200 });
  } catch (error) {
    console.error('Registration error:', error);
    return NextResponse.json({ error: 'Internal server error' }, { status: 500 });
  }
}
