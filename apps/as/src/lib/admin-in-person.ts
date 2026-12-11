/**
 * The guard of the admin routes that let a person in (self-hosted: add a member, one-time sign-in code).
 *
 * The administrator in person only: a dashboard session the admin opened in a browser WITH A PASSKEY
 * (`requireAdminInPerson`, lib/admin-passkey.ts), sent from this server's own pages (`refuseCrossSite`, JSON body). The
 * API key, a browser session opened with the API key or an email link, a device session and a gateway session are
 * refused, so no program holding a key (an AI agent among them) reaches these actions. Answers `{ error }` like the
 * other admin routes, with `no-store`.
 */
import { NextRequest, NextResponse } from 'next/server';
import { AuthError, requireAdminInPerson, type AuthResult } from './auth';
import { refuseCrossSite } from './device-keys/enrolment';
import { DeviceRouteError } from './device-keys/errors';

export function adminJson(body: unknown, status = 200): NextResponse {
  return NextResponse.json(body, { status, headers: { 'Cache-Control': 'no-store' } });
}

/** The admin's AuthResult, or the refusal to send. */
export async function adminInPerson(request: NextRequest): Promise<AuthResult | NextResponse> {
  try {
    refuseCrossSite(request);
  } catch (e) {
    if (e instanceof DeviceRouteError) return adminJson({ error: e.message, code: e.code }, e.status);
    throw e;
  }
  try {
    return await requireAdminInPerson(request);
  } catch (e) {
    if (e instanceof AuthError) {
      if (e.code) return adminJson({ error: e.message, code: e.code }, 403);
      return adminJson({ error: e.message }, 401);
    }
    throw e;
  }
}

/**
 * The guard of the older admin routes that CHANGE something (suspend, activate, delete, verify, the waitlist, invites,
 * pending registrations, profiles, the content-index backfill): the administrator in person, as `adminInPerson`. Owner
 * decision 2026-12-11, both editions; the API key alone only READS admin data (the GET routes keep `requireAdmin`).
 *
 * Unlike `adminInPerson`, the route keeps its own answers for every other refusal (no identity, not an administrator, an
 * email-link session): those AuthErrors are thrown as before. Returned instead of the AuthResult: the coded 403s,
 * `{ error, code: 'ADMIN_SIGNIN_REQUIRED' }` (the API key, a session not opened with a passkey) and
 * `{ error, code: 'CROSS_SITE' }`.
 */
export async function adminChange(request: NextRequest): Promise<AuthResult | NextResponse> {
  try {
    refuseCrossSite(request);
  } catch (e) {
    if (e instanceof DeviceRouteError) return adminJson({ error: e.message, code: e.code }, e.status);
    throw e;
  }
  try {
    return await requireAdminInPerson(request);
  } catch (e) {
    if (e instanceof AuthError && e.code === 'ADMIN_SIGNIN_REQUIRED') return adminJson({ error: e.message, code: e.code }, 403);
    throw e;
  }
}
