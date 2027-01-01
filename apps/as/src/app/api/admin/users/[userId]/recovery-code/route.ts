import { NextRequest, NextResponse } from 'next/server';
import { ensureInit } from '@/lib/init';
import { deviceKeysEnabled } from '@/lib/device-keys/flag';
import { issueRecoveryCode, recoveryByAdminCode } from '@/lib/device-keys/recovery-admin-code';
import { adminInPerson, adminJson } from '@/lib/admin-in-person';
import { RECOVERY_CODE_UI } from '@/lib/device-keys/recovery-code-texts';

/**
 * POST /api/admin/users/:userId/recovery-code — self-hosted without email: the administrator's one-time code for ONE waiting
 * change made with the master code (lib/device-keys/recovery-admin-code.ts).
 *
 *   in   { entry_hash }   the waiting entry the administrator saw; another one that took its place is refused
 *   out  201 { code, expires_at }   shown to the administrator this once
 *   refusals 401/403 (not the administrator in person: lib/admin-in-person.ts), 409 (that entry does not wait any more).
 *   404 on suveren.ai and on every server that sends email.
 * MUST be dynamic: it touches Postgres (see api/as/pubkey/route.ts).
 */
export const dynamic = 'force-dynamic';

export async function POST(request: NextRequest, { params }: { params: { userId: string } }) {
  if (!deviceKeysEnabled() || !recoveryByAdminCode()) return NextResponse.json({ error: 'Not found' }, { status: 404 });
  await ensureInit();
  const admin = await adminInPerson(request);
  if (admin instanceof NextResponse) return admin;
  let body: { entry_hash?: unknown } | null;
  try {
    body = await request.json();
  } catch {
    body = null;
  }
  if (typeof body?.entry_hash !== 'string') return adminJson({ error: 'entry_hash is missing' }, 400);
  const made = await issueRecoveryCode(params.userId, body.entry_hash, admin.userId);
  if (!made) return adminJson({ error: RECOVERY_CODE_UI.gone }, 409);
  return adminJson({ code: made.code, expires_at: made.expiresAt }, 201);
}
