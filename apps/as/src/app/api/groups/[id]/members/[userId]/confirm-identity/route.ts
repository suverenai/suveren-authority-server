import { NextRequest, NextResponse } from 'next/server';
import { ensureInit } from '@/lib/init';
import { deviceKeysEnabled, deviceKeysOff } from '@/lib/device-keys/flag';
import { deviceErrorResponse, jsonBody, refuse } from '@/lib/device-keys/errors';
import { refuseCrossSite } from '@/lib/device-keys/enrolment';
import { requireBrowserSession } from '@/lib/device-keys/admin-session';
import { confirmMemberRootDid } from '@/lib/device-keys/approver-confirmation';
import { teamHasList } from '@/lib/device-keys/team-trust';

/**
 * POST /api/groups/:id/members/:userId/confirm-identity — the team admin confirms a member again
 * after the member took a new root DID (device-keys plan 10 step 6, DEC-35, DEC-62 A).
 * Body `{ identity_code }`: the member's identity code, compared out of band. A `browser` dashboard
 * session of the team admin only (not an email-link session, API key or device session); cross-site
 * refused. After the admin role was handed to another member (POST /api/groups/:id/admin-transfer),
 * the new admin confirms the old admin through this same route. The signed confirmation of plan
 * 20.20 will replace the identity code.
 *
 * MUST be dynamic: it touches Postgres (see api/as/pubkey/route.ts).
 */
export const dynamic = 'force-dynamic';

export async function POST(request: NextRequest, { params }: { params: { id: string; userId: string } }) {
  if (!deviceKeysEnabled()) return deviceKeysOff();
  await ensureInit();
  try {
    refuseCrossSite(request);
    const adminUserId = await requireBrowserSession(request);
    const body = await jsonBody(request);
    if (typeof body.identity_code !== 'string' || body.identity_code.length === 0 || body.identity_code.length > 64) {
      refuse(400, 'MALFORMED', 'identity_code is required');
    }
    // DEC-73: a team with a signed member list confirms a new identity as a new join (anchor + `POST teams/:id/members/replace`);
    // the typed code of this route moved into the admin's gateway. A team without a list keeps this route.
    if (await teamHasList(params.id)) refuse(409, 'USE_MEMBER_LIST', 'this team uses the signed member list: a new identity joins again (compare codes, then the admin signs a replacement)');
    await confirmMemberRootDid(params.id, params.userId, adminUserId, body.identity_code);
    return NextResponse.json({ confirmed: true });
  } catch (e) {
    return deviceErrorResponse(e);
  }
}
