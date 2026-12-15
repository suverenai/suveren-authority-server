/**
 * The caller of the administrator passkey routes (api/admin/passkey/*): an administrator's `browser` dashboard session
 * from this server's own pages, opened with the API key or a passkey. Refused: the API key header (a program), an
 * email-link session, a device or gateway session, another site. Every refusal is thrown as a DeviceRouteError, so the
 * routes answer in the device-route envelope (`{ errors: [{ code, message }] }`).
 */
import type { NextRequest } from 'next/server';
import { AuthError, requireAdmin } from './auth';
import { refuseCrossSite } from './device-keys/enrolment';
import { refuse } from './device-keys/errors';
import type { AdminPasskeyCaller } from './admin-passkey';

export async function adminPasskeyCaller(request: NextRequest): Promise<AdminPasskeyCaller> {
  refuseCrossSite(request);
  let auth;
  try {
    auth = await requireAdmin(request);
  } catch (e) {
    if (!(e instanceof AuthError)) throw e;
    // requireAdmin: 'Admin access required' (signed in, not an administrator), or no identity, or a coded refusal.
    if (!e.code && e.message === 'Admin access required') refuse(403, 'ADMIN_REQUIRED', 'admin access required');
    if (!e.code) refuse(401, 'BROWSER_SESSION_REQUIRED', 'sign in to the dashboard');
    refuse(403, e.code, e.message);
  }
  if (auth.authMode !== 'session' || auth.sessionKind !== 'browser') refuse(401, 'BROWSER_SESSION_REQUIRED', 'sign in to the dashboard');
  return { userId: auth.userId, openedBy: auth.openedBy };
}
