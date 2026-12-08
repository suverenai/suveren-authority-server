/**
 * Device keys are off unless SUVEREN_DEVICE_KEYS=on.
 *
 * Merging to main deploys to suveren.ai. Until switch day (device-keys plan,
 * section 9, DEC-52) the live account must not be able to create a device
 * chain by accident: genesis changes users.did, and the live gateway, which
 * still signs in with the account key, would then meet DID_MISMATCH. With the
 * flag off every device-key route answers 404 and nothing else changes.
 *
 * Read per request (not at module load), like lib/config.ts's runtime
 * settings, so a deployment can switch it without a rebuild.
 */
import { NextResponse } from 'next/server';

export function deviceKeysEnabled(): boolean {
  return process.env.SUVEREN_DEVICE_KEYS === 'on';
}

/** The answer every device-key route gives while the flag is off. */
export function deviceKeysOff(): NextResponse {
  return NextResponse.json({ error: 'Not found' }, { status: 404 });
}

/**
 * Per-account API key retirement (temp/api-key-retire-plan.md). Effective only with SUVEREN_DEVICE_KEYS=on AND
 * SUVEREN_API_KEY_RETIRE=on. Off: every route and answer is exactly as before. Read per request.
 */
export function apiKeyRetireEnabled(): boolean {
  return deviceKeysEnabled() && process.env.SUVEREN_API_KEY_RETIRE === 'on';
}

/**
 * C6 (security plan): a change to a team's caps or approvers needs the admin's own device signature, through the
 * change-confirmation channel. Effective only with SUVEREN_DEVICE_KEYS=on AND SUVEREN_TEAM_CONFIG_SIGNED=on.
 * Off: the routes behave exactly as before. Off by default because no client builds the confirmation request for
 * a team change yet — switching it on before one exists locks every team's settings. Read per request.
 */
export function teamConfigSignedEnabled(): boolean {
  return deviceKeysEnabled() && process.env.SUVEREN_TEAM_CONFIG_SIGNED === 'on';
}
