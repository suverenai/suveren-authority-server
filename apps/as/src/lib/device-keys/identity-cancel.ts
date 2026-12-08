/**
 * NOTE: the reset stays closed in production, also because of STAFF_STEPS_STRONG_AUTH below (a browser session can be
 * minted from an API key; a reset account never gets a browser session again). See that constant.
 *
 * The signed cancel of a request for a new root DID (device-keys plan 6.2, DEC-33: any
 * active device of the old chain; DEC-47: with the device's check when it has one).
 *
 * The object and its verification are hap-core's (`suveren-identity-cancel`, 0.15.0,
 * experimental): `{ cancel, sig, check? }`, bound to this Authority Server (`aud`), the
 * request id, the chain's root and head. hap-core checks the signature, the head, the
 * check and the 300-second window. What it does not do is AS state, and the AS does it
 * in identity-reset.ts: the request is open, not overridden, not due, and the signing
 * device is active in the AS's own device table. Replay: a request is cancelled once, so a
 * replayed object finds it no longer open (keyed on the request, never on the check bytes).
 */
import { verifyIdentityCancel as hapCoreVerifyIdentityCancel, type ChainState } from '@humanagencyp/hap-core/device-keys';
import { getPublicKeyHex } from '../keys';

export interface IdentityCancelEnvelope {
  cancel: unknown;
  sig: unknown;
  check?: unknown;
}

/** Verify the signed cancel against the old chain. Returns the key id that signed. Throws a DeviceKeysError otherwise. */
export async function verifyIdentityCancel(
  signed: IdentityCancelEnvelope,
  ctx: { chain: ChainState; requestId: string; now: number },
): Promise<{ key_id: string }> {
  const cancel = await hapCoreVerifyIdentityCancel(signed, { chain: ctx.chain, aud: await getPublicKeyHex(), requestId: ctx.requestId, now: ctx.now });
  return { key_id: cancel.key_id };
}

/**
 * Is "a new root DID without the recovery code" offered at all? FAIL CLOSED (review of step 16, HIGH 2).
 *
 * Without a way for the person's devices to notice a pending request and to cancel it,
 * anyone who reads the person's email could take the identity over within 72 hours, silently.
 * So `POST /api/identity/reset` answers 501 RESET_NOT_AVAILABLE until ALL THREE hold:
 *  (a) the signed cancel can be verified (hap-core's `verifyIdentityCancel` is wired in), and
 *  (b) devices can learn of a pending request: the AS side exists (sign-in and chain answers
 *      carry `pending_identity_reset`), and the gateway raises an alarm at its hourly sign-in.
 * (c) the staff steps have strong sign-in (STAFF_STEPS_STRONG_AUTH, below; two review findings are open).
 * Flip each constant to true only when its part exists, and for (b) only when the gateway alarm ships.
 */
export const CANCEL_VERIFIER_WIRED = true;
export const GATEWAY_RESET_ALARM_EXISTS = false;
/**
 * (c) The staff steps of the reset (the override, the support confirmation) need stronger sign-in than they have.
 * Two findings of the review of step 16, NOT fixed now, so the reset must not open before they are:
 *  1. A `browser` dashboard session can be minted from an API key alone (`POST /api/auth/session`). The
 *     "browser session only" rule of the staff routes therefore does not stop a script that holds an admin's key.
 *     Fix: dashboard passkeys with user verification (device-keys plan step 17, DEC-20).
 *  2. An account that took a new root DID can never get a browser session again (its API key is withdrawn and it
 *     has no passkey yet), so its team admin cannot confirm others from the dashboard. Fix: staff actions signed
 *     by a device with its check (stage B, team rules).
 * Flip to true only when both are solved.
 */
export const STAFF_STEPS_STRONG_AUTH = false;

let availableOverride: boolean | null = null;
/** Test seam only: open or close the gate. Never set in production code. */
export function setIdentityResetAvailableForTests(v: boolean | null): void {
  availableOverride = v;
}
export function identityResetAvailable(): boolean {
  return availableOverride ?? (CANCEL_VERIFIER_WIRED && GATEWAY_RESET_ALARM_EXISTS && STAFF_STEPS_STRONG_AUTH);
}
