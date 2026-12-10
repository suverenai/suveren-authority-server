/**
 * NOTE: the reset stays closed in production; one of the reasons is STAFF_STEPS_STRONG_AUTH below. See that constant.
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
 * (c) the staff steps have strong sign-in (STAFF_STEPS_STRONG_AUTH, below).
 * Flip each constant to true only when its part exists, and for (b) only when the gateway alarm ships.
 */
export const CANCEL_VERIFIER_WIRED = true;
export const GATEWAY_RESET_ALARM_EXISTS = false;
/**
 * (c) The staff steps of the reset (the override, the support confirmation) accept a `browser` dashboard session.
 * Planned: they accept only a dashboard session opened by passkey, or a staff action signed by a device with its check.
 * An account that took a new root DID signs in to the dashboard again with a dashboard passkey: with
 * SUVEREN_API_KEY_RETIRE=on an email-link session may start the passkey request, and a device of the new chain approves
 * it. With that switch off the request needs a `browser` session.
 * Flip to true when the planned sign-in is built.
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
