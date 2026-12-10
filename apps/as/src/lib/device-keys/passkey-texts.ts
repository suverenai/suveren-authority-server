/**
 * Texts of the dashboard passkey screens (device-keys step 17).
 *
 * DRAFT — every text here is a working draft, not approved wording (O19). The maintainer decides the wording; nothing
 * here may be copied elsewhere as final. Kept in one file so the change list is one diff.
 */
export const PASSKEY_TEXTS = {
  // DRAFT
  signInButton: 'Sign in with a passkey',
  // DRAFT
  signInWorking: 'Waiting for your passkey…',
  // DRAFT
  signInFailed: 'This passkey could not sign you in.',
  // DRAFT
  signInUnsupported: 'This browser cannot use passkeys.',
  // DRAFT
  pageTitle: 'Passkey for this dashboard',
  // Approved 2026-11-30 (copy-final B9/E8).
  pageIntro: 'With this passkey you sign in to your suveren.ai dashboard without typing a password. It works as long as the device that approved it stays one of your devices.',
  // Self-hosted edition, approved 2026-12-10: the same sentence without the suveren.ai name.
  pageIntroSelfHosted: 'With this passkey you sign in to this dashboard without typing a password. It works as long as the device that approved it stays one of your devices.',
  // DRAFT
  createButton: 'Create a passkey',
  // DRAFT
  creating: 'Waiting for your passkey…',
  // DRAFT
  approveOnDevice: 'Now approve this passkey on your computer (Devices) or your phone. It shows this code there:',
  // DRAFT
  detailsLabel: 'Details',
  // DRAFT
  requestLabel: 'Request',
  // DRAFT
  passkeyLabel: 'Passkey',
  // DRAFT
  expiresLabel: 'Approve before',
  // DRAFT
  failed: 'The passkey could not be created.',
  // DRAFT — the API refusal EMAIL_LINK_READ_ONLY (a sign-in from an email link only reads; DEC-15)
  emailLinkReadOnly: 'A sign-in from an email link can only read. Sign in with your passkey or from your gateway to make changes.',
} as const;

// The one text for every refusal that comes from a retired API key (api/auth/session, api/auth/generate-key).
// Wording approved 2026-11-27 (option A).
export const RETIRED_KEY_TEXT = 'This API key no longer works. Sign in with your passkey, or set up this computer with Connect.';
