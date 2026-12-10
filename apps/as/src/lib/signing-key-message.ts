/**
 * Shared by keys.ts (refusal on first use) and config.ts (refusal at start),
 * so both say the same thing. No imports: config.ts is loaded by pages and
 * the start-up hook, and must not pull in the signing code.
 */

/**
 * The production refusal when no signing key is configured. Names the fix and
 * never prints a key. SUVEREN_ALLOW_EPHEMERAL (a dev/test switch in earlier
 * versions) is named when set, so an operator who relied on it sees why it no
 * longer helps.
 */
export function missingSigningKeyMessage(): string {
  const flagNote = process.env.SUVEREN_ALLOW_EPHEMERAL
    ? ' SUVEREN_ALLOW_EPHEMERAL is set but is not accepted in production; remove it.'
    : '';
  return (
    '[AS] No signing key: set SP_PRIVATE_KEY or SUVEREN_SIGNING_KEY_FILE. ' +
    'In production the server never signs with a throwaway key. ' +
    'Make a key file with `suveren-as generate-signing-key <path>`.' +
    flagNote
  );
}
