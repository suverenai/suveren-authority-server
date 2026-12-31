import type { SendEmailParams } from './types';

/**
 * One plain address, nothing else: no spaces, quotes, angle brackets, commas or semicolons, so it can never
 * be read as a display name, a second address or a group. The same rule the member route and Connect sign-in
 * use for the addresses they accept.
 */
const PLAIN_ADDRESS = /^[^\s@<>"',;]+@[^\s@<>"',;]+\.[^\s@<>"',;]+$/;

export function isPlainEmailAddress(email: string): boolean {
  return email.length <= 254 && PLAIN_ADDRESS.test(email);
}

/** CR, LF and every other control character: none belongs in a header value. */
const CONTROL = /[\u0000-\u001f\u007f]/;

/**
 * Refuse, before any transport sees it, a message whose headers could carry more than they say: a recipient
 * address that is not one plain address, or a name or subject with a line break or another control character.
 * Throws; every caller already treats a failed send as "the email could not be sent".
 */
export function assertSafeOutgoing(params: SendEmailParams): void {
  if (!isPlainEmailAddress(params.to.email)) {
    throw new Error('[Email] refused: the recipient is not one plain email address');
  }
  if (params.to.name !== undefined && CONTROL.test(params.to.name)) {
    throw new Error('[Email] refused: the recipient name contains a line break or control character');
  }
  if (CONTROL.test(params.subject)) {
    throw new Error('[Email] refused: the subject contains a line break or control character');
  }
}
