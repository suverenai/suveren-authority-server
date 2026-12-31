import type { SendEmailParams } from './types';

/** CR, LF and every other control character (C0, DEL, C1): none belongs in a header value. */
const CONTROL = /[\u0000-\u001f\u007f-\u009f]/;

/**
 * One plain address, nothing else: no spaces, control characters, quotes, angle brackets, commas, semicolons,
 * parentheses, colons, square brackets or backslashes, so a mail library can never read it as a display name,
 * a comment, a group or a second address. The rule the member route and Connect sign-in accept too.
 * An apostrophe is allowed (o'brien@example.com): it has no meaning in an address header.
 */
const PLAIN_ADDRESS = /^[^\s@<>",;()[\]:\\]+@[^\s@<>"',;()[\]:\\]+\.[^\s@<>"',;()[\]:\\]+$/;

export function isPlainEmailAddress(email: string): boolean {
  return email.length <= 254 && !CONTROL.test(email) && PLAIN_ADDRESS.test(email);
}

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
