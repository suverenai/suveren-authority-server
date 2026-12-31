/**
 * Escape text for HTML: element content and quoted attribute values. Use it for every value that is not a
 * fixed string of ours (a name someone typed, a label, a token, a link), in pages and in email HTML alike.
 */
export function escapeHtml(s: string): string {
  return s.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;').replace(/'/g, '&#39;');
}
