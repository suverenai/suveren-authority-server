/**
 * What the ticket page hashes when a person pastes delivered content — pure, so
 * it is tested without the components (ContentVerifier.tsx,
 * FieldContentVerifier.tsx use it).
 *
 * The gateway's AI mark (verification footer) as the ticket page removes it
 * before hashing pasted content.
 *
 * Only the ONE footer at the very end of the text, exactly as the gateway
 * writes it (and has written it), and — when the page knows its ticket — only
 * one that names THIS ticket. Nothing else is removed: text after a
 * footer-like line stays part of what is hashed, so a message with words added
 * after the footer, or a footer for another ticket, no longer matches.
 *
 * Mirrors the Suveren gateway (apps/mcp-server/src/lib/receipt-footer.ts
 * findOwnTrailingFooter) — same rules, same bounds. Formats the gateway has
 * written:
 *   now:     "\n\n-- <identity>. Ticket: <AS>/t/<id>"
 *   before:  the same with "Receipt:" and /r/<id>, followed by a line
 *            "\n\n-- <operator> … Human Agency Protocol …" (two wordings)
 *   first:   "\n\n— Sent by an AI agent via <operator>. Verify: <AS>/r/<id>"
 * <identity> is one line: "Sent by an AI agent via X", "Sent by N's AI agent,
 * verified by X", older "Sent by an AI agent of N, …"; "Published" on posts.
 *
 * Replaces the earlier greedy anchor that removed everything from the first
 * footer-like words to the end of the text.
 *
 * Linear by construction: the text is never scanned by a regex. The end is
 * walked back by hand (trailing whitespace, then at most two LINES), and each
 * line is matched alone, bounded in length. (A regex over the whole text with
 * a leading `(?:^|\n+)` was quadratic on a long run of newlines — about 27 s
 * for 100k newlines, a footer and one more character.)
 */
const FOOTER_LINE_RE =
  /^(?:—|--) (?:Sent|Published) by [^\n]+?\. (?:Ticket|Receipt|Verify): https?:\/\/[^\s]{1,2048}?\/[rt]\/([A-Za-z0-9_-]{1,128})[ \t]*$/;
/** The second line of the pre-one-line footer ("-- <operator> implements HAP …"). */
const HAP_LINE_RE = /^-- [^\n]*Human Agency Protocol[^\n]*$/;
/** A footer line is one short line; anything longer is not the gateway's. */
const MAX_FOOTER_LINE = 4096;

function isSpace(c: string): boolean {
  return c === ' ' || c === '\t' || c === '\n' || c === '\r';
}

/** End of `value` with trailing spaces, tabs and newlines walked back. */
function endWithoutTrailingSpace(value: string, end = value.length): number {
  while (end > 0 && isSpace(value[end - 1])) end--;
  return end;
}

/** End of `value` with trailing newlines walked back (the blank lines before a footer). */
function endWithoutTrailingNewlines(value: string, end: number): number {
  while (end > 0 && value[end - 1] === '\n') end--;
  return end;
}

/** The last line of value[0..end): its start index and text, or null when too long to be a footer. */
function lastLine(value: string, end: number): { start: number; text: string } | null {
  const start = value.lastIndexOf('\n', end - 1) + 1;
  if (end - start > MAX_FOOTER_LINE) return null;
  return { start, text: value.slice(start, end) };
}

/**
 * Where the gateway's own trailing footer starts in `value` (LF line breaks)
 * and the ticket id it names — or null when the text does not end with one.
 */
function findOwnTrailingFooter(value: string): { start: number; ticketId: string } | null {
  let end = endWithoutTrailingSpace(value);
  if (end === 0) return null;
  let line = lastLine(value, end);
  if (!line) return null;
  if (HAP_LINE_RE.test(line.text)) {
    end = endWithoutTrailingNewlines(value, line.start);
    if (end === 0 || end === line.start) return null;
    line = lastLine(value, end);
    if (!line) return null;
  }
  const m = FOOTER_LINE_RE.exec(line.text);
  return m ? { start: line.start, ticketId: m[1] } : null;
}

/**
 * `text` without the gateway's trailing footer and the blank lines before it.
 * With `ticketId`, a footer is removed only when it names that ticket; any
 * other text is returned as is. CRLF is read as LF first (mail clients deliver
 * either).
 */
export function stripTicketFooter(text: string, ticketId?: string): string {
  const lf = text.replace(/\r\n?/g, '\n');
  const found = findOwnTrailingFooter(lf);
  if (!found) return lf;
  if (ticketId !== undefined && found.ticketId !== ticketId) return lf;
  return lf.slice(0, endWithoutTrailingNewlines(lf, found.start));
}

// Mirrors hap-core `canonicalizeText`. Keep in sync.
export function canonicalizeText(input: string): string {
  const nfc = input.normalize('NFC');
  const lf = nfc.replace(/\r\n?/g, '\n');
  const lines = lf.split('\n').map((line) => line.replace(/[ \t]+$/, ''));
  return lines.join('\n').replace(/\n+$/, '');
}

/**
 * What this page hashes for pasted text: the gateway's one trailing footer
 * naming this ticket removed (above), then hap-core's canonical text.
 */
export function textForHash(pasted: string, ticketId?: string): string {
  return canonicalizeText(stripTicketFooter(pasted, ticketId));
}

// Mirrors hap-core `canonicalize` (RFC 8785 JCS). Keep in sync.
export function canonicalize(value: unknown): string {
  if (value === null || typeof value !== 'object') return JSON.stringify(value);
  if (Array.isArray(value)) {
    return '[' + value.map((el) => canonicalize(el)).join(',') + ']';
  }
  const obj = value as Record<string, unknown>;
  const parts: string[] = [];
  for (const key of Object.keys(obj).sort()) {
    if (obj[key] === undefined) continue;
    parts.push(JSON.stringify(key) + ':' + canonicalize(obj[key]));
  }
  return '{' + parts.join(',') + '}';
}

/** Mirrors hap-core `canonicalizeValue`: empty is absent, strings canonicalized. */
export function buildBoundObject(
  fields: string[],
  values: Record<string, string>,
  lists: Record<string, boolean>,
  ticketId?: string,
): Record<string, unknown> {
  const bound: Record<string, unknown> = {};
  for (const field of fields) {
    // Only the gateway's one trailing footer naming this ticket (above).
    const raw = stripTicketFooter(values[field] ?? '', ticketId);
    if (lists[field]) {
      const items = raw
        .split(',')
        .map((s) => canonicalizeText(s.trim()))
        .filter((s) => s !== '');
      if (items.length > 0) bound[field] = items;
    } else {
      const text = canonicalizeText(raw);
      if (text !== '') bound[field] = text;
    }
  }
  return bound;
}
