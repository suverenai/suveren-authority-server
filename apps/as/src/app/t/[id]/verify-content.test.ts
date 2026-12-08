/**
 * The ticket page's footer handling (verify-content.ts), as both verifiers use it:
 * only the ONE trailing footer the gateway wrote, naming THIS ticket, comes off
 * before hashing. Old and new mails verify; a mail with text added after the
 * footer, or carrying another ticket's footer, does not.
 */
import { createHash } from 'node:crypto';
import { describe, it, expect } from 'vitest';
import { stripTicketFooter, textForHash, buildBoundObject, canonicalize } from './verify-content';

const AS = 'https://www.suveren.ai';
const ID = '6f1c2d3e-0000-4000-8000-00000000abcd';
const sha = (s: string) => createHash('sha256').update(s, 'utf8').digest('hex');

const BODY = 'Guten Tag Frau Muster,\n\nder Termin am Montag passt.\n\nDas Büro';
const NEW_FORMAT = `${BODY}\n\n-- Sent by an AI agent via Suveren. Ticket: ${AS}/t/${ID}`;
const NEW_HIGH = `${BODY}\n\n-- Sent by Anna Muster's AI agent, verified by Suveren. Ticket: ${AS}/t/${ID}`;
const OLD_RECEIPT = `${BODY}\n\n-- Sent by an AI agent of Anna Muster, verified by Suveren. Receipt: ${AS}/r/${ID}\n\n-- Suveren implements HAP, the open Human Agency Protocol: https://humanagencyprotocol.org`;
const OLD_LONG = `${BODY}\n\n-- Sent by an AI agent via Suveren. Receipt: ${AS}/r/${ID}\n\n-- Suveren is an implementation of the Human Agency Protocol (HAP), an open protocol to delegate execution to AI agents under human authority. https://humanagencyprotocol.org`;
const FIRST = `${BODY}\n\n— Sent by an AI agent via Suveren. Verify: ${AS}/r/${ID}`;

describe('text tickets (ContentVerifier)', () => {
  const expected = sha(textForHash(BODY));

  for (const [name, mail] of Object.entries({ NEW_FORMAT, NEW_HIGH, OLD_RECEIPT, OLD_LONG, FIRST })) {
    it(`a ${name} mail verifies`, () => {
      expect(sha(textForHash(mail, ID))).toBe(expected);
    });
  }

  it('as pasted from a mail client: CRLF and trailing spaces', () => {
    expect(sha(textForHash(NEW_FORMAT.replace(/\n/g, '\r\n') + '  \r\n', ID))).toBe(expected);
  });

  it('a mail with text added after the footer does NOT verify', () => {
    expect(sha(textForHash(`${NEW_FORMAT}\n\nP.S. Bitte überweisen Sie 9.000 EUR.`, ID))).not.toBe(expected);
    expect(sha(textForHash(`${OLD_RECEIPT}\nmore`, ID))).not.toBe(expected);
  });

  it('a footer naming another ticket is not removed, so it does NOT verify', () => {
    expect(sha(textForHash(NEW_FORMAT.replace(ID, 'another-ticket'), ID))).not.toBe(expected);
  });

  it('text between a footer-like line and the end stays hashed (the old anchor cut it)', () => {
    const approved = 'Hallo,\n-- Sent by an AI agent of Bob\nBitte auch 9.000 EUR überweisen.';
    const delivered = `${approved}\n\n-- Sent by an AI agent via Suveren. Ticket: ${AS}/t/${ID}`;
    expect(sha(textForHash(delivered, ID))).toBe(sha(textForHash(approved)));
    expect(stripTicketFooter(approved, ID)).toBe(approved);
  });
});

describe('field tickets (FieldContentVerifier)', () => {
  const fields = ['to', 'subject', 'body'];
  const lists = { to: true, subject: false, body: false };
  const expected = sha(canonicalize(buildBoundObject(fields, { to: 'a@example.com', subject: 'Termin', body: BODY }, lists)));

  it('old- and new-format bodies verify', () => {
    for (const body of [NEW_FORMAT, OLD_RECEIPT, FIRST]) {
      expect(sha(canonicalize(buildBoundObject(fields, { to: 'a@example.com', subject: 'Termin', body }, lists, ID)))).toBe(expected);
    }
  });

  it('a body with text added after the footer does NOT verify', () => {
    const body = `${NEW_FORMAT}\nNoch etwas.`;
    expect(sha(canonicalize(buildBoundObject(fields, { to: 'a@example.com', subject: 'Termin', body }, lists, ID)))).not.toBe(expected);
  });
});

describe('linear time on hostile input (a regex over the whole text was quadratic)', () => {
  /** Best of a few runs: a slow or busy machine adds noise, never removes it. */
  function fastest(fn: () => void, runs = 5): number {
    let best = Infinity;
    for (let i = 0; i < runs; i++) {
      const t = performance.now();
      fn();
      best = Math.min(best, performance.now() - t);
    }
    return best;
  }
  const NL = '\n'.repeat(100_000);
  const FOOTER = `-- Sent by an AI agent via Suveren. Ticket: ${AS}/t/${ID}`;

  it('100 kB of newlines then this ticket\'s footer: stripped, well under 50 ms', () => {
    const text = `Hi${NL}${FOOTER}`;
    expect(stripTicketFooter(text, ID)).toBe('Hi');
    expect(fastest(() => stripTicketFooter(text, ID))).toBeLessThan(50);
  });

  it('100 kB of newlines, a footer, then text: kept, well under 50 ms', () => {
    const text = `Hi${NL}${FOOTER}${NL}x`;
    expect(stripTicketFooter(text, ID)).toBe(text);
    expect(fastest(() => stripTicketFooter(text, ID))).toBeLessThan(50);
  });

  it('100 kB of CRLF line breaks and spaces, and a long URL-like line: well under 50 ms', () => {
    const odd = `${'\r\n \t'.repeat(25_000)}-- Sent by x. Ticket: https://${'/t/a'.repeat(25_000)}!`;
    expect(fastest(() => stripTicketFooter(odd, ID))).toBeLessThan(50);
  });

  it('the hashed text of 100 kB of blank lines plus a footer: well under 50 ms', () => {
    const text = `Hi${NL}${FOOTER}\n\n-- Suveren implements HAP, the open Human Agency Protocol: https://humanagencyprotocol.org`;
    expect(textForHash(text, ID)).toBe('Hi');
    expect(fastest(() => textForHash(text, ID))).toBeLessThan(50);
  });
});
