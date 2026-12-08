/**
 * Emails about changes to an account's device list (plan 20.17, 6.2, DEC-33). Sent after the change committed,
 * never inside the transaction, and never able to undo or block it: a failed send is logged, not thrown.
 *
 * - Only with the device-keys switch on (every path that calls this is behind it already; checked again here).
 * - Rate-limited per account (MAX_PER_HOUR, in this process): a burst of changes cannot flood a mailbox. The
 *   limit is per process, so on several serverless instances it is a per-instance cap, which is enough for a
 *   guard against floods; the events themselves are rare.
 * - No secret, code or acting link in any mail (texts in device-event-mail-texts.ts, all DRAFT).
 */
import { sql } from 'kysely';
import { getDb } from '../db';
import { getEmailProvider } from '../email';
import type { EmailRecipient } from '../email/types';
import { deviceKeysEnabled } from './flag';
import { DEVICE_EVENT_MAIL as M } from './device-event-mail-texts';

export type DeviceEvent =
  | { type: 'added'; label: string; kind: string; at: number }
  | { type: 'removed'; label: string; kind: string; at: number }
  | { type: 'recovery-replaced'; at: number }
  | { type: 'reset'; at: number; newDevice: string | null }
  | { type: 'touch-id-on'; label: string; at: number }
  | { type: 'new-identity-requested'; at: number; effectiveAt: number }
  | { type: 'new-identity-applied'; at: number };

export const MAX_PER_HOUR = 20;

interface Mail { subject: string; text: string }
type Sender = (to: EmailRecipient, mail: Mail) => Promise<void>;

const defaultSender: Sender = async (to, mail) => {
  const html = mail.text.split('\n\n').map((p) => `<p>${escapeHtml(p)}</p>`).join('');
  await getEmailProvider().send({
    to,
    subject: mail.subject,
    htmlContent: `<div style="font-family: -apple-system, BlinkMacSystemFont, sans-serif; max-width: 480px; margin: 0 auto; padding: 2rem;">${html}</div>`,
    textContent: mail.text,
  });
};
let sender: Sender = defaultSender;
/** Tests replace the sender to observe the mails; null restores the real one. */
export function setDeviceEventMailSenderForTests(next: Sender | null): void { sender = next ?? defaultSender; }

const sent = new Map<string, number[]>();
/** Tests reset the per-account limit between cases. */
export function resetDeviceEventMailLimitForTests(): void { sent.clear(); }

function escapeHtml(s: string): string {
  return s.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;');
}

/** "20 Nov 2026, 16:52 UTC": a date nobody misreads, independent of the server's locale. */
export function formatWhen(epochSec: number): string {
  const d = new Date(epochSec * 1000);
  const months = ['Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun', 'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec'];
  const p = (n: number) => String(n).padStart(2, '0');
  return `${d.getUTCDate()} ${months[d.getUTCMonth()]} ${d.getUTCFullYear()}, ${p(d.getUTCHours())}:${p(d.getUTCMinutes())} UTC`;
}

const kindWord = (k: string) => M.kind[k] ?? 'device';

/** The mail for one event: subject and plain text. Pure, so the words are testable on their own. */
export function deviceEventMail(e: DeviceEvent): Mail {
  const when = formatWhen(e.at);
  let subject: string; let lead: string; let notYou: string;
  switch (e.type) {
    case 'added': ({ subject } = M.added); lead = M.added.lead(e.label, kindWord(e.kind), when); notYou = M.added.notYou; break;
    case 'removed': ({ subject } = M.removed); lead = M.removed.lead(e.label, kindWord(e.kind), when); notYou = M.removed.notYou; break;
    case 'recovery-replaced': ({ subject } = M.recoveryReplaced); lead = M.recoveryReplaced.lead(when); notYou = M.recoveryReplaced.notYou; break;
    case 'reset': ({ subject } = M.reset); lead = M.reset.lead(when, e.newDevice); notYou = M.reset.notYou; break;
    case 'touch-id-on': ({ subject } = M.touchIdOn); lead = M.touchIdOn.lead(e.label, when); notYou = M.touchIdOn.notYou; break;
    case 'new-identity-requested': ({ subject } = M.newIdentityRequested); lead = M.newIdentityRequested.lead(when, formatWhen(e.effectiveAt)); notYou = M.newIdentityRequested.notYou; break;
    case 'new-identity-applied': ({ subject } = M.newIdentityApplied); lead = M.newIdentityApplied.lead(when); notYou = M.newIdentityApplied.notYou; break;
  }
  return { subject, text: `${lead}\n\n${notYou}\n\n${M.footer}` };
}

/**
 * Send the mail for `event` to the account's own address. Returns true when a mail went out. Never throws:
 * the change it reports is already stored.
 */
export async function sendDeviceEventMail(userId: string, event: DeviceEvent): Promise<boolean> {
  if (!deviceKeysEnabled()) return false;
  try {
    const now = Date.now();
    const recent = (sent.get(userId) ?? []).filter((t) => now - t < 3_600_000);
    if (recent.length >= MAX_PER_HOUR) {
      console.warn('[device-keys] device-event mail held back by the hourly limit', userId, event.type);
      sent.set(userId, recent);
      return false;
    }
    const { rows } = await sql<{ email: string; name: string | null }>`select email, name from users where id = ${userId}`.execute(getDb());
    const to = rows[0];
    if (!to?.email) return false;
    await sender({ email: to.email, ...(to.name ? { name: to.name } : {}) }, deviceEventMail(event));
    recent.push(now);
    sent.set(userId, recent);
    return true;
  } catch (err) {
    console.error('[device-keys] device-event mail failed', userId, event.type, err);
    return false;
  }
}
