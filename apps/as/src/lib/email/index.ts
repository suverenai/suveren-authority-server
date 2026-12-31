import type { EmailProvider, EmailRecipient } from './types';
import { BrevoProvider } from './brevo';
import { SmtpProvider } from './smtp';
import { SITE_URL } from '@/shared/config';
import { parseAppOrigin } from '../device-keys/app-origin';
import { escapeHtml } from '../escape-html';
import { assertSafeOutgoing } from './outgoing';

class ConsoleProvider implements EmailProvider {
  async send(params: { to: EmailRecipient; subject: string; htmlContent: string; textContent?: string }) {
    assertSafeOutgoing(params);
    console.log(`[Email] To: ${params.to.email} | Subject: ${params.subject}`);
    console.log(`[Email] ${params.textContent ?? params.htmlContent.replace(/<[^>]+>/g, '')}`);
    return { messageId: `console-${Date.now()}` };
  }
}

/**
 * `EMAIL_TRANSPORT=none` — offline installs (self-hosted-as.md §7/§8). Never
 * throws: login must keep working without email, via the admin UI's login
 * link (see `emailDeliversToRecipient` + the send-login route).
 */
class NoneProvider implements EmailProvider {
  async send(params: { to: EmailRecipient; subject: string }) {
    console.log(`[Email] transport=none — not sent (to: ${JSON.stringify(params.to.email)}, subject: ${JSON.stringify(params.subject)})`);
    return { messageId: `none-${Date.now()}` };
  }
}

export type EmailTransportName = 'smtp' | 'brevo' | 'none' | 'console';

/**
 * The configured transport name, resolving the same default chain
 * `getEmailProvider()` uses. Exported so `validateConfig()` can check
 * SMTP_URL/EMAIL_FROM are present before first use, without constructing a
 * provider (which is lazy + memoized) itself.
 */
export function getEmailTransportName(): EmailTransportName {
  const explicit = process.env.EMAIL_TRANSPORT;
  if (explicit === 'smtp' || explicit === 'brevo' || explicit === 'none') return explicit;
  // Default keeps today's behaviour: Brevo if configured, else console.
  return process.env.BREVO_API_KEY ? 'brevo' : 'console';
}

/**
 * True only for transports that actually deliver to the recipient's inbox.
 * `console`/`none` don't — so any flow whose only channel is email must give
 * the operator another way to get the same link/key (the admin UI), not just
 * silently "succeed" into a mailbox nobody reads.
 */
export function emailDeliversToRecipient(): boolean {
  const t = getEmailTransportName();
  return t === 'brevo' || t === 'smtp';
}

let provider: EmailProvider | null = null;

export function getEmailProvider(): EmailProvider {
  if (!provider) {
    switch (getEmailTransportName()) {
      case 'smtp':
        provider = new SmtpProvider();
        break;
      case 'brevo':
        provider = new BrevoProvider();
        break;
      case 'none':
        provider = new NoneProvider();
        break;
      default:
        provider = new ConsoleProvider();
    }
  }
  return provider;
}

// Links in emails must point at the host the app is served from. SITE_URL is
// the canonical origin (NEXT_PUBLIC_SITE_URL, else the preview host, else
// https://www.suveren.ai). SP_BASE_URL used to carry this and had drifted to the
// protocol domain in production, sending verification links to a 404 — it is
// no longer read.
//
// The Authority Server's own dashboard address (SUVEREN_DASHBOARD_ORIGIN) wins
// when it is set and valid: the pages these links open (/connect, welcome,
// verify) are served there, so a local or test server must not send people to
// production. Without it, SITE_URL as before.
const BASE_URL = () => parseAppOrigin(process.env.SUVEREN_DASHBOARD_ORIGIN)?.origin ?? SITE_URL;

/**
 * Exported so the send-login route can put the same URL in its response for
 * an operator to copy, without duplicating the path it sends by email.
 */
export function buildWelcomeUrl(loginToken: string): string {
  return `${BASE_URL()}/api/auth/welcome?token=${loginToken}`;
}

/** What an admin sees when a send fails (the reason goes to the server log only). Wording approved 2026-12-10. */
export const SEND_LOGIN_MAIL_FAILED = 'The login email could not be sent. Check the email settings and try again.';
export const WELCOME_MAIL_FAILED = 'The account was created. The welcome email could not be sent. Use Send Login on the Users page to try again.';

export async function sendVerificationEmail(to: EmailRecipient, token: string) {
  const verifyUrl = `${BASE_URL()}/api/auth/verify-email?token=${token}`;
  return getEmailProvider().send({
    to,
    subject: 'Verify your email — Suveren',
    htmlContent: `
      <div style="font-family: -apple-system, BlinkMacSystemFont, sans-serif; max-width: 480px; margin: 0 auto; padding: 2rem;">
        <h2 style="font-size: 1.25rem; margin-bottom: 1rem;">Verify your email</h2>
        <p style="color: #555; line-height: 1.6; margin-bottom: 1.5rem;">
          Click the button below to confirm your email. We get in touch afterwards.
        </p>
        <a href="${escapeHtml(verifyUrl)}" style="display: inline-block; background: #6366f1; color: #fff; text-decoration: none; padding: 0.75rem 1.5rem; border-radius: 6px; font-weight: 600;">
          Verify Email
        </a>
        <p style="color: #999; font-size: 0.8rem; margin-top: 2rem; line-height: 1.5;">
          This link expires in 24 hours. If you didn't request this, you can ignore this email.
        </p>
      </div>
    `,
    textContent: `Verify your email: ${verifyUrl}\n\nThis link expires in 24 hours.`,
  });
}

export async function sendWelcomeEmail(to: EmailRecipient, loginToken: string) {
  const welcomeUrl = buildWelcomeUrl(loginToken);
  return getEmailProvider().send({
    to,
    subject: 'Welcome to Suveren — your account is ready',
    htmlContent: `
      <div style="font-family: -apple-system, BlinkMacSystemFont, sans-serif; max-width: 480px; margin: 0 auto; padding: 2rem;">
        <h2 style="font-size: 1.25rem; margin-bottom: 1rem;">Your account is ready</h2>
        <p style="color: #555; line-height: 1.6; margin-bottom: 1.5rem;">
          Hi${to.name ? ` ${escapeHtml(to.name)}` : ''}, your Suveren account has been approved. Click below to sign in and get started.
        </p>
        <a href="${escapeHtml(welcomeUrl)}" style="display: inline-block; background: #6366f1; color: #fff; text-decoration: none; padding: 0.75rem 1.5rem; border-radius: 6px; font-weight: 600;">
          Get Started
        </a>
        <p style="color: #999; font-size: 0.8rem; margin-top: 2rem; line-height: 1.5;">
          This link is single-use and expires in 7 days.
        </p>
      </div>
    `,
    textContent: `Your Suveren account is ready. Get started: ${welcomeUrl}\n\nThis link is single-use and expires in 7 days.`,
  });
}

/**
 * The Connect sign-in email. The wording is a draft
 * (CONNECT_MAIL, awaiting wording review). The link carries a one-time token in the fragment (never sent to the server, so never in a log or a Referer) and no Connect data.
 */
export const CONNECT_SIGNIN_PAGE_PATH = '/connect/signin';

export function buildConnectSigninUrl(linkToken: string): string {
  return `${BASE_URL()}${CONNECT_SIGNIN_PAGE_PATH}#t=${encodeURIComponent(linkToken)}`;
}

export const CONNECT_MAIL = {
  subject: 'Suveren - your link to connect a computer',
  intro: 'Someone asked to connect a computer to Suveren with this email address. If that was you, use the button.',
  button: 'Sign in to connect',
  codeIntro: 'Or type this 6-digit code on the computer where you started:',
  expiry: 'The link works for 10 minutes, in the browser where you started.',
  ignore: 'If you did not ask for this, ignore this email; nothing changes.',
} as const;

/** Nothing the requester typed is in this mail except the address it goes to (it is the recipient, not in the text). */
export async function sendConnectSigninEmail(to: EmailRecipient, linkToken: string, code: string) {
  const url = buildConnectSigninUrl(linkToken);
  const m = CONNECT_MAIL;
  return getEmailProvider().send({
    to,
    subject: m.subject,
    htmlContent: `
      <div style="font-family: -apple-system, BlinkMacSystemFont, sans-serif; max-width: 480px; margin: 0 auto; padding: 2rem;">
        <p>${m.intro}</p>
        <p><a href="${escapeHtml(url)}" style="display: inline-block; background: #111; color: #fff; text-decoration: none; padding: 0.75rem 1.5rem; border-radius: 6px; font-weight: 600;">${m.button}</a></p>
        <p>${m.codeIntro}</p>
        <p style="font-size: 1.5rem; letter-spacing: 0.2em;">${escapeHtml(code)}</p>
        <p>${m.expiry}</p>
        <p>${m.ignore}</p>
      </div>
    `,
    textContent: `${m.intro}\n\n${m.button}: ${url}\n\n${m.codeIntro} ${code}\n\n${m.expiry}\n\n${m.ignore}`,
  });
}
