import nodemailer from 'nodemailer';
import type { EmailProvider, SendEmailParams } from './types';
import { assertSafeOutgoing } from './outgoing';

/**
 * SMTP provider — self-hosted §8. Works with Microsoft 365/Exchange, Google
 * Workspace relay, Amazon SES, SendGrid, Postfix, and basically every company
 * mail system, via one connection-string adapter instead of a provider API.
 *
 * `SMTP_URL` is a standard nodemailer connection URL, e.g.
 * `smtps://user:pass@smtp.example.com:465` or `smtp://user:pass@host:587`.
 */
export class SmtpProvider implements EmailProvider {
  private fromEmail: string;
  private fromName: string;

  constructor() {
    const url = process.env.SMTP_URL;
    if (!url) {
      throw new Error('[AS] EMAIL_TRANSPORT=smtp requires SMTP_URL (smtp(s)://user:pass@host:port)');
    }
    const from = process.env.EMAIL_FROM;
    if (!from) {
      throw new Error('[AS] EMAIL_TRANSPORT=smtp requires EMAIL_FROM');
    }
    const match = from.match(/^(.*)<(.+)>$/);
    if (match) {
      // `"Acme, Inc" <noreply@acme.example>` is the usual way to write a name with a comma: drop the quotes,
      // nodemailer quotes the name itself.
      const name = match[1].trim();
      this.fromName = /^".*"$/.test(name) ? name.slice(1, -1).replace(/\\(.)/g, '$1') : name;
      this.fromEmail = match[2].trim();
    } else {
      this.fromName = 'Suveren';
      this.fromEmail = from.trim();
    }
    this.url = url;
  }

  private url: string;

  async send(params: SendEmailParams): Promise<{ messageId: string }> {
    assertSafeOutgoing(params);
    const transport = nodemailer.createTransport(this.url);
    const info = await transport.sendMail({
      // Structured addresses, never a header string built here: nodemailer encodes the name, so a quote or
      // comma in it stays part of the name and cannot add a recipient.
      from: { name: this.fromName, address: this.fromEmail },
      // Object form also without a name: a bare string would go through nodemailer's address parser, which
      // rewrites inputs like "grp:a@b.c" or "(c)a@b.c" into another mailbox than the one we checked.
      to: { name: params.to.name ?? '', address: params.to.email },
      subject: params.subject,
      html: params.htmlContent,
      text: params.textContent,
    });
    return { messageId: info.messageId ?? `smtp-${Date.now()}` };
  }
}
