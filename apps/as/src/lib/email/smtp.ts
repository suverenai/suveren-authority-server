import nodemailer from 'nodemailer';
import type { EmailProvider, SendEmailParams } from './types';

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
      this.fromName = match[1].trim();
      this.fromEmail = match[2].trim();
    } else {
      this.fromName = 'Suveren';
      this.fromEmail = from.trim();
    }
    this.url = url;
  }

  private url: string;

  async send(params: SendEmailParams): Promise<{ messageId: string }> {
    const transport = nodemailer.createTransport(this.url);
    const info = await transport.sendMail({
      from: `"${this.fromName}" <${this.fromEmail}>`,
      to: params.to.name ? `"${params.to.name}" <${params.to.email}>` : params.to.email,
      subject: params.subject,
      html: params.htmlContent,
      text: params.textContent,
    });
    return { messageId: info.messageId ?? `smtp-${Date.now()}` };
  }
}
