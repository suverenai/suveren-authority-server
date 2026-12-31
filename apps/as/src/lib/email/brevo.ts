import type { EmailProvider, SendEmailParams } from './types';
import { assertSafeOutgoing } from './outgoing';
import { brevoSenderEmail, brevoSenderName } from '../config';

export class BrevoProvider implements EmailProvider {
  private apiKey: string;
  private senderEmail: string;
  private senderName: string;

  constructor() {
    this.apiKey = process.env.BREVO_API_KEY ?? '';
    // No default sender: validateConfig refuses EMAIL_TRANSPORT=brevo without BREVO_SENDER_EMAIL.
    this.senderEmail = brevoSenderEmail();
    // Mail comes from the company (ISSUER_NAME, e.g. "Acme GmbH"; approved 2026-12-10) unless BREVO_SENDER_NAME
    // names the sender (suveren.ai: "Suveren").
    this.senderName = brevoSenderName();
  }

  async send(params: SendEmailParams): Promise<{ messageId: string }> {
    assertSafeOutgoing(params);
    const res = await fetch('https://api.brevo.com/v3/smtp/email', {
      method: 'POST',
      headers: {
        'api-key': this.apiKey,
        'Content-Type': 'application/json',
        Accept: 'application/json',
      },
      body: JSON.stringify({
        sender: { email: this.senderEmail, name: this.senderName },
        to: [{ email: params.to.email, name: params.to.name }],
        subject: params.subject,
        htmlContent: params.htmlContent,
        ...(params.textContent ? { textContent: params.textContent } : {}),
      }),
    });

    if (!res.ok) {
      const err = await res.text();
      throw new Error(`Brevo API error (${res.status}): ${err}`);
    }

    const data = (await res.json()) as { messageId: string };
    return { messageId: data.messageId };
  }
}
