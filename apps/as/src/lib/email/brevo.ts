import type { EmailProvider, SendEmailParams } from './types';

export class BrevoProvider implements EmailProvider {
  private apiKey: string;
  private senderEmail: string;
  private senderName: string;

  constructor() {
    this.apiKey = process.env.BREVO_API_KEY ?? '';
    this.senderEmail = process.env.BREVO_SENDER_EMAIL ?? 'noreply@suveren.ai';
    this.senderName = process.env.BREVO_SENDER_NAME ?? 'Suveren';
  }

  async send(params: SendEmailParams): Promise<{ messageId: string }> {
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
