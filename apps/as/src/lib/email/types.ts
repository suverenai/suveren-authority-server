export interface EmailRecipient {
  email: string;
  name?: string;
}

export interface SendEmailParams {
  to: EmailRecipient;
  subject: string;
  htmlContent: string;
  textContent?: string;
}

export interface EmailProvider {
  send(params: SendEmailParams): Promise<{ messageId: string }>;
}
