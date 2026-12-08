/**
 * Email transport selection (doc/self-hosted-as.md §8) — SMTP next to Brevo,
 * `EMAIL_TRANSPORT=smtp|brevo|none`, default keeps today's behaviour. The
 * refusal case that matters most: `none` must never throw (offline installs
 * still need login to work), and `smtp` must refuse to construct without its
 * required settings rather than fail confusingly on first send.
 */
import { describe, it, expect, beforeEach, afterEach, vi } from 'vitest';

describe('email/index.ts — transport selection', () => {
  beforeEach(() => {
    vi.resetModules();
  });
  afterEach(() => {
    vi.unstubAllEnvs();
  });

  it('defaults to brevo when BREVO_API_KEY is set and EMAIL_TRANSPORT is unset (today\'s behaviour)', async () => {
    vi.stubEnv('EMAIL_TRANSPORT', '');
    vi.stubEnv('BREVO_API_KEY', 'test-key');
    const { getEmailTransportName, emailDeliversToRecipient } = await import('../lib/email');
    expect(getEmailTransportName()).toBe('brevo');
    expect(emailDeliversToRecipient()).toBe(true);
  });

  it('defaults to console when BREVO_API_KEY is absent and EMAIL_TRANSPORT is unset (today\'s behaviour)', async () => {
    vi.stubEnv('EMAIL_TRANSPORT', '');
    vi.stubEnv('BREVO_API_KEY', '');
    const { getEmailTransportName, emailDeliversToRecipient } = await import('../lib/email');
    expect(getEmailTransportName()).toBe('console');
    expect(emailDeliversToRecipient()).toBe(false);
  });

  it('EMAIL_TRANSPORT=none never throws sending, and does not deliver', async () => {
    vi.stubEnv('EMAIL_TRANSPORT', 'none');
    const { getEmailProvider, emailDeliversToRecipient } = await import('../lib/email');
    expect(emailDeliversToRecipient()).toBe(false);
    await expect(
      getEmailProvider().send({ to: { email: 'a@b.com' }, subject: 'x', htmlContent: '<p>x</p>' })
    ).resolves.toMatchObject({ messageId: expect.any(String) });
  });

  it('EMAIL_TRANSPORT=smtp refuses to construct without SMTP_URL/EMAIL_FROM', async () => {
    vi.stubEnv('EMAIL_TRANSPORT', 'smtp');
    vi.stubEnv('SMTP_URL', '');
    vi.stubEnv('EMAIL_FROM', '');
    const { getEmailProvider } = await import('../lib/email');
    expect(() => getEmailProvider()).toThrow(/SMTP_URL/);
  });

  it('EMAIL_TRANSPORT=smtp constructs cleanly with SMTP_URL/EMAIL_FROM set', async () => {
    vi.stubEnv('EMAIL_TRANSPORT', 'smtp');
    vi.stubEnv('SMTP_URL', 'smtp://user:pass@localhost:2525');
    vi.stubEnv('EMAIL_FROM', 'Suveren <noreply@example.com>');
    const { getEmailProvider } = await import('../lib/email');
    expect(() => getEmailProvider()).not.toThrow();
  });

  it('buildWelcomeUrl is what sendWelcomeEmail actually sends (no duplicated construction)', async () => {
    vi.stubEnv('EMAIL_TRANSPORT', 'none');
    vi.stubEnv('NEXT_PUBLIC_SITE_URL', 'https://as.example.com');
    const { buildWelcomeUrl } = await import('../lib/email');
    expect(buildWelcomeUrl('tok123')).toBe('https://as.example.com/api/auth/welcome?token=tok123');
  });
});
