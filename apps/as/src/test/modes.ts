/**
 * The two configurations the twin tests compare, by the settings' own names (lib/settings.ts).
 *
 * SUVEREN_AI_SETTINGS is the list suveren.ai's production sets (the README and the pull request name it), minus the
 * profile source: tests read profiles from the bundled copy, never from GitHub. Applying it must give exactly what
 * the server gave before the settings existed; config.test.ts compares it with the deprecated alias.
 */
export const SUVEREN_AI_SETTINGS: Record<string, string> = {
  SUVEREN_EDITION: '',
  SUVEREN_MULTI_COMPANY: 'on',
  SUVEREN_PRODUCT_SITE: 'on',
  SUVEREN_SEARCH_INDEXING: 'on',
  SUVEREN_ISSUER_NAME: 'suveren.ai',
  SUVEREN_AS_VERIFIER: 'did:web:suveren.ai',
  NEXT_PUBLIC_SITE_URL: 'https://www.suveren.ai',
  SUVEREN_PUBLIC_URL: '',
  SUVEREN_TRUSTED_PROXY: 'vercel',
  SUVEREN_VAPID_SUBJECT: 'https://suveren.ai',
  BREVO_SENDER_EMAIL: 'noreply@suveren.ai',
  BREVO_SENDER_NAME: 'Suveren',
};

/** A company's server: nothing but what the start check asks for (one company, not the product site). */
export function companySettings(publicUrl: string, issuer: string): Record<string, string> {
  return {
    SUVEREN_EDITION: '',
    SUVEREN_MULTI_COMPANY: '',
    SUVEREN_PRODUCT_SITE: '',
    SUVEREN_SEARCH_INDEXING: '',
    SUVEREN_AS_VERIFIER: '',
    NEXT_PUBLIC_SITE_URL: '',
    SUVEREN_PUBLIC_URL: publicUrl,
    SUVEREN_ISSUER_NAME: issuer,
    SUVEREN_TRUSTED_PROXY: 'none',
  };
}
