/**
 * The server settings that decide how this Authority Server behaves, read from the environment on every call.
 *
 * No imports: the middleware (Edge runtime) reads these too. lib/config.ts turns them into the constants the routes
 * use and checks them at start (validateConfig).
 *
 * With nothing set, the server is ONE company's server. Every behaviour has its own setting:
 *
 *   SUVEREN_MULTI_COMPANY    on | off (off)        several companies on one server: public sign-up (invite code or
 *                                                  waitlist), a Personal workspace per account, people make and
 *                                                  join their own teams. off: every account is in the company's
 *                                                  team; administrators add people.
 *   SUVEREN_PROFILE_SOURCE   bundled | remote      profiles from the copy inside the image, or read live from the
 *                            (bundled)             GitHub repositories in HAP_PROFILE_SOURCES (required for remote).
 *   SUVEREN_ISSUER_NAME      (required)            the name tickets are signed as.
 *   SUVEREN_PUBLIC_URL       (required, see below) this server's address, read at start; redirects and the browser
 *                                                  origins the API answers follow it. A Vercel deployment may give
 *                                                  the address at build time instead (NEXT_PUBLIC_SITE_URL; a
 *                                                  preview uses its own preview address).
 *   SUVEREN_TRUSTED_PROXY    none | 1..999 | vercel which caller address the rate limits count (required).
 *   SUVEREN_SEARCH_INDEXING  on | off (off)        off: every answer carries `X-Robots-Tag: noindex`.
 *   SUVEREN_PRODUCT_SITE     on | off (off)        on: this server is Suveren's own product site (suveren.ai): the
 *                                                  sales title and description, the legal links, "Secured by
 *                                                  Suveren", and the texts that name suveren.ai. off: the pages name
 *                                                  the company (SUVEREN_ISSUER_NAME) and carry no sales copy.
 *
 * SUVEREN_EDITION (deprecated, still accepted): `self-hosted` = the defaults above; `master` = several companies plus
 * the values suveren.ai ran with before these settings existed (HOSTED_DEFAULTS). A setting given by its own name
 * always wins over the alias.
 */

export type OnOff = 'on' | 'off';

/** The deprecated alias, or null when it is unset (an empty value counts as unset). */
export function editionAlias(): 'master' | 'self-hosted' | null {
  const v = process.env.SUVEREN_EDITION;
  return v === 'master' || v === 'self-hosted' ? v : null;
}

/**
 * The values `SUVEREN_EDITION=master` stands for: what suveren.ai ran with before each became its own setting.
 * Read ONLY through the deprecated alias; a server that sets the settings by name never reads this.
 */
export const HOSTED_DEFAULTS = {
  multiCompany: true,
  issuerName: 'suveren.ai',
  verifierDid: 'did:web:suveren.ai',
  siteUrl: 'https://www.suveren.ai',
  profileSource: 'remote' as const,
  profileSources: [{ name: 'core', url: 'https://github.com/humanagencyprotocol/hap-profiles' }],
  searchIndexing: true,
  productSite: true,
  trustedProxy: 'vercel' as const,
  vapidSubject: 'https://suveren.ai',
  brevoSenderEmail: 'noreply@suveren.ai',
  brevoSenderName: 'Suveren',
} as const;

/** True when the deprecated alias asks for the hosted values. */
export function hostedAlias(): boolean {
  return editionAlias() === 'master';
}

/** `on`/`off` read from `name`; null when unset or empty. Any other value is refused at start (onOffProblem). */
function readOnOff(name: string): OnOff | null {
  const v = process.env[name];
  return v === 'on' || v === 'off' ? v : null;
}

/** The start-up message for a value that is neither `on` nor `off`; null when fine (unset counts as fine). */
export function onOffProblem(name: string): string | null {
  const v = process.env[name];
  if (v === undefined || v === '' || v === 'on' || v === 'off') return null;
  return `${name} must be "on" or "off" (got "${v}").`;
}

/** Several companies on one server (SUVEREN_MULTI_COMPANY=on, or the deprecated SUVEREN_EDITION=master). */
export function multiCompanyNow(): boolean {
  const v = readOnOff('SUVEREN_MULTI_COMPANY');
  if (v) return v === 'on';
  return hostedAlias();
}

/** Search engines may index this server (SUVEREN_SEARCH_INDEXING=on). Off by default: `X-Robots-Tag: noindex`. */
export function searchIndexingNow(): boolean {
  const v = readOnOff('SUVEREN_SEARCH_INDEXING');
  if (v) return v === 'on';
  return hostedAlias() && HOSTED_DEFAULTS.searchIndexing;
}

/** This server is Suveren's own product site (SUVEREN_PRODUCT_SITE=on). Off by default. */
export function productSiteNow(): boolean {
  const v = readOnOff('SUVEREN_PRODUCT_SITE');
  if (v) return v === 'on';
  return hostedAlias() && HOSTED_DEFAULTS.productSite;
}

/**
 * SUVEREN_TRUSTED_PROXY: which caller address the rate limits count.
 *   `none`    no reverse proxy in front: forwarded headers are never trusted (every caller shares one bucket).
 *   N >= 1    N reverse proxies you run sit in front: the Nth entry from the RIGHT of x-forwarded-for.
 *   `vercel`  the platform replaces x-forwarded-for with the caller's address itself: its first entry, else
 *             x-real-ip.
 * Returns null when missing or invalid (refused at start).
 */
export function trustedProxyNow(): number | 'vercel' | null {
  const v = (process.env.SUVEREN_TRUSTED_PROXY ?? '').trim();
  if (v === 'none') return 0;
  if (v === 'vercel') return 'vercel';
  if (/^[1-9][0-9]{0,2}$/.test(v)) return Number(v);
  if (v === '' && hostedAlias()) return HOSTED_DEFAULTS.trustedProxy;
  return null;
}

/** The origin of SUVEREN_PUBLIC_URL (read per call, never inlined at build); null when unset or not http(s). */
export function runtimePublicOrigin(): string | null {
  const raw = process.env.SUVEREN_PUBLIC_URL;
  if (!raw) return null;
  try {
    const u = new URL(raw);
    return u.protocol === 'https:' || u.protocol === 'http:' ? u.origin : null;
  } catch {
    return null;
  }
}

let deprecationLogged = false;

/** Logs the deprecated SUVEREN_EDITION once per process (validateConfig calls it at start). */
export function logEditionDeprecationOnce(): void {
  if (deprecationLogged) return;
  const alias = editionAlias();
  if (!alias) return;
  deprecationLogged = true;
  const instead = alias === 'master'
    ? 'SUVEREN_MULTI_COMPANY=on and the settings listed in the README (profile source, issuer name, indexing, ...)'
    : 'nothing (one company is the default)';
  console.warn(`[AS] SUVEREN_EDITION is deprecated and will be removed. Set ${instead} instead. A setting given by its own name wins over it.`);
}
