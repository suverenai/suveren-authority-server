/**
 * Pure brand helpers — no `next/headers`, safe to import from client and
 * server components alike. The host-resolving `getBrand()` lives in
 * `./brand` (server-only). The rebrand is now complete: every host
 * resolves to "Suveren". The signature is kept for backward-compat
 * with existing call sites; consider inlining in a future cleanup.
 */

export function brandLabel(_host: string | null): string {
  return 'Suveren';
}

/**
 * Replace `{brand}` placeholder tokens in a string with the resolved
 * brand label. Historically used by homepage slide content
 * (`data/slideContent.ts`, deleted as an orphan — split-plan §3) to keep
 * copy host-agnostic; kept for backward-compat with existing call sites.
 */
export function withBrand(text: string, brand: string): string {
  return text.split('{brand}').join(brand);
}
