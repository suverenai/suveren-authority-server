/**
 * Profile version helpers — pure, no imports, safe in client and server
 * components alike.
 *
 * A profile id is `<repo>/<name>@<version>`. "The same profile" means the
 * same id up to the last `@` — so `deploy` in two different repos stays two
 * profiles.
 */

/** "github.com/…/deploy" from "github.com/…/deploy@0.10"; the id itself when unversioned. */
export function profileKeyOf(id: string): string {
  const at = id.lastIndexOf('@');
  return at >= 0 ? id.slice(0, at) : id;
}

/** "0.10" from "github.com/…/deploy@0.10"; '' when the id carries no version. */
export function versionOf(id: string): string {
  const at = id.lastIndexOf('@');
  return at >= 0 ? id.slice(at + 1) : '';
}

/** Numeric, segment-wise, newest first: 0.10 sorts before 0.9. */
export function compareVersionsDesc(a: string, b: string): number {
  const pa = a.split('.').map(Number);
  const pb = b.split('.').map(Number);
  for (let i = 0; i < Math.max(pa.length, pb.length); i++) {
    const d = (pb[i] ?? 0) - (pa[i] ?? 0);
    if (d !== 0) return d;
  }
  return 0;
}

/**
 * Keep only the highest version of each profile (keyed by id without the
 * version). Order of the input is preserved for the survivors.
 */
export function latestVersionPerProfile<T extends { id: string }>(items: readonly T[]): T[] {
  const best = new Map<string, T>();
  for (const item of items) {
    const key = profileKeyOf(item.id);
    const current = best.get(key);
    if (!current || compareVersionsDesc(versionOf(item.id), versionOf(current.id)) < 0) {
      best.set(key, item);
    }
  }
  const keep = new Set(best.values());
  return items.filter((item) => keep.has(item));
}
