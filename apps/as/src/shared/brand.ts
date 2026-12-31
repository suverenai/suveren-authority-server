/**
 * Server-only brand resolver. Reads the request `host` header and maps
 * it to the visible product brand. The original "Suveren" name is being
 * phased out in favour of "Suveren" — applied today on localhost
 * (dev), suveren.com (prod), and the legacy hapdich.com test domain
 * so the rebrand can be tested end-to-end before older domains follow.
 *
 * Importing this from a client component will break the build. Use
 * `./brand-shared` for the pure string helpers.
 */

import { headers } from 'next/headers';
import { brandLabel } from './brand-shared';

export { brandLabel, withBrand } from './brand-shared';

export async function getBrand(): Promise<string> {
  return brandLabel((await headers()).get('host'));
}
