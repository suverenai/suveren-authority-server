/**
 * Most of this suite was written when a server with no settings ran several companies with suveren.ai's values.
 * Since the default is one company, those tests get that configuration explicitly: the deprecated
 * `SUVEREN_EDITION=master` (lib/settings.ts HOSTED_DEFAULTS), set before every test unless the test file chose
 * something itself. A test of the one-company default sets `SUVEREN_EDITION=''` (empty = unset, and this file then
 * leaves it alone) or `self-hosted`; a test of a single setting sets that setting by name, which wins over the alias.
 */
import { beforeEach } from 'vitest';

function applyDefault(): void {
  if (process.env.SUVEREN_EDITION === undefined) process.env.SUVEREN_EDITION = 'master';
}

applyDefault();
beforeEach(applyDefault);
