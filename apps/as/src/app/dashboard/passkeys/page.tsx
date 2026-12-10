import { notFound } from 'next/navigation';
import { ensureInit } from '@/lib/init';
import { deviceKeysEnabled } from '@/lib/device-keys/flag';
import { isSelfHosted } from '@/lib/config';
import { PASSKEY_TEXTS as T } from '@/lib/device-keys/passkey-texts';
import { PasskeyRegister } from './PasskeyRegister';

/** Dashboard passkey (device-keys plan 6.4; step 17). Only with SUVEREN_DEVICE_KEYS=on; 404 otherwise. Texts: DRAFT. */
export const dynamic = 'force-dynamic';

export default async function PasskeysPage() {
  if (!deviceKeysEnabled()) notFound();
  await ensureInit();
  return (
    <>
      <div className="page-header">
        <h1>{T.pageTitle}</h1>
      </div>
      {/* Passed only when true: the hosted page, including the props sent to the browser, stays byte-identical. */}
      <PasskeyRegister {...(isSelfHosted ? { isSelfHosted: true } : {})} />
    </>
  );
}
