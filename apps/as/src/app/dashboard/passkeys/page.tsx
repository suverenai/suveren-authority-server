import { notFound } from 'next/navigation';
import { ensureInit } from '@/lib/init';
import { deviceKeysEnabled } from '@/lib/device-keys/flag';
import { isProductSite } from '@/lib/config';
import { PASSKEY_TEXTS as T } from '@/lib/device-keys/passkey-texts';
import { PasskeyRegister } from './PasskeyRegister';

/** Dashboard passkey. Only with SUVEREN_DEVICE_KEYS=on; 404 otherwise. Texts: DRAFT. */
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
      <PasskeyRegister {...(!isProductSite ? { companySite: true } : {})} />
    </>
  );
}
