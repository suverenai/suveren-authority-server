/**
 * The production channel behind the device-notice seams (device-notices.ts; plan 6.2 "a root-signed entry: the AS then
 * notifies every device", 20.1, DEC-33). Installed once, at module load, by the modules that raise the notices
 * (chain-store.ts, recovery.ts, identity-reset.ts): a test that sets its own sink afterwards replaces it.
 *
 * What it does: a push to the person's PHONES (push.ts, the kind only, no label and no id). The computers learn of an
 * appended entry from the chain they verify (their own notices); the account's email is sent by device-event-mail.ts
 * for every appended change and by the recovery hand-off's own mail for a staged one. A staged recovery has no in-app
 * notice on a computer yet (nothing is in the chain until the email link is used): its push and its mail are the notice.
 */
import { setRootSignedNoticeSink, setStagedRecoveryNoticeSink, setIdentityResetNoticeSink } from './device-notices';
import { notifyDeviceNotice } from './push';

let installed = false;

export function installDeviceNoticeChannel(): void {
  if (installed) return;
  installed = true;
  setRootSignedNoticeSink(async (n) => { await notifyDeviceNotice(n.userId, n.recipientKeyIds, 'devices-changed'); });
  setStagedRecoveryNoticeSink(async (n) => { await notifyDeviceNotice(n.userId, n.recipientKeyIds, 'recovery-started'); });
  setIdentityResetNoticeSink(async (n) => { await notifyDeviceNotice(n.userId, n.recipientKeyIds, 'identity-reset'); });
}
