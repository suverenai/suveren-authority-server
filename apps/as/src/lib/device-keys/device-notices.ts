/**
 * The seam for "the AS notifies every device" after a root-signed entry
 * (device-keys plan 6.2, "Who may append which entry"; 3.3 rule 5).
 *
 * OPEN: no notification channel exists yet (push comes with step 15, the
 * email notices with 20.1). This module deliberately does nothing but offer
 * the one place where it will be wired. `appendEntry` calls it once per
 * stored root-signed entry, after the transaction has committed.
 *
 * The sink is replaceable so a test can observe the call. Production wires it in device-notice-channel.ts (a push to the
 * person's phones; the email for the change is sent by device-event-mail.ts and the staged recovery's own mail).
 */

export interface RootSignedNotice {
  userId: string;
  op: string;
  seq: number;
  entryHash: string;
  /** key ids of every device that was active before the entry: the ones to tell. */
  recipientKeyIds: string[];
  /** key ids the entry removed (all old devices, for a `reset`). */
  removedKeyIds: string[];
  /** For a root-signed `set`: the label of the computer that got its Touch ID key (from the devices table). */
  targetLabel?: string;
}

type Sink = (notice: RootSignedNotice) => void | Promise<void>;
let sink: Sink | null = null;

/** Wire the real channel here (step 15 / 20.1). Tests use it to observe calls. */
export function setRootSignedNoticeSink(next: Sink | null): void {
  sink = next;
}

export async function notifyDevicesOfRootSignedEntry(notice: RootSignedNotice): Promise<void> {
  if (!sink) return; // OPEN: no channel yet; nobody is notified.
  try {
    await sink(notice);
  } catch (err) {
    // The entry is stored and cannot be undone; say so, never swallow silently.
    console.error('[device-keys] notice for a root-signed entry failed', notice.userId, notice.seq, err);
  }
}

/**
 * A root-signed entry was STAGED for the account (recovery hand-off): nothing is appended yet, but
 * every device is told that someone holding the recovery code asked. Same seam, same rules.
 */
export interface StagedRecoveryNotice {
  userId: string;
  op: string;
  entryHash: string;
  /** key ids of every device active now: the ones to tell. */
  recipientKeyIds: string[];
}

type StagedSink = (notice: StagedRecoveryNotice) => void | Promise<void>;
let stagedSink: StagedSink | null = null;

export function setStagedRecoveryNoticeSink(next: StagedSink | null): void {
  stagedSink = next;
}

export async function notifyDevicesOfStagedRecovery(notice: StagedRecoveryNotice): Promise<void> {
  if (!stagedSink) return; // OPEN: no channel yet; nobody is notified.
  try {
    await stagedSink(notice);
  } catch (err) {
    console.error('[device-keys] notice for a staged recovery failed', notice.userId, err);
  }
}

/**
 * The same seam for a request for a new root DID (plan 10, 20.1 item 4). Every
 * device of the old chain is told when a request is made, cancelled, overridden
 * and when it takes effect; the account's email is told too. OPEN: no channel
 * exists yet (push is step 15, email notices 20.1), so with no sink nobody is told.
 */
export type IdentityResetNoticeKind = 'requested' | 'cancelled' | 'overridden' | 'applied';

export interface IdentityResetNotice {
  userId: string;
  kind: IdentityResetNoticeKind;
  resetId: string;
  /** epoch seconds the request takes effect (application clock). */
  effectiveAt: number;
  /** key ids of the devices of the old chain that were active at that moment: the ones to tell. */
  recipientKeyIds: string[];
  /** the account's email address, for the notice by email. */
  accountEmail: string;
}

type ResetSink = (notice: IdentityResetNotice) => void | Promise<void>;
let resetSink: ResetSink | null = null;

export function setIdentityResetNoticeSink(next: ResetSink | null): void {
  resetSink = next;
}

/** Called after the transaction committed, never inside it. */
export async function notifyIdentityReset(notice: IdentityResetNotice): Promise<void> {
  if (!resetSink) return; // OPEN: no channel yet; nobody is notified.
  try {
    await resetSink(notice);
  } catch (err) {
    console.error('[device-keys] notice for an identity reset failed', notice.userId, notice.kind, err);
  }
}
