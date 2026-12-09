/**
 * The emails the account gets when its device list changes (device-keys plan 20.17 "every add is announced by
 * email and on every other device"; 6.2 "a root-signed entry: the AS then notifies"; DEC-33: an old device can
 * cancel a request for a new identity, so the person must hear of it).
 *
 * ALL DRAFT: the words are the maintainer's to confirm (O19). No secret, no code, no link that acts: a mail only
 * says what happened and what to do; the action happens on one of the person's own devices.
 */
import { SUPPORT_WHO } from '../config';

export const DEVICE_EVENT_MAIL = {
  /** Same closing line under every mail. */
  footer: 'This email was sent because the list of devices of your Suveren account changed. It contains no link to act on.', // DRAFT

  added: {
    subject: 'Suveren - a device was added to your account', // DRAFT
    lead: (label: string, kind: string, when: string) => `"${label}" (${kind}) was added to your Suveren account on ${when}.`, // DRAFT
    notYou: 'If this was not you: open Suveren on one of your other devices, go to Devices and remove it. If you cannot, replace your master code on a device you still have.', // DRAFT
  },
  removed: {
    subject: 'Suveren - a device was removed from your account', // DRAFT
    lead: (label: string, kind: string, when: string) => `"${label}" (${kind}) was removed from your Suveren account on ${when}. It can no longer approve or give anything.`, // DRAFT
    notYou: 'If this was not you: open Suveren on one of your devices and check the list under Devices.', // DRAFT
  },
  recoveryReplaced: {
    subject: 'Suveren - your master code was replaced', // DRAFT
    lead: (when: string) => `The master code of your Suveren account was replaced on ${when}. The old code no longer works.`, // DRAFT
    notYou: `If this was not you, someone had your old master code. Contact ${SUPPORT_WHO} at once.`, // DRAFT
  },
  reset: {
    subject: 'Suveren - your devices were replaced with your master code', // DRAFT
    lead: (when: string, newDevice: string | null) =>
      `Your master code was used on ${when} to start over: every earlier device of your Suveren account was removed${newDevice ? `, and "${newDevice}" is now your device` : ''}.`, // DRAFT
    notYou: `If this was not you, someone has your master code. Contact ${SUPPORT_WHO} at once.`, // DRAFT
  },
  touchIdOn: {
    subject: 'Suveren - Touch ID was turned on for a computer', // DRAFT
    // The computer's own name, in quotes, as in "added": plain text, HTML-escaped by the sender (device-event-mail.ts).
    lead: (label: string, when: string) => `Touch ID was turned on for "${label}" on ${when}, with your master code and the email link. That computer can now give mandates and confirm changes.`, // DRAFT
    notYou: `If this was not you, someone has your master code: replace it on a device you still have, and contact ${SUPPORT_WHO}.`, // DRAFT
  },
  newIdentityRequested: {
    subject: 'Suveren - someone asked for a new identity for your account', // DRAFT
    lead: (when: string, effective: string) =>
      `On ${when} someone asked to give your Suveren account a new identity without the master code. If nobody stops it, it takes effect on ${effective}, and your current devices and mandates stop working.`, // DRAFT
    notYou: 'If this was not you: open Suveren on any of your devices and cancel the request before then.', // DRAFT
  },
  newIdentityApplied: {
    subject: 'Suveren - your account has a new identity', // DRAFT
    lead: (when: string) => `On ${when} your Suveren account got a new identity. Your earlier devices and mandates no longer work.`, // DRAFT
    notYou: `If this was not you, contact ${SUPPORT_WHO} at once.`, // DRAFT
  },
  /** How a device kind reads in a sentence. */
  kind: { gateway: 'computer', 'approve-app': 'phone' } as Record<string, string>, // DRAFT
} as const;
