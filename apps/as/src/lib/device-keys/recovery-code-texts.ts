/**
 * Self-hosted without email: the texts of the administrator's one-time code for a change made with the master code
 * (recovery-admin-code.ts). Person's page (/recover), admin dashboard (Users), the `suveren-as recovery-code` command.
 * Nothing here may speak of an email or a link: none is sent. No imports: client components read it.
 */

export type RecoveryKindText = 'reset' | 'rotate-root' | 'set';

/** The pages the person sees (HTML: the strings are fixed, nothing of a request is in them). */
export const CODE_PAGE = {
  title: 'Ask your administrator for a code',
  lead: 'Ask the administrator of this server for a one-time code, in person or by phone. They see your request on their Users page.',
  label: 'One-time code (8 digits)',
  button: 'Continue',
  until: (hhmm: string) => `The code works until ${hhmm} UTC. After that, start again.`,
  nothingYet: 'Nothing changes until you confirm on the next page.',
  ownServer: 'You are the administrator and cannot sign in? Run this on the server, in the folder of the install kit:',
  command: 'docker compose exec as suveren-as recovery-code --email <your address>',
  wrong: 'This is not the code for this request. Check it with your administrator and type it again.',
  goneTitle: 'This code does not work any more',
  gone: 'It was used already, too many wrong codes were typed, or the time ran out. Nothing changed. Start again, then ask for a new code.',
  sessionTitle: 'Type the code first',
  session: 'Nothing changed. Go back to the page where you type the code from your administrator. If it is gone, start again.',
  appReplaced: 'Nothing changed. Go on with the newest one.',
  appHint: 'The number only checks that this page and your phone show the same change. The code from your administrator is what protects your account.',
} as const;

/** What the change does, for the administrator: from the staged entry's kind only. */
export function changeText(kind: RecoveryKindText, givesMandates: boolean): string {
  if (kind === 'rotate-root') return 'Replace the master code with a new one. Their devices and mandates stay.';
  if (kind === 'set') return 'Let one of their computers give mandates (with Touch ID or the unlock password).';
  return `Recover the account on a new computer. All their devices so far are removed and all their mandates stop.${givesMandates ? ' The new computer can then give mandates.' : ''}`;
}
/** Short form for the log. */
export function changeShort(kind: string | null): string {
  return kind === 'rotate-root' ? 'replace the master code' : kind === 'set' ? 'let a computer give mandates' : 'recover the account';
}

export const RECOVERY_CODE_UI = {
  title: 'Waiting for a code',
  lead: 'This server sends no email. A person who uses their master code needs a one-time code from you. Without it nothing changes.',
  empty: 'Nobody is waiting.',
  when: 'Asked',
  who: 'Person',
  what: 'Change',
  button: 'Make a code',
  again: 'Make a new code',
  codeTitle: (name: string) => `One-time code for ${name}`,
  rules: (until: string) => `It works once, only for this request, until ${until}.`,
  howTo: (name: string) =>
    `Make sure that ${name} asked for this. Give them the code in person, or call them yourself. They type it on the page that waits for it. If they did not ask, someone else has their master code: give the code to nobody, and tell them to replace it.`,
  close: 'Close',
  gone: 'This request is not waiting any more. It ran out, or a newer one replaced it. Look at the list again.',
  failed: 'This did not work. Nothing changed.',
  logMade: (by: string, whom: string, what: string) => `${by} made a one-time code for ${whom} (${what})`,
  logUsed: (whom: string, what: string) => `${whom} used the one-time code (${what})`,
} as const;

export const RECOVERY_CODE_CLI = {
  usage: 'Usage: suveren-as recovery-code --email <email>',
  hasEmail: 'This server sends email: the person confirms with the link in the email they got. No code was made.',
  deviceKeysOff: 'This server has device keys off (SUVEREN_DEVICE_KEYS). No code was made.',
  none: (email: string) =>
    `Nothing is waiting for ${email}. Start on the gateway first ("Use your master code"), then run this command within 10 minutes.`,
  request: (email: string) => `Request of ${email}:`,
  asked: (when: string) => `  Asked:   ${when}`,
  change: (what: string) => `  Change:  ${what}`,
  code: (code: string) => `  Code:    ${code}`,
  rules: (until: string) => `The code works once, only for this request, until ${until}. Type it on the page that waits for it.`,
  care: 'Give it only to the person themselves. If they did not ask for this, someone else has their master code: do not use the code, and tell them to replace the master code.',
} as const;

/** "1234 5678": easier to read out. */
export const spacedCode = (code: string): string => `${code.slice(0, 4)} ${code.slice(4)}`;
