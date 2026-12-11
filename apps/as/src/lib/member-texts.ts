/**
 * Self-hosted: the texts of adding a member and of the administrator's one-time sign-in code (owner decision
 * 2026-12-11). Admin dashboard (app/admin/users), the admin routes and the `suveren-as` command.
 *
 * Every text here is a DRAFT: the owner approves the wording before merge. No imports: client components read it.
 */

/** Admin dashboard, Users page. */
export const MEMBER_UI = {
  addTitle: 'Add a person', // DRAFT
  addLead: 'They join your team. Then give them a way to sign in.', // DRAFT
  nameLabel: 'Name', // DRAFT
  emailLabel: 'Email address', // DRAFT
  adminLabel: 'Make this person an administrator', // DRAFT
  adminHint: 'Administrators manage this server, including who has an account. Leave this off for most people.', // DRAFT
  adminConfirm: 'Make this person an administrator? They can then manage this server and everyone on it.', // DRAFT
  addButton: 'Add', // DRAFT
  added: (name: string, team: string) => `${name} is now in ${team}.`, // DRAFT
  adminSetting:
    "Not an administrator yet. Put this line into the server's .env file, then run docker compose up -d --force-recreate as:", // DRAFT
  sendEmail: 'Send sign-in email', // DRAFT
  sent: 'Sent', // DRAFT
  showCode: 'Show one-time code', // DRAFT
  codeButton: 'Sign-in code', // DRAFT
  codeReplaceConfirm: 'This person already has an open code. Make a new one? The old one stops working.', // DRAFT
  codeTitle: 'One-time sign-in code', // DRAFT
  codeHowTo:
    'Give this code to the person yourself, in person or by phone. On their computer they press Connect in the gateway, type their email address, then this code.', // DRAFT
  codeRules: (until: string) => `It works once, only for this person, until ${until}.`, // DRAFT
  codeOpen: (until: string) => `Code open until ${until}`, // DRAFT
  cancelCode: 'Cancel code', // DRAFT
  cancelConfirm: 'Cancel this code? It stops working at once.', // DRAFT
  close: 'Close', // DRAFT
  failed: 'This did not work. Nothing changed.', // DRAFT
} as const;

/** Answers of the admin routes. */
export const MEMBER_API = {
  nameInvalid: 'Enter a name of 1 to 80 characters.', // DRAFT
  emailInvalid: 'Enter a valid email address.', // DRAFT
  exists: 'This email address already has an account.', // DRAFT
  suspended: 'This account is suspended. Activate it first.', // DRAFT
  notFound: 'User not found',
} as const;

/** The `suveren-as create-user` / `create-admin` command. */
export const MEMBER_CLI = {
  created: (email: string) => `Account created: ${email}`, // DRAFT (was: "Admin account created.")
  codeLine: (code: string) => `  Sign-in code:  ${code}`, // DRAFT
  codeRules: (until: string) => `The code works once, only for this account, until ${until}.`, // DRAFT
  codeHowTo:
    'Give it to the person yourself, in person or by phone. On their computer they press Connect in the gateway, type their email address, then this code.', // DRAFT
  noCodeDeviceKeysOff:
    'No sign-in code: this server has device keys off (SUVEREN_DEVICE_KEYS). Use "Send Login" on the Users page of the admin dashboard.', // DRAFT
  member: 'This account is not an administrator.', // DRAFT
  notAdminYet: 'This account is not an administrator yet.', // DRAFT
  adminCodeLater:
    'To connect a computer for this account without email, sign in to the admin dashboard and use "Sign-in code" on the Users page.', // DRAFT
  memberExists: (email: string, id: string) =>
    `Refusing: ${email} already has an account (id ${id}). For a new sign-in code use "Sign-in code" on the Users page of the admin dashboard.`, // DRAFT
} as const;
