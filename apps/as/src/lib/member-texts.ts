/**
 * Self-hosted: the texts of adding a member and of the administrator's one-time sign-in code (owner decision
 * 2026-12-11). Admin dashboard (app/admin/users), the admin routes and the `suveren-as` command.
 *
 * Texts approved by the owner (2026-12-11). No imports: client components read it.
 */

/** Admin dashboard, Users page. */
export const MEMBER_UI = {
  addTitle: 'Add a person',
  addLead: 'They join your team. Then give them a way to sign in.',
  nameLabel: 'Name',
  emailLabel: 'Email address',
  adminLabel: 'Make this person an administrator',
  adminHint: 'Administrators manage this server, including who has an account. Leave this off for most people.',
  adminConfirm: 'Make this person an administrator? They can then manage this server and everyone on it.',
  addButton: 'Add',
  added: (name: string, team: string) => `${name} is now in ${team}.`,
  sendEmail: 'Send sign-in email',
  sent: 'Sent',
  showCode: 'Show one-time code',
  codeButton: 'Sign-in code',
  codeReplaceConfirm: 'This person already has an open code. Make a new one? The old one stops working.',
  codeTitle: 'One-time sign-in code',
  codeHowTo:
    'Give this code to the person yourself, in person or by phone. On their computer they press Connect in the gateway, type their email address, then this code.',
  codeRules: (until: string) => `It works once, only for this person, until ${until}.`,
  codeOpen: (until: string) => `Code open until ${until}`,
  cancelCode: 'Cancel code',
  cancelConfirm: 'Cancel this code? It stops working at once.',
  close: 'Close',
  failed: 'This did not work. Nothing changed.',
} as const;

/** Answers of the admin routes. */
export const MEMBER_API = {
  nameInvalid: 'Enter a name of 1 to 80 characters.',
  emailInvalid: 'Enter a valid email address.',
  exists: 'This email address already has an account.',
  suspended: 'This account is suspended. Activate it first.',
  notFound: 'User not found',
} as const;

/** The `suveren-as create-user` / `create-admin` command. */
export const MEMBER_CLI = {
  created: (email: string) => `Account created: ${email}`,
  codeLine: (code: string) => `  Sign-in code:  ${code}`,
  codeRules: (until: string) => `The code works once, only for this account, until ${until}.`,
  codeHowTo:
    'Give it to the person yourself, in person or by phone. On their computer they press Connect in the gateway, type their email address, then this code.',
  noCodeDeviceKeysOff:
    'No sign-in code: this server has device keys off (SUVEREN_DEVICE_KEYS). Use "Send Login" on the Users page of the admin dashboard.',
  member: 'This account is not an administrator.',
  notAdminYet: 'This account is not an administrator yet.',
  adminCodeLater:
    'To connect a computer for this account without email, sign in to the admin dashboard and use "Sign-in code" on the Users page.',
  memberExists: (email: string, id: string) =>
    `Refusing: ${email} already has an account (id ${id}). For a new sign-in code use "Sign-in code" on the Users page of the admin dashboard.`,
} as const;

/** Administrator rights on the dashboard (self-hosted). */
export const ADMIN_UI = {
  addedAdmin: 'They are an administrator now.', // DRAFT
  badgeSetting: 'admin (server setting)', // DRAFT
  makeAdmin: 'Make administrator', // DRAFT
  makeAdminConfirm: (name: string) => `Make ${name} an administrator? They can then manage this server and everyone on it.`, // DRAFT
  removeAdmin: 'Remove administrator', // DRAFT
  removeAdminConfirm: (name: string) => `Take administrator rights away from ${name}?`, // DRAFT
  lastAdmin: 'This is the last administrator. Make someone else an administrator first.', // DRAFT
  setOnServer: 'This person is an administrator through the server setting ADMIN_USER_IDS. Only that setting can change it.', // DRAFT
  logTitle: 'Administrator changes', // DRAFT
  logEmpty: 'No changes yet.', // DRAFT
  logWhen: 'When', // DRAFT
  logChange: 'Change', // DRAFT
  logGrant: (whom: string, by: string) => `${by} made ${whom} an administrator`, // DRAFT
  logRemove: (whom: string, by: string) => `${by} took administrator rights away from ${whom}`, // DRAFT
  byCommand: 'The suveren-as command', // DRAFT
} as const;

/** The `suveren-as create-user --admin` command on a self-hosted server. */
export const ADMIN_CLI = {
  isAdmin: 'This account is an administrator.', // DRAFT
  emergency:
    'Emergency access (optional): with this line in the server settings the account stays an administrator even if it is removed on the dashboard:', // DRAFT
} as const;
