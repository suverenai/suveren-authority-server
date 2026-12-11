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
  addedAdmin: 'They are an administrator now.',
  badgeSetting: 'admin (server setting)',
  makeAdmin: 'Make administrator',
  makeAdminConfirm: (name: string) => `Make ${name} an administrator? They can then manage this server and everyone on it.`,
  removeAdmin: 'Remove administrator',
  removeAdminConfirm: (name: string) => `Take administrator rights away from ${name}?`,
  lastAdmin: 'This is the last administrator. Make someone else an administrator first.',
  setOnServer: 'This person is an administrator through the server setting ADMIN_USER_IDS. Only that setting can change it.',
  logTitle: 'Administrator changes',
  logEmpty: 'No changes yet.',
  logWhen: 'When',
  logChange: 'Change',
  logGrant: (whom: string, by: string) => `${by} made ${whom} an administrator`,
  logRemove: (whom: string, by: string) => `${by} took administrator rights away from ${whom}`,
  byCommand: 'The suveren-as command',
} as const;

/** The `suveren-as create-user --admin` command on a self-hosted server. */
export const ADMIN_CLI = {
  isAdmin: 'This account is an administrator.',
  emergency:
    'Emergency access (optional): with this line in the server settings the account stays an administrator even if it is removed on the dashboard:',
} as const;

/**
 * Administrators act only after a passkey sign-in (owner decision 2026-12-11): the admin pages, the refusals of the
 * administrator-in-person routes, removing an administrator's passkeys, and the `suveren-as reset-admin-passkey`
 * command. Both editions. Texts approved by the owner (2026-12-11).
 */
export const ADMIN_PASSKEY = {
  inPerson: 'Sign in to the admin dashboard with your passkey to do this.',
  signinTitle: 'Sign in with your passkey',
  signinLead:
    'Administrator actions need a passkey sign-in. You are signed in another way, for example with the API key. Sign in with your passkey to go on.',
  registerTitle: 'Register your passkey',
  registerLead:
    'Administrator actions need a passkey sign-in. A passkey stays on your own device and needs you there: Touch ID, Face ID, Windows Hello or a security key. Register one now. From then on you sign in with it; the API key no longer opens the admin pages.',
  registerButton: 'Register a passkey',
  registering: 'Waiting for your passkey…',
  registered: 'Your passkey is registered. Now sign in with it.',
  registerFailed: 'The passkey could not be registered.',
  unavailable:
    'Administrator actions need a passkey sign-in, and this server has no passkey sign-in set up. Set SUVEREN_DEVICE_KEYS=on and SUVEREN_DASHBOARD_ORIGIN in the server settings.',
  exists: 'This account already has a passkey. Sign in with it. If you did not register it, ask another administrator to remove it.',
  resetButton: 'Remove passkeys',
  resetConfirm: (name: string) =>
    `Remove ${name}'s passkeys? Their passkey sign-ins end. They then sign in once with their API key and register a new passkey.`,
  resetOwn: 'You cannot remove your own passkeys. Ask another administrator.',
  notAdmin: 'This person is not an administrator.',
  logAdd: (whom: string) => `${whom} registered a passkey`,
  logReset: (whom: string, by: string) => `${by} removed the passkeys of ${whom}`,
} as const;

/** The `suveren-as reset-admin-passkey` command. */
export const ADMIN_PASSKEY_CLI = {
  usage: 'Usage: suveren-as reset-admin-passkey --email <email>',
  notFound: (email: string) => `No account has the address ${email}.`,
  notAdmin: (email: string) => `${email} is not an administrator. Nothing changed.`,
  done: (email: string, n: number) =>
    `Removed ${n} passkey${n === 1 ? '' : 's'} of ${email} and ended its passkey sign-ins.`,
  next: 'Next: the administrator signs in once with the API key and registers a new passkey.',
} as const;

/** The `suveren-as rotate-admin-key` command, and the key file after the first passkey (install.sh, admin pages). */
export const ADMIN_KEY_CLI = {
  usage: 'Usage: suveren-as rotate-admin-key --email <email>', // DRAFT
  newKey: (email: string) => `A new API key for ${email}:`, // DRAFT
  ended: (n: number) =>
    `The old key stopped working${n > 0 ? `, and ${n} sign-in${n === 1 ? '' : 's'} made with it ended` : ''}. The new key is shown once and cannot be recovered; store it now.`, // DRAFT
  gateways:
    'A gateway that keeps its local data locked with the old key cannot open that data any more. A computer connected with Connect is not affected.', // DRAFT
  retired: (email: string) => `${email} no longer signs in with an API key. Nothing changed.`, // DRAFT
  statusUsage: 'Usage: suveren-as admin-key-status < <key file>', // DRAFT
} as const;

/** Self-hosted, on the admin pages right after the first passkey is registered. */
export const ADMIN_KEY_UI = {
  logRotate: (whom: string, by: string) => `${by} made a new API key for ${whom}`, // DRAFT
  removeKeyFile:
    'If the server keeps your API key in the file secrets/admin_api_key, it is not needed there any more: run ./install.sh again in the kit folder (it removes the file), or move the key into your password manager and delete the file.', // DRAFT
} as const;
