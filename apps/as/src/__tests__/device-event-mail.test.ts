/**
 * Device-event emails (plan 20.17, 6.2, DEC-33): the switch, the hourly limit, and what a mail says
 * (no secret, no code, no acting link). The wiring into the chain and the new-identity request is tested
 * in device-chain, device-recovery and device-new-root.
 */
import { describe, it, expect, beforeEach, afterAll } from 'vitest';

const { sendDeviceEventMail, deviceEventMail, formatWhen, setDeviceEventMailSenderForTests, resetDeviceEventMailLimitForTests, MAX_PER_HOUR } =
  await import('../lib/device-keys/device-event-mail');
const { registerUser } = await import('../lib/users');

const mails: Array<{ to: string; subject: string; text: string }> = [];
setDeviceEventMailSenderForTests(async (to, m) => { mails.push({ to: to.email, ...m }); });
beforeEach(() => { mails.length = 0; resetDeviceEventMailLimitForTests(); });
afterAll(() => { setDeviceEventMailSenderForTests(null); delete process.env.SUVEREN_DEVICE_KEYS; });

async function account() {
  return (await registerUser('Mail Test', `m${Math.random().toString(36).slice(2)}@example.com`)).user;
}

describe('the switch', () => {
  it('off: no mail for any event', async () => {
    delete process.env.SUVEREN_DEVICE_KEYS;
    const u = await account();
    expect(await sendDeviceEventMail(u.id, { type: 'added', label: 'Office Mac', kind: 'gateway', at: 1794000000 })).toBe(false);
    expect(await sendDeviceEventMail(u.id, { type: 'reset', at: 1794000000, newDevice: null })).toBe(false);
    expect(mails).toEqual([]);
  });

  it('on: exactly one mail per event, to the account\'s address', async () => {
    process.env.SUVEREN_DEVICE_KEYS = 'on';
    const u = await account();
    expect(await sendDeviceEventMail(u.id, { type: 'removed', label: 'Old phone', kind: 'approve-app', at: 1794000000 })).toBe(true);
    expect(mails).toHaveLength(1);
    expect(mails[0].to).toBe(u.email);
    expect(mails[0].text).toContain('"Old phone" (phone) was removed');
  });
});

describe('the hourly limit', () => {
  it(`at most ${MAX_PER_HOUR} mails per account per hour; another account is not affected`, async () => {
    process.env.SUVEREN_DEVICE_KEYS = 'on';
    const u = await account();
    for (let i = 0; i < MAX_PER_HOUR; i++) expect(await sendDeviceEventMail(u.id, { type: 'added', label: `D${i}`, kind: 'gateway', at: 1794000000 })).toBe(true);
    expect(await sendDeviceEventMail(u.id, { type: 'added', label: 'one too many', kind: 'gateway', at: 1794000000 })).toBe(false);
    expect(mails).toHaveLength(MAX_PER_HOUR);
    const other = await account();
    expect(await sendDeviceEventMail(other.id, { type: 'recovery-replaced', at: 1794000000 })).toBe(true);
  });
});

describe('what a mail says', () => {
  const at = Date.UTC(2026, 10, 20, 16, 52) / 1000;
  it('a readable UTC time, independent of the server locale', () => {
    expect(formatWhen(at)).toBe('20 Nov 2026, 16:52 UTC');
  });
  it('every mail: what happened, when, what to do if it was not you; never a link or a code', () => {
    const all = [
      deviceEventMail({ type: 'added', label: 'Office Mac', kind: 'gateway', at }),
      deviceEventMail({ type: 'removed', label: 'My iPhone', kind: 'approve-app', at }),
      deviceEventMail({ type: 'recovery-replaced', at }),
      deviceEventMail({ type: 'reset', at, newDevice: 'New computer' }),
      deviceEventMail({ type: 'new-identity-requested', at, effectiveAt: at + 72 * 3600 }),
      deviceEventMail({ type: 'new-identity-applied', at }),
    ];
    for (const m of all) {
      expect(m.text).toContain('20 Nov 2026, 16:52 UTC');
      expect(m.text).toContain('If this was not you');
      expect(m.text).not.toMatch(/https?:\/\//);
      expect(m.text).not.toMatch(/\b\d{6}\b/);
    }
    expect(all[4].text).toContain('23 Nov 2026, 16:52 UTC');
  });
});
