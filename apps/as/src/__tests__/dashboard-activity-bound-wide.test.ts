/**
 * The group dashboard's usage summary counts a cumulative limit the way the ticket route does: over the receipts
 * of every action type the bound governs (`appliesTo`, else all of the profile's). Before, it passed the first
 * receipt's TOOL NAME as the action type, which no receipt carries, so every figure read 0.
 */
import { describe, it, expect } from 'vitest';
import { renderToStaticMarkup } from 'react-dom/server';
import type { AgentProfile } from '@humanagencyp/hap-core';
import { storeReceipt, getCumulativeState, getCumulativeStateByBound, type ExecutionReceipt } from '../lib/receipts-store';
import { setGroupLimits } from '../lib/limits-store';
import { ActivityTab } from '../app/dashboard/groups/[id]/ActivityTab';
import { addFixtureProfile } from '../test/profile-fixtures';

const PROFILE_ID = 'github.com/humanagencyprotocol/hap-profiles/dash-shared-test@0.7';
const FIELDS = {
  ops_daily_max: { type: 'number', required: false, boundType: { kind: 'cumulative_count', window: 'daily' } },
  send_daily_max: { type: 'number', required: false, appliesTo: ['send'], boundType: { kind: 'cumulative_count', window: 'daily' } },
  value_daily_max: { type: 'number', required: false, boundType: { kind: 'cumulative_sum', of: 'value', window: 'daily' } },
  value_max: { type: 'number', required: false, boundType: { kind: 'per_transaction', of: 'value' } },
} as const;

addFixtureProfile({
  id: PROFILE_ID,
  boundsSchema: { keyOrder: Object.keys(FIELDS), fields: FIELDS, actionTypes: ['send', 'write'] },
  scopeSchema: { keyOrder: [], fields: {} },
} as unknown as AgentProfile);

let seq = 0;
async function ticket(groupId: string, actionType: string, tool: string, value = 0) {
  const r: ExecutionReceipt = {
    id: `dash-${groupId}-${seq++}`, groupId, userId: 'u1', attestationHash: 'sha256:att',
    profileId: PROFILE_ID, path: 'p', action: tool, actionType,
    executionContext: { action_type: actionType, value },
    cumulativeState: { daily: { amount: 0, count: 0 }, monthly: { amount: 0, count: 0 } },
    limits: {}, timestamp: Math.floor(Date.now() / 1000) - 60, signature: 'sig',
  };
  await storeReceipt(r);
}

/** The figure of the summary bar with this label. */
function figure(html: string, label: string): number | undefined {
  const m = new RegExp(`${label.replace(/[()]/g, '\\$&')}</p>.*?<strong>(\\d+)</strong>`, 's').exec(html);
  return m ? Number(m[1]) : undefined;
}

describe('getCumulativeState: the action type is an action type, never a tool name', () => {
  it('null counts every action type of the profile; a tool name matches nothing', async () => {
    const g = 'g-dash-state';
    await ticket(g, 'send', 'mailer__send_email');
    await ticket(g, 'write', 'crm__update_contact');
    expect((await getCumulativeState(g, PROFILE_ID, '', null)).daily_count).toBe(2);
    expect((await getCumulativeState(g, PROFILE_ID, '', 'send')).daily_count).toBe(1);
    expect((await getCumulativeState(g, PROFILE_ID, '', 'mailer__send_email')).daily_count).toBe(0);
  });
});

describe('getCumulativeStateByBound: per bound, the action types it governs', () => {
  it('a bound without appliesTo counts all; one with appliesTo counts its own; a sum uses its own field', async () => {
    const g = 'g-dash-bound';
    await ticket(g, 'send', 'mailer__send_email', 5);
    await ticket(g, 'send', 'mailer__send_email', 7);
    await ticket(g, 'write', 'crm__update_contact', 20);
    const by = await getCumulativeStateByBound(g, PROFILE_ID, FIELDS as never);
    expect(by.ops_daily_max.daily_count).toBe(3);
    expect(by.send_daily_max.daily_count).toBe(2);
    expect(by.value_daily_max.daily_amount).toBe(32);
    expect(by.value_max).toBeUndefined();
  });
});

describe('the Activity tab', () => {
  it('shows each limit against the receipts that limit governs', async () => {
    const g = 'g-dash-tab';
    await setGroupLimits(g, { [PROFILE_ID]: { ops_daily_max: 10, send_daily_max: 10 } });
    await ticket(g, 'send', 'mailer__send_email');
    await ticket(g, 'send', 'mailer__send_email');
    await ticket(g, 'write', 'crm__update_contact');
    const html = renderToStaticMarkup(await ActivityTab({ groupId: g }));
    expect(figure(html, 'ops (today)')).toBe(3);
    expect(figure(html, 'send (today)')).toBe(2);
  });
});
