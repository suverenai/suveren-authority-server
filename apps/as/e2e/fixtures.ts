import { test as base, type APIRequestContext, type Browser, type Page } from '@playwright/test';

// ─── Test data (matches demo-sp seed users) ─────────────────────────────

export const ALICE = {
  id: 'alice',
  name: 'Alice',
  email: 'alice@example.com',
  apiKey: 'demo-alice-key',
} as const;

export const BOB = {
  id: 'bob',
  name: 'Bob',
  email: 'bob@example.com',
  apiKey: 'demo-bob-key',
} as const;

export const PROFILE_IDS = [
  'github.com/humanagencyprotocol/hap-profiles/ship@0.3',
  'github.com/humanagencyprotocol/hap-profiles/charge@0.3',
  'github.com/humanagencyprotocol/hap-profiles/publish@0.3',
  'github.com/humanagencyprotocol/hap-profiles/provision@0.3',
  'github.com/humanagencyprotocol/hap-profiles/data@0.3',
] as const;

// ─── Auth helpers ────────────────────────────────────────────────────────

/**
 * Call POST /api/auth/session with an API key and return the session cookie value.
 */
export async function loginAs(request: APIRequestContext, apiKey: string): Promise<string> {
  const res = await request.post('/api/auth/session', {
    headers: { 'x-api-key': apiKey },
  });
  if (!res.ok()) throw new Error(`Login failed: ${res.status()}`);

  const setCookie = res.headers()['set-cookie'] ?? '';
  const match = setCookie.match(/hap-session=([^;]+)/);
  if (!match) throw new Error('No hap-session cookie in response');
  return match[1];
}

/**
 * Create a new browser context with the session cookie pre-set, return the page.
 */
export async function authenticatedPage(browser: Browser, apiKey: string, baseURL: string): Promise<Page> {
  const context = await browser.newContext({ baseURL });

  // Get session token via API
  const page = await context.newPage();
  const res = await page.request.post(`${baseURL}/api/auth/session`, {
    headers: { 'x-api-key': apiKey },
  });
  if (!res.ok()) throw new Error(`Login failed: ${res.status()}`);

  // Extract and add cookie to context
  const setCookie = res.headers()['set-cookie'] ?? '';
  const match = setCookie.match(/hap-session=([^;]+)/);
  if (!match) throw new Error('No hap-session cookie in response');

  await context.addCookies([{
    name: 'hap-session',
    value: match[1],
    domain: 'localhost',
    path: '/',
    httpOnly: true,
    secure: false,
    sameSite: 'Strict',
  }]);

  return page;
}

export const test = base;
export { expect } from '@playwright/test';
