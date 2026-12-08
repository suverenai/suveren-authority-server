import { describe, expect, it } from 'vitest';
import { readCapped, refusalReason, REFUSAL_BODY_MAX } from '../lib/device-keys/push';

const bytes = (s: string) => new Uint8Array(Buffer.from(s));

describe('a push refusal names its reason in the log, and nothing else from the body', () => {
  it('Apple, FCM and Mozilla reasons are read', () => {
    expect(refusalReason(bytes('{"reason":"BadJwtToken"}'))).toBe('BadJwtToken');
    expect(refusalReason(bytes('{"reason":"VapidPkHashMismatch"}'))).toBe('VapidPkHashMismatch');
    expect(refusalReason(bytes('{"error":{"code":403,"status":"PERMISSION_DENIED","message":"x"}}'))).toBe('PERMISSION_DENIED');
    expect(refusalReason(bytes('{"code":401,"errno":109,"error":"Unauthorized"}'))).toBe('Unauthorized');
    expect(refusalReason(bytes('{"code":401,"errno":109}'))).toBe('109');
  });

  it('free text, a token, a path or no JSON is never logged', () => {
    expect(refusalReason(bytes('{"reason":"Bad token eyJhbGciOi.xyz"}'))).toBe('-');
    expect(refusalReason(bytes('{"reason":"/3/device/abcdef"}'))).toBe('-');
    expect(refusalReason(bytes(`{"reason":"${'A'.repeat(65)}"}`))).toBe('-');
    expect(refusalReason(bytes('<html>Forbidden</html>'))).toBe('-');
    expect(refusalReason(bytes(''))).toBe('-');
    expect(refusalReason(bytes('{}'))).toBe('-');
  });

  it('at most REFUSAL_BODY_MAX bytes of the body are read', async () => {
    const big = 'x'.repeat(REFUSAL_BODY_MAX * 4);
    const got = await readCapped(new Response(big), REFUSAL_BODY_MAX);
    expect(got.length).toBe(REFUSAL_BODY_MAX);
    expect(await readCapped(new Response('{"reason":"BadJwtToken"}'), REFUSAL_BODY_MAX)).toEqual(bytes('{"reason":"BadJwtToken"}'));
    expect((await readCapped(new Response(null), REFUSAL_BODY_MAX)).length).toBe(0);
  });

  it('a body cut at the cap is not a reason (it no longer parses)', async () => {
    const body = `{"reason":"BadJwtToken","pad":"${'y'.repeat(REFUSAL_BODY_MAX)}"}`;
    expect(refusalReason(await readCapped(new Response(body), REFUSAL_BODY_MAX))).toBe('-');
  });
});
