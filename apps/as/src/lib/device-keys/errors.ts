/**
 * Refusals of the device-key routes, in the shared envelope
 * (lib/error-envelope.ts): `{ approved: false, errors: [{ code, message }] }`.
 *
 * Codes from hap-core's device-keys module (DeviceKeysError.code: MALFORMED,
 * WRONG_ROOT, BAD_SEQ, BAD_PREV, NOT_AUTHORISED, CHECK_REQUIRED,
 * NO_GRANTING_DEVICE, …) are passed through unchanged, so the AS and every
 * other verifier name a refusal the same way.
 */
import { NextResponse } from 'next/server';
import { errorResponse } from '../error-envelope';

export class DeviceRouteError extends Error {
  constructor(
    readonly status: number,
    readonly code: string,
    message: string,
    readonly extra: Record<string, unknown> = {},
  ) {
    super(message);
    this.name = 'DeviceRouteError';
  }
}

export function refuse(status: number, code: string, message: string, extra: Record<string, unknown> = {}): never {
  throw new DeviceRouteError(status, code, message, extra);
}

function isDeviceKeysError(e: unknown): e is { code: string; message: string } {
  return (
    typeof e === 'object' &&
    e !== null &&
    (e as { name?: unknown }).name === 'DeviceKeysError' &&
    typeof (e as { code?: unknown }).code === 'string'
  );
}

/** Turn a thrown refusal into its response; anything else is rethrown (a real 500). */
export function deviceErrorResponse(e: unknown): NextResponse {
  if (e instanceof DeviceRouteError) {
    return errorResponse(e.status, { code: e.code, message: e.message, ...e.extra });
  }
  if (isDeviceKeysError(e)) {
    return errorResponse(400, { code: e.code, message: e.message });
  }
  throw e;
}

/** Parse a JSON body or refuse with MALFORMED. With `maxBytes`, a longer body is refused (413) before it is parsed. */
export async function jsonBody(request: Request, maxBytes?: number): Promise<Record<string, unknown>> {
  let body: unknown;
  try {
    if (maxBytes === undefined) {
      body = await request.json();
    } else {
      const text = await request.text();
      if (Buffer.byteLength(text, 'utf8') > maxBytes) return refuse(413, 'BODY_TOO_LARGE', `the body is at most ${maxBytes} bytes`);
      body = JSON.parse(text);
    }
  } catch (e) {
    if (e instanceof DeviceRouteError) throw e;
    return refuse(400, 'MALFORMED', 'body must be JSON');
  }
  if (typeof body !== 'object' || body === null || Array.isArray(body)) {
    return refuse(400, 'MALFORMED', 'body must be a JSON object');
  }
  return body as Record<string, unknown>;
}
