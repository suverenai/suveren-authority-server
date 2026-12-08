/**
 * Client identification and the optional minimum-version gate.
 *
 * The rule that matters most here is the one that inverts this codebase's
 * usual posture: this check fails **OPEN**. It is not a security control — a
 * client states its own version and could lie — so an unidentified caller must
 * be served, not refused. Refusing everything that omits an advisory header
 * would deny service to exactly the third-party gatekeepers HAP exists to
 * welcome. These tests pin that, because "fail closed" is the reflex everywhere
 * else in this file tree and someone will eventually try to make it uniform.
 */

import { describe, it, expect, afterEach, vi } from 'vitest';
import {
  readClientIdentity,
  describeClient,
  compareVersions,
  isComparableVersion,
  checkClientCompat,
  minGatewayVersion,
  noteUnidentifiedClient,
} from '../lib/client-compat';

function headers(h: Record<string, string>): Headers {
  return new Headers(h);
}

const ORIGINAL_MIN = process.env.SUVEREN_MIN_GATEWAY_VERSION;
afterEach(() => {
  if (ORIGINAL_MIN === undefined) delete process.env.SUVEREN_MIN_GATEWAY_VERSION;
  else process.env.SUVEREN_MIN_GATEWAY_VERSION = ORIGINAL_MIN;
});

describe('readClientIdentity', () => {
  it('reads both versions when the gateway sends them', () => {
    const id = readClientIdentity(headers({
      'x-suveren-gateway-version': '0.7.6',
      'x-hap-core-version': '0.9.0',
    }));
    expect(id).toEqual({ gatewayVersion: '0.7.6', hapCoreVersion: '0.9.0' });
  });

  it('reports null for a client that sends nothing — not an error', () => {
    const id = readClientIdentity(headers({}));
    expect(id).toEqual({ gatewayVersion: null, hapCoreVersion: null });
    expect(describeClient(id)).toBe('gateway/unknown hap-core/unknown');
  });

  it('ignores empty and absurdly long values rather than storing them', () => {
    const id = readClientIdentity(headers({
      'x-suveren-gateway-version': '   ',
      'x-hap-core-version': 'x'.repeat(200),
    }));
    expect(id.gatewayVersion).toBeNull();
    expect(id.hapCoreVersion).toBeNull();
  });
});

describe('version comparison', () => {
  it('orders dotted numeric versions', () => {
    expect(compareVersions('0.7.6', '0.7.5')).toBeGreaterThan(0);
    expect(compareVersions('0.7.6', '0.8.0')).toBeLessThan(0);
    expect(compareVersions('0.7.6', '0.7.6')).toBe(0);
    expect(compareVersions('1.0', '1.0.0')).toBe(0); // missing parts are zero
  });

  it('treats non-numeric identifiers as not comparable', () => {
    // A Docker build stamps a git SHA and a dev run reports "dev". Sorting
    // either as "old" would lock out a valid client.
    expect(isComparableVersion('0.7.6')).toBe(true);
    expect(isComparableVersion('dev')).toBe(false);
    expect(isComparableVersion('a1b2c3d')).toBe(false);
    expect(isComparableVersion('0.7.6-rc.1')).toBe(false);
    expect(isComparableVersion(null)).toBe(false);
  });
});

describe('noteUnidentifiedClient — quiet in proportion to the problem', () => {
  it('says nothing about a client that identified itself', () => {
    const warn = vi.spyOn(console, 'warn').mockImplementation(() => {});
    noteUnidentifiedClient({ gatewayVersion: '0.7.6', hapCoreVersion: '0.9.0' }, 'charge@0.5');
    expect(warn).not.toHaveBeenCalled();
    warn.mockRestore();
  });

  it('records one line for a client that did not', () => {
    // This is how the deployed population becomes knowable before any minimum
    // version is enforced. It goes quiet on its own once every gateway sends
    // its version — and that silence is the signal a minimum can be set.
    const warn = vi.spyOn(console, 'warn').mockImplementation(() => {});
    noteUnidentifiedClient({ gatewayVersion: null, hapCoreVersion: null }, 'charge@0.5');
    expect(warn).toHaveBeenCalledOnce();
    expect(String(warn.mock.calls[0][0])).toContain('charge@0.5');
    warn.mockRestore();
  });

  it('logs nothing that identifies a user or an execution', () => {
    // It answers "what is deployed against us", not "who did what".
    const warn = vi.spyOn(console, 'warn').mockImplementation(() => {});
    noteUnidentifiedClient({ gatewayVersion: null, hapCoreVersion: null }, 'email@0.6');
    const line = String(warn.mock.calls[0][0]);
    expect(line).not.toMatch(/authz_|userId|did:|[\w.+-]+@[\w-]+\.[a-z]{2,}/i);
    warn.mockRestore();
  });
});

describe('checkClientCompat — fails OPEN by design', () => {
  it('permits everything when no minimum is configured (the default)', () => {
    delete process.env.SUVEREN_MIN_GATEWAY_VERSION;
    expect(minGatewayVersion()).toBeNull();
    expect(checkClientCompat({ gatewayVersion: '0.0.1', hapCoreVersion: null })).toBeNull();
  });

  it('permits an unidentified client even when a minimum IS configured', () => {
    // A third-party gatekeeper sends no Suveren header. It is conformant and
    // must not be refused for failing to advertise a product version.
    process.env.SUVEREN_MIN_GATEWAY_VERSION = '0.7.0';
    expect(checkClientCompat({ gatewayVersion: null, hapCoreVersion: null })).toBeNull();
  });

  it('permits a client whose version cannot be compared (docker SHA, dev)', () => {
    process.env.SUVEREN_MIN_GATEWAY_VERSION = '0.7.0';
    expect(checkClientCompat({ gatewayVersion: 'dev', hapCoreVersion: null })).toBeNull();
    expect(checkClientCompat({ gatewayVersion: 'a1b2c3d', hapCoreVersion: null })).toBeNull();
  });

  it('rejects only a client that is demonstrably below the minimum', () => {
    process.env.SUVEREN_MIN_GATEWAY_VERSION = '0.7.0';
    const r = checkClientCompat({ gatewayVersion: '0.6.9', hapCoreVersion: '0.9.0' });
    expect(r).not.toBeNull();
    expect(r!.code).toBe('CLIENT_VERSION_UNSUPPORTED');
    expect(r!.minimum).toBe('0.7.0');
    expect(r!.received).toBe('0.6.9');
    // The message must be actionable — a version to reach and how.
    expect(r!.message).toContain('0.7.0');
    expect(r!.message.toLowerCase()).toContain('upgrade');
  });

  it('permits a client exactly at the minimum', () => {
    process.env.SUVEREN_MIN_GATEWAY_VERSION = '0.7.0';
    expect(checkClientCompat({ gatewayVersion: '0.7.0', hapCoreVersion: null })).toBeNull();
  });

  it('ignores a malformed minimum rather than enforcing something unintended', () => {
    process.env.SUVEREN_MIN_GATEWAY_VERSION = 'latest';
    expect(minGatewayVersion()).toBeNull();
    expect(checkClientCompat({ gatewayVersion: '0.0.1', hapCoreVersion: null })).toBeNull();
  });
});
