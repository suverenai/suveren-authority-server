/**
 * Which client is calling, and whether this server still supports it.
 *
 * Context. The Authority Server had no idea which gateway was talking to it.
 * That made an important question unanswerable whenever the wire contract
 * tightened — *what is actually deployed against us, and what do we tell the
 * ones that break?* The `actionType` requirement (2026-08-27) landed with that
 * question open.
 *
 * What this is NOT: an authorization input. A client states its own version,
 * so it can lie, and nothing here may gate authority. Everything below is for
 * reporting and for producing an actionable error instead of an opaque one.
 * Authority continues to rest on the signed attestation and the authenticated
 * request context.
 *
 * Why lockstep versioning is deliberately not the answer: the AS has exactly
 * one live version and gateways have many in the wild at once, so "matching
 * numbers" cannot express compatibility. The protocol version and the shared
 * `hap-core` version are the real axes, which is why both are read here.
 */

/** Headers the reference gateway sends. Absent for any other client. */
export interface ClientIdentity {
  /** Distributed gateway version, e.g. "0.7.6". `null` when not supplied. */
  gatewayVersion: string | null;
  /** Resolved `@humanagencyp/hap-core` version — the shared wire contract. */
  hapCoreVersion: string | null;
}

export function readClientIdentity(headers: Headers): ClientIdentity {
  const norm = (v: string | null) => {
    const t = v?.trim();
    return t && t.length > 0 && t.length <= 64 ? t : null;
  };
  return {
    gatewayVersion: norm(headers.get('x-suveren-gateway-version')),
    hapCoreVersion: norm(headers.get('x-hap-core-version')),
  };
}

/** Human-readable form for logs and error bodies. */
export function describeClient(id: ClientIdentity): string {
  const gw = id.gatewayVersion ?? 'unknown';
  const core = id.hapCoreVersion ?? 'unknown';
  return `gateway/${gw} hap-core/${core}`;
}

/**
 * Compare dotted numeric versions. Returns <0, 0, >0 like a comparator.
 * Anything non-numeric (a git SHA under Docker, "dev", "unknown") is not
 * comparable — callers must check `isComparableVersion` first rather than
 * letting an unparseable value sort as "old" and lock a valid client out.
 */
export function isComparableVersion(v: string | null): v is string {
  return typeof v === 'string' && /^\d+(\.\d+)*$/.test(v);
}

export function compareVersions(a: string, b: string): number {
  const pa = a.split('.').map(Number);
  const pb = b.split('.').map(Number);
  for (let i = 0; i < Math.max(pa.length, pb.length); i++) {
    const d = (pa[i] ?? 0) - (pb[i] ?? 0);
    if (d !== 0) return d;
  }
  return 0;
}

/**
 * The minimum gateway version this deployment accepts.
 *
 * Unset by default, and deliberately so: enforcement is a policy decision that
 * belongs to whoever operates the server, and turning it on without knowing
 * what is deployed would lock out working installations. Observe first
 * (versions now arrive on every call), then set this once the population is
 * known.
 */
export function minGatewayVersion(): string | null {
  const v = process.env.SUVEREN_MIN_GATEWAY_VERSION?.trim();
  return v && isComparableVersion(v) ? v : null;
}

/**
 * Note a caller that cannot be version-identified.
 *
 * The minimum-version gate is deliberately unset (see `minGatewayVersion`),
 * and it should stay unset until the deployed population is known — turning it
 * on blind would lock out working installations. This is how that population
 * becomes knowable: identified clients are silent, and anything that does not
 * say what it is gets one line.
 *
 * Only unidentified callers are logged, so the volume is proportional to the
 * problem rather than to traffic: once every gateway in the wild sends its
 * version, this goes quiet on its own and its silence is the signal that a
 * minimum can safely be set.
 *
 * No user, authorization or execution detail is logged — this answers "what is
 * deployed against us", not "who did what".
 */
export function noteUnidentifiedClient(id: ClientIdentity, profileId: string): void {
  if (id.gatewayVersion !== null) return;
  console.warn(
    `[AS] receipt from an unidentified client (${describeClient(id)}) for profile ${profileId} — ` +
      'either a gateway older than the version headers, or a third-party Gatekeeper. ' +
      'Advisory only; nothing was gated on it.',
  );
}

export interface CompatRejection {
  code: string;
  message: string;
  minimum: string;
  received: string;
}

/**
 * Returns a rejection when the caller is demonstrably below the configured
 * minimum, otherwise null.
 *
 * Fails **open** on anything unknown — no header, an unparseable version, no
 * configured minimum. That is the opposite of this codebase's usual posture,
 * and intentional: this is not a security control, and an unidentified client
 * is not a dangerous one. Refusing every caller that omits an advisory header
 * would deny service to conformant third-party gatekeepers, which the protocol
 * exists to welcome.
 */
export function checkClientCompat(id: ClientIdentity): CompatRejection | null {
  const minimum = minGatewayVersion();
  if (!minimum) return null;
  if (!isComparableVersion(id.gatewayVersion)) return null;
  if (compareVersions(id.gatewayVersion, minimum) >= 0) return null;

  return {
    // Implementation-specific, not a protocol error code (protocol.md → Error
    // Codes): a third-party gatekeeper must not have to know this name.
    code: 'CLIENT_VERSION_UNSUPPORTED',
    message:
      `This Authority Server requires Suveren gateway >= ${minimum}; ` +
      `the request came from ${id.gatewayVersion}. Upgrade the gateway ` +
      `(npm i -g @suveren/gateway) and retry.`,
    minimum,
    received: id.gatewayVersion,
  };
}
