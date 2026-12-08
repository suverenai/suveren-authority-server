/**
 * Attestation Store (v0.3 legacy) — pure in-memory.
 *
 * DEAD IN PRODUCTION: no route imports this module's read/write functions —
 * the v0.4 authority path uses authz-store.ts instead (see its header). The
 * only live callers are `resetStore()` (older unit tests' between-test
 * cleanup) and `deleteAllAttestations()` (demo-limits.ts, itself scheduled
 * for removal by the self-host-basics branch). Kept as in-memory-only rather
 * than ported to Postgres: porting dead code to the new store would give it
 * a false appearance of being load-bearing. Left for a follow-up deletion
 * once demo-limits.ts and its test callers are gone.
 */

import type { AgentBoundsParams } from '@humanagencyp/hap-core';

// v0.7's hap-core retires `AgentFrameParams` along with the rest of the v0.3
// frame path (no alias) — this dead module kept its own shape-compatible
// stand-in rather than import a type that no longer exists, since nothing
// here is a real protocol artifact any more (see header).
type LegacyFrameParams = Record<string, string | number>;

export interface StoredAttestation {
  frameHash: string;
  domain: string;
  blob: string;
  expiresAt: number;
  publishedAt: number;
  commitment?: 'immediate' | 'deferred';
}

export interface FrameMetadata {
  frameHash: string;
  boundsHash?: string;
  contextHash?: string;
  profileId: string;
  path?: string;
  frame: LegacyFrameParams;
  bounds?: AgentBoundsParams;
  requiredDomains: string[];
  attestedDomains: string[];
  deferredCommitmentDomains: string[];
  createdAt: number;
  createdBy: string;
  groupId: string | null;
  authMode: 'group' | 'external';
  title?: string;
  commitmentMode?: 'automatic' | 'review';
  aboveCap?: boolean;
  intentCiphertext?: string;
  encryptedKeys?: Record<string, { ct: string; enc: string }>;
  approversFrozen?: string[];
}

export interface AttestationLogEntry {
  frameHash: string;
  domain: string;
  blob: string;
  issuedAt: number;
  expiresAt: number;
  loggedAt: number;
}

interface StoreMaps {
  active: Map<string, StoredAttestation>;
  frames: Map<string, FrameMetadata>;
  auditLog: AttestationLogEntry[];
}

const storeKey = Symbol.for('suveren-as-attestation-store');

function getStoreMaps(): StoreMaps {
  const g = globalThis as Record<symbol, StoreMaps | undefined>;
  if (!g[storeKey]) {
    g[storeKey] = { active: new Map(), frames: new Map(), auditLog: [] };
  }
  return g[storeKey]!;
}

const memActiveAttestations = getStoreMaps().active;
const memFrames = getStoreMaps().frames;
const memAuditLog = getStoreMaps().auditLog;

function attestationKey(frameHash: string, domain: string): string {
  return `att:${frameHash}:${domain}`;
}

export async function publishAttestation(attestation: StoredAttestation): Promise<void> {
  const key = attestationKey(attestation.frameHash, attestation.domain);
  memActiveAttestations.set(key, attestation);
  const meta = memFrames.get(`frame:${attestation.frameHash}`);
  if (meta && !meta.attestedDomains.includes(attestation.domain)) {
    meta.attestedDomains.push(attestation.domain);
  }
  memAuditLog.push({
    frameHash: attestation.frameHash,
    domain: attestation.domain,
    blob: attestation.blob,
    issuedAt: attestation.publishedAt,
    expiresAt: attestation.expiresAt,
    loggedAt: Math.floor(Date.now() / 1000),
  });
}

export async function getAttestation(frameHash: string, domain: string): Promise<StoredAttestation | null> {
  const key = attestationKey(frameHash, domain);
  const attestation = memActiveAttestations.get(key);
  if (!attestation) return null;
  if (attestation.expiresAt <= Math.floor(Date.now() / 1000)) {
    memActiveAttestations.delete(key);
    return null;
  }
  return attestation;
}

export async function getAttestationsForFrame(frameHash: string): Promise<StoredAttestation[]> {
  const now = Math.floor(Date.now() / 1000);
  const results: StoredAttestation[] = [];
  for (const [, attestation] of memActiveAttestations) {
    if (attestation.frameHash === frameHash && attestation.expiresAt > now) results.push(attestation);
  }
  return results;
}

export async function setFrameMetadata(meta: FrameMetadata): Promise<void> {
  memFrames.set(`frame:${meta.frameHash}`, meta);
}

export async function getFrameMetadata(frameHash: string): Promise<FrameMetadata | null> {
  return memFrames.get(`frame:${frameHash}`) ?? null;
}

export async function getPendingForDomain(domain: string): Promise<FrameMetadata[]> {
  const now = Math.floor(Date.now() / 1000);
  const results: FrameMetadata[] = [];
  for (const [, meta] of memFrames) {
    if (!meta.requiredDomains.includes(domain)) continue;
    if (meta.attestedDomains.includes(domain)) continue;
    const hasValidOther = meta.attestedDomains.some((d) => {
      const att = memActiveAttestations.get(attestationKey(meta.frameHash, d));
      return att !== undefined && att.expiresAt > now;
    });
    if (hasValidOther) results.push(meta);
  }
  return results;
}

export async function getAllActiveFrames(): Promise<FrameMetadata[]> {
  const now = Math.floor(Date.now() / 1000);
  const results: FrameMetadata[] = [];
  for (const [, meta] of memFrames) {
    const hasValid = meta.attestedDomains.some((d) => {
      const att = memActiveAttestations.get(attestationKey(meta.frameHash, d));
      return att !== undefined && att.expiresAt > now;
    });
    if (hasValid) results.push(meta);
  }
  return results;
}

export async function getAuditLog(frameHash?: string): Promise<AttestationLogEntry[]> {
  if (frameHash) return memAuditLog.filter((e) => e.frameHash === frameHash);
  return [...memAuditLog];
}

const userAttKey = Symbol.for('suveren-as-user-att-index');
function getUserAttMap(): Map<string, Set<string>> {
  const g = globalThis as Record<symbol, Map<string, Set<string>> | undefined>;
  if (!g[userAttKey]) g[userAttKey] = new Map();
  return g[userAttKey]!;
}
const memUserAttestations = getUserAttMap();

export async function indexUserAttestation(userId: string, frameHash: string): Promise<void> {
  if (!memUserAttestations.has(userId)) memUserAttestations.set(userId, new Set());
  memUserAttestations.get(userId)!.add(frameHash);
}

export async function isFrameInUserIndex(userId: string, frameHash: string): Promise<boolean> {
  return memUserAttestations.get(userId)?.has(frameHash) ?? false;
}

export async function getAttestationsByUser(userId: string): Promise<FrameMetadata[]> {
  const hashes = memUserAttestations.get(userId);
  if (!hashes) return [];
  const results: FrameMetadata[] = [];
  for (const fh of hashes) {
    const meta = memFrames.get(`frame:${fh}`);
    if (meta) results.push(meta);
  }
  return results;
}

export async function deleteFrameMetadata(frameHash: string, createdBy: string): Promise<void> {
  for (const k of Array.from(memActiveAttestations.keys())) {
    if (k.startsWith(`att:${frameHash}:`)) memActiveAttestations.delete(k);
  }
  memFrames.delete(`frame:${frameHash}`);
  memUserAttestations.get(createdBy)?.delete(frameHash);
}

export async function deleteAllAttestations(): Promise<void> {
  memActiveAttestations.clear();
  memFrames.clear();
  memAuditLog.length = 0;
  memUserAttestations.clear();
}

export function resetStore(): void {
  memActiveAttestations.clear();
  memFrames.clear();
  memAuditLog.length = 0;
  memUserAttestations.clear();
}
