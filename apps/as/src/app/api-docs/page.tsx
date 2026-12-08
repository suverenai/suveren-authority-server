import { alternates } from '@/shared/seo';
import type { Metadata } from 'next';

export const metadata: Metadata = {
  title: 'Suveren - API reference',
  description:
    'HTTP reference for the Suveren Authority Server: mandates, ticket issuance, verification, teams, and revocation endpoints.',
  alternates: alternates('/api-docs'),
};

import { Nav } from '@/components/Nav';

interface Endpoint {
  method: 'GET' | 'POST' | 'PUT' | 'DELETE';
  path: string;
  auth: string;
  description: string;
  body?: string;
  query?: string;
  response?: string;
  notes?: string;
}

interface EndpointGroup {
  name: string;
  description: string;
  endpoints: Endpoint[];
}

const API_GROUPS: EndpointGroup[] = [
  {
    name: 'AS Core',
    description: 'Mandate and ticket signing and verification (protocol v0.7)',
    endpoints: [
      {
        method: 'GET',
        path: '/api/as/pubkey',
        auth: 'Public',
        description: 'Get AS Ed25519 public key',
        response: '{ "publicKey": "hex-string" }',
      },
      {
        method: 'GET',
        path: '/api/as/compat',
        auth: 'Public',
        description: 'What this Authority Server expects of its clients (protocol version, endpoints, retired fields)',
        response: '{ "protocolVersion": "0.7", "supportedVersions": ["0.7"], "endpoints": { "mandate": "/api/as/mandate", "ticket": "/api/as/ticket", ... } }',
      },
      {
        method: 'POST',
        path: '/api/as/mandate',
        auth: 'API key or session',
        description: 'Sign a mandate (replaces /api/as/attest, which now answers 410)',
        body: `{
  "authorization_id": "authz_<uuid>",
  "profile_id": "charge@0.6",
  "profile_hash": "sha256:...",
  "supported_versions": ["0.7"],
  "bounds": { "profile": "charge@0.6", "amount_max": 100 },
  "scope_hash": "sha256:...",
  "execution_context_hash": "sha256:...",
  "gate_content_hashes": { "intent": "sha256:..." },
  "commitment_mode": "automatic",
  "domain": "finance",
  "did": "did:key:...",
  "group_id": "demo-team",
  "ttl": 3600
}`,
        response: `{
  "authorization_id": "authz_...",
  "mandate_id": "uuid",
  "bounds_hash": "sha256:...",
  "scope_hash": "sha256:...",
  "blob": "base64url-encoded",
  "expires_at": 1772495020,
  "status": "active"
}`,
        notes: 'Refuses a request without supported_versions covering "0.7" with VERSION_UNSUPPORTED, and a profile_hash mismatch with PROFILE_HASH_MISMATCH.',
      },
      {
        method: 'POST',
        path: '/api/as/ticket',
        auth: 'API key or session',
        description: 'Request a mandate ticket for one execution (replaces /api/as/receipt, which now answers 410)',
        body: `{
  "authorizationId": "authz_<uuid>",
  "profileId": "charge@0.6",
  "action": "create_payment_link",
  "actionType": "charge",
  "idempotencyKey": "uuid",
  "executionContext": { "amount": 5, "currency": "EUR" }
}`,
        response: '{ "approved": true, "ticket": { "id", "mandateId", "boundsHash", "limits", "version": "0.7", "issuer": "did:key:...", "signature", ... } }',
        notes: 'On refusal: { "approved": false, "errors": [{ "code": "BOUND_EXCEEDED" | "CUMULATIVE_LIMIT_EXCEEDED" | "MANDATE_NOT_FOUND" | "MANDATE_EXPIRED" | "MANDATE_REVOKED" | "APPROVAL_REQUIRED" | ..., "message", ... }] }.',
      },
      {
        method: 'POST',
        path: '/api/as/verify',
        auth: 'Public',
        description: 'Verify a mandate blob',
        body: '{ "blob": "base64url-encoded" }',
        response: '{ "valid": true, "payload": { ... }, "revoked": null }',
      },
      {
        method: 'POST',
        path: '/api/as/verify-ticket',
        auth: 'Public',
        description: 'Verify a signed ticket (replaces /api/as/verify-receipt, which now answers 410)',
        body: '{ "ticket": { ...ticketFields, "signature": "base64url-encoded" } }',
        response: '{ "valid": true }',
      },
    ],
  },
  {
    name: 'Auth',
    description: 'Registration, sessions, and key management',
    endpoints: [
      {
        method: 'POST',
        path: '/api/auth/register',
        auth: 'Public',
        description: 'Register a new user and get an API key',
        body: '{ "name": "Alice", "email": "alice@example.com" }',
        response: `{
  "user": { "id": "...", "name": "Alice", "email": "...", "did": "did:key:..." },
  "apiKey": "uuid"    // shown once, never retrievable again
}`,
      },
      {
        method: 'POST',
        path: '/api/auth/session',
        auth: 'X-API-Key header',
        description: 'Create a browser session (sets hap-session cookie)',
        response: '{ "user": { "id": "...", "name": "...", "email": "...", "did": "..." } }',
        notes: 'Sets HttpOnly cookie. Use for browser-based access.',
      },
      {
        method: 'POST',
        path: '/api/auth/renew-key',
        auth: 'Session or API key',
        description: 'Rotate API key (old key invalidated immediately)',
        response: '{ "apiKey": "new-uuid" }',
      },
      {
        method: 'POST',
        path: '/api/auth/logout',
        auth: 'Session cookie',
        description: 'End session and clear cookie',
        response: '{ "ok": true }',
      },
    ],
  },
  {
    name: 'Profiles',
    description: 'Agent execution profiles (protocol and community)',
    endpoints: [
      {
        method: 'GET',
        path: '/api/profiles',
        auth: 'Public',
        description: 'List and search profiles',
        query: '?type=protocol|community  &author={userId}  &q={search}',
        response: '{ "profiles": [{ "id", "version", "description", "paths" }] }',
      },
      {
        method: 'POST',
        path: '/api/profiles',
        auth: 'API key or session',
        description: 'Create a community profile',
        body: '{ "profile": { ...AgentProfile JSON } }',
        response: '{ "profile_id": "community/{userId}/{name}@{version}", "created_at": ... }',
        notes: 'Profile ID is auto-namespaced. Immutable once published. TTL max 24h.',
      },
      {
        method: 'GET',
        path: '/api/profiles/{id}',
        auth: 'Public',
        description: 'Get full profile definition',
        response: '{ ...full AgentProfile }',
      },
    ],
  },
  {
    name: 'Groups',
    description: 'Authorization mapping for domain authority',
    endpoints: [
      {
        method: 'GET',
        path: '/api/groups',
        auth: 'API key or session',
        description: "List user's groups with their domains",
        response: '{ "groups": [{ ...group, "myDomains": [...], "isAdmin": bool }] }',
      },
      {
        method: 'POST',
        path: '/api/groups',
        auth: 'API key or session',
        description: 'Create a new group',
        body: '{ "name": "Backend Team" }',
        response: '{ "group": { ... }, "inviteCode": "abc12345" }',
      },
      {
        method: 'POST',
        path: '/api/groups/join',
        auth: 'API key or session',
        description: 'Join a group via invite code',
        body: '{ "inviteCode": "abc12345" }',
        response: '{ "group": { ... }, "member": { ... } }',
      },
      {
        method: 'GET',
        path: '/api/groups/{id}',
        auth: 'API key or session (member)',
        description: 'Group detail with all members',
        response: '{ "group": { ... }, "members": [...], "isAdmin": bool }',
      },
      {
        method: 'PUT',
        path: '/api/groups/{id}/members/{userId}',
        auth: 'API key or session (admin)',
        description: 'Assign domains to a group member',
        body: '{ "domains": ["engineering", "security"] }',
        response: '{ "member": { ... } }',
      },
      {
        method: 'DELETE',
        path: '/api/groups/{id}/members/{userId}',
        auth: 'API key or session (admin)',
        description: 'Remove a member from the group',
        response: '{ "ok": true }',
      },
      {
        method: 'POST',
        path: '/api/groups/{id}/invite',
        auth: 'API key or session (admin)',
        description: 'Regenerate invite code',
        body: '{ "expiresIn": 86400 }   // optional, seconds',
        response: '{ "inviteCode": "...", "expiresAt": ... }',
      },
    ],
  },
  {
    name: 'Mandates',
    description: 'Query mandate status (replaces the Attestations group; the old /api/attestations* paths now answer 410)',
    endpoints: [
      {
        method: 'GET',
        path: '/api/mandates',
        auth: 'Public',
        description: 'Get an authorization’s mandate blobs + state',
        query: '?authorization_id=authz_<uuid>',
        response: '{ "authorization_id", "bounds_hash", "scope_hash", "mandates": [{ "domain", "blob", "expires_at" }] }',
      },
      {
        method: 'GET',
        path: '/api/mandates/mine',
        auth: 'API key or session',
        description: "User's own mandates with status filtering",
        query: '?status=active|pending|expired|revoked',
        response: '{ "mandates": [{ "authorization_id", "boundsHash", "scopeHash", "profileId", "status", ... }] }',
      },
      {
        method: 'GET',
        path: '/api/mandates/pending',
        auth: 'Public',
        description: 'Authorizations pending mandate for a domain',
        query: '?domain=finance',
        response: '{ "pending": [{ "authorization_id", "missing_domains", ... }] }',
      },
    ],
  },
  {
    name: 'Other',
    description: 'Utility endpoints',
    endpoints: [
      {
        method: 'GET',
        path: '/api/users',
        auth: 'API key or session',
        description: 'The caller and the members of the caller\'s own groups (for approver names)',
        response: '{ "users": [{ "id", "name", "email", "did" }] }',
      },
      {
        method: 'GET',
        path: '/api/health',
        auth: 'Public',
        description: 'Server health check',
        response: '{ "status": "ok", "timestamp": "..." }',
      },
    ],
  },
];

const METHOD_COLORS: Record<string, string> = {
  GET: 'var(--success)',
  POST: 'var(--accent)',
  PUT: '#8b5cf6',
  DELETE: 'var(--danger)',
};

function MethodBadge({ method }: { method: string }) {
  return (
    <span
      style={{
        display: 'inline-block',
        padding: '0.125rem 0.5rem',
        fontSize: '0.7rem',
        fontWeight: 700,
        fontFamily: 'ui-monospace, monospace',
        borderRadius: '0.25rem',
        color: '#fff',
        background: METHOD_COLORS[method] || 'var(--text-tertiary)',
        minWidth: '3.5rem',
        textAlign: 'center',
      }}
    >
      {method}
    </span>
  );
}

function AuthBadge({ auth }: { auth: string }) {
  const isPublic = auth === 'Public';
  return (
    <span
      className="text-sm"
      style={{
        color: isPublic ? 'var(--success)' : 'var(--text-tertiary)',
      }}
    >
      {auth}
    </span>
  );
}

export default function ApiDocsPage() {
  return (
    <>
      <Nav />
      <main className="container">
        <div className="page-header">
          <h1>API Reference</h1>
          <p>
            All endpoints are prefixed with the AS base URL.
            Authenticate with <code className="mono">X-API-Key</code> header
            or <code className="mono">hap-session</code> cookie.
          </p>
        </div>

        <div className="card mb-2" style={{ padding: '1rem 1.5rem' }}>
          <p className="text-sm text-secondary" style={{ marginBottom: '0.5rem' }}>Quick links</p>
          <div className="flex gap-1" style={{ flexWrap: 'wrap' }}>
            {API_GROUPS.map((g) => (
              <a key={g.name} href={`#${g.name.toLowerCase().replace(/\s/g, '-')}`} className="btn btn-sm btn-secondary">
                {g.name}
              </a>
            ))}
          </div>
        </div>

        {API_GROUPS.map((group) => (
          <section key={group.name} id={group.name.toLowerCase().replace(/\s/g, '-')} style={{ marginBottom: '2.5rem' }}>
            <h2 style={{ fontSize: '1.25rem', marginBottom: '0.25rem' }}>{group.name}</h2>
            <p className="text-secondary text-sm" style={{ marginBottom: '1rem' }}>{group.description}</p>

            {group.endpoints.map((ep, i) => (
              <details key={i} className="card" style={{ marginBottom: '0.5rem' }}>
                <summary style={{ cursor: 'pointer', display: 'flex', alignItems: 'center', gap: '0.75rem' }}>
                  <MethodBadge method={ep.method} />
                  <code style={{ fontFamily: 'ui-monospace, monospace', fontSize: '0.875rem', fontWeight: 500 }}>
                    {ep.path}
                  </code>
                  <span style={{ flex: 1 }} />
                  <AuthBadge auth={ep.auth} />
                </summary>

                <div style={{ marginTop: '1rem', paddingTop: '0.75rem', borderTop: '1px solid var(--border)' }}>
                  <p className="text-sm" style={{ marginBottom: '0.75rem' }}>{ep.description}</p>

                  {ep.notes && (
                    <p className="text-sm text-secondary" style={{ marginBottom: '0.75rem', fontStyle: 'italic' }}>
                      {ep.notes}
                    </p>
                  )}

                  {ep.query && (
                    <div style={{ marginBottom: '0.75rem' }}>
                      <p className="text-sm text-secondary" style={{ marginBottom: '0.25rem' }}>Query parameters</p>
                      <pre style={{ fontSize: '0.8rem' }}>{ep.query}</pre>
                    </div>
                  )}

                  {ep.body && (
                    <div style={{ marginBottom: '0.75rem' }}>
                      <p className="text-sm text-secondary" style={{ marginBottom: '0.25rem' }}>Request body</p>
                      <pre style={{ fontSize: '0.8rem' }}>{ep.body}</pre>
                    </div>
                  )}

                  {ep.response && (
                    <div>
                      <p className="text-sm text-secondary" style={{ marginBottom: '0.25rem' }}>Response</p>
                      <pre style={{ fontSize: '0.8rem' }}>{ep.response}</pre>
                    </div>
                  )}
                </div>
              </details>
            ))}
          </section>
        ))}
      </main>
    </>
  );
}
