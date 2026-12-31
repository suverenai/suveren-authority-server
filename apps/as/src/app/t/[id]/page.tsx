import Link from 'next/link';
import type { Metadata } from 'next';
import { NOINDEX } from '@/shared/seo';
import { BrandMark } from '@/shared/components/BrandMark';
import { headers } from 'next/headers';
import { getPublicReceiptView, type PublicReceiptView } from '@/lib/public-receipt';
import { rateLimit, callerKey, PUBLIC_RECEIPT_LIMIT, PUBLIC_RECEIPT_WINDOW_SECONDS } from '@/lib/rate-limit';
import { isProductSite, ISSUER_NAME } from '@/lib/config';
import { ContentVerifier } from './ContentVerifier';
import { FieldContentVerifier } from './FieldContentVerifier';

// Receipts are looked up live and reflect current signature state — never cache.
export const dynamic = 'force-dynamic';

/*
 * Receipts are verified by following a link someone was given, never by being
 * discovered in search. They are also an unbounded URL space carrying per-action
 * detail — who authorized what, at which amount — so they stay out of the index
 * while remaining publicly checkable by anyone holding the link.
 */
export const metadata: Metadata = {
  title: 'Verify · Suveren',
  description: 'Verify that an action was authorized under the Human Agency Protocol.',
  robots: NOINDEX,
};

function formatWhen(unixSeconds: number): string {
  // UTC, deterministic across server/client (no locale/timezone drift).
  return new Date(unixSeconds * 1000).toUTCString();
}

const wrap: React.CSSProperties = {
  minHeight: '100vh',
  display: 'flex',
  alignItems: 'center',
  justifyContent: 'center',
  padding: '2rem',
  fontFamily: 'Inter, system-ui, -apple-system, sans-serif',
  background: '#fafafa',
  color: '#111',
};
const card: React.CSSProperties = {
  width: '100%',
  maxWidth: 540,
  background: '#fff',
  border: '1px solid #e5e5e5',
  borderRadius: 16,
  padding: '2rem',
  boxShadow: '0 10px 40px rgba(0,0,0,0.06)',
  // Anchor for the corner seal on verified receipts.
  position: 'relative',
};

// The brand mark as a quiet stamp in the card's corner — a seal on the
// certificate. Verified receipts only: a seal on a failed verification would
// claim exactly what the page is saying it cannot.
const cornerSeal: React.CSSProperties = {
  position: 'absolute',
  top: 20,
  right: 20,
  color: '#16a34a',
  opacity: 0.35,
};
const rowsBox: React.CSSProperties = {
  margin: '1.25rem 0',
  border: '1px solid #eee',
  borderRadius: 10,
  overflow: 'hidden',
};
const row: React.CSSProperties = {
  display: 'flex',
  justifyContent: 'space-between',
  gap: '1rem',
  padding: '0.6rem 0.9rem',
  fontSize: '0.88rem',
  borderTop: '1px solid #f0f0f0',
};
const rowLabel: React.CSSProperties = { color: '#888' };
const rowVal: React.CSSProperties = { fontWeight: 600, textAlign: 'right', wordBreak: 'break-all' };
const mono: React.CSSProperties = { fontFamily: "'SF Mono', Menlo, Consolas, monospace" };

function Badge({ ok }: { ok: boolean }) {
  const color = ok ? '#16a34a' : '#888';
  return (
    <div style={{ display: 'flex', alignItems: 'center', gap: '0.6rem', marginBottom: '0.4rem' }}>
      <span
        style={{
          width: 34,
          height: 34,
          borderRadius: '50%',
          background: ok ? '#16a34a' : '#e5e5e5',
          color: '#fff',
          display: 'flex',
          alignItems: 'center',
          justifyContent: 'center',
          fontSize: '1.1rem',
          flexShrink: 0,
        }}
      >
        {ok ? '✓' : '?'}
      </span>
      <h1 style={{ margin: 0, fontSize: '1.25rem', color }}>
        {ok ? 'Verified by Suveren' : 'Couldn’t verify this receipt'}
      </h1>
    </div>
  );
}

/**
 * Human action label from the receipt's own fields — self-contained, generic
 * (domain from the profile id + the action type), no grant/tool dereference and
 * no per-profile map. When a signed `receipt.actionLabel` is added later
 * (gateway-computed, curated), prefer it over this fallback.
 */
function actionLabel(profileId: string, actionType: string | null): string {
  const seg = (profileId.split('/').pop() ?? profileId).split('@')[0];
  const domain = seg ? seg[0].toUpperCase() + seg.slice(1) : 'Action';
  const act = (actionType ?? '').replace(/[_-]+/g, ' ').trim();
  const actCap = act ? act[0].toUpperCase() + act.slice(1) : '';
  return actCap ? `${domain} · ${actCap}` : domain;
}

const caption: React.CSSProperties = {
  fontSize: '0.85rem', color: '#444', lineHeight: 1.5,
  margin: '1rem 0', padding: '0.6rem 0.8rem',
  background: 'rgba(22,163,74,0.07)', borderRadius: 8,
};

/**
 * A v1 `text` binding is not always prose. `email`/`publish` bind a message and
 * carry a Suveren footer; `deploy` binds a commit sha, which has neither. The
 * verifier works identically either way — footer stripping is a no-op without a
 * footer — but the INSTRUCTIONS have to match, or a reader is told to paste an
 * email in order to check a release and concludes the page is broken.
 *
 * Keyed on the profile's short name, which is what distinguishes the cases; an
 * unrecognised profile gets neutral wording rather than a wrong guess.
 */
function textVerifierCopy(v: PublicReceiptView): {
  label: string;
  placeholder: string;
  mentionsFooter: boolean;
} {
  const short = v.profileId.replace(/@.*$/, '').split('/').pop() ?? '';
  if (short === 'email' || short === 'publish') {
    return {
      label: short === 'email' ? 'message you received' : 'post text',
      placeholder: 'Paste the email or post text here…',
      mentionsFooter: true,
    };
  }
  if (short === 'deploy') {
    return {
      label: 'commit this build was made from',
      placeholder: 'Paste the full 40-character commit sha…',
      mentionsFooter: false,
    };
  }
  return { label: 'content', placeholder: 'Paste the content here…', mentionsFooter: false };
}

const dtS: React.CSSProperties = { fontWeight: 600, color: '#333', marginTop: '0.5rem' };
const ddS: React.CSSProperties = { margin: '0.1rem 0 0' };

function Verified({ v }: { v: PublicReceiptView }) {
  // v0.6 declared-field binding: the receipt records WHICH fields the hash
  // covers. Its presence is what distinguishes a subset binding from v1's
  // implicit scope (one text field, or the whole payload).
  const boundFields =
    v.contentBinding?.fields && v.contentBinding.fields.length > 0
      ? v.contentBinding.fields
      : null;
  const identityTail = v.identity
    ? (v.identity.method === 'eudi'
        ? 'identity verified (EUDI)'
        : `verified by ${v.identity.verifier.replace(/^did:web:/, '')}`)
    : null;
  return (
    <>
      <div style={cornerSeal} aria-hidden="true">
        <BrandMark size={44} />
      </div>
      <Badge ok />
      <p style={{ color: '#444', lineHeight: 1.55, margin: '0.5rem 0 0' }}>
        An AI agent performed this action under <strong>human-granted authority</strong>,
        and the Authority Server’s signature on the record is valid.
      </p>

      {/* Layer 1 — the five-second story */}
      <div style={rowsBox}>
        <div style={{ ...row, borderTop: 'none' }}>
          <span style={rowLabel}>Authorized by</span>
          <span style={rowVal}>
            {v.identity ? v.identity.name : 'An agent under a Suveren-issued authorization'}
            {identityTail && (
              <span style={{ color: '#666', fontSize: '0.85em' }}> — {identityTail}</span>
            )}
          </span>
        </div>
        <div style={row}>
          <span style={rowLabel}>Action</span>
          <span style={rowVal}>{actionLabel(v.profileId, v.actionType)}</span>
        </div>
        <div style={row}>
          <span style={rowLabel}>Authorized</span>
          <span style={rowVal}>
            {formatWhen(v.timestamp)}{' '}
            <span style={{ color: '#666', fontSize: '0.85em', fontWeight: 400 }}>— before the action ran</span>
          </span>
        </div>
      </div>

      <p style={caption}>
        This is the <strong>permission that had to exist before the action could run</strong> —
        signed, within the limits a human set. No receipt, no action.
      </p>

      {/* Interactive content check — one-click, in-browser.
          A v2 binding names its bound fields, so the verifier rebuilds that
          object; a v1 `text` binding is a single blob and takes one paste. */}
      {v.contentHash && boundFields && (
        <FieldContentVerifier contentHash={v.contentHash} fields={boundFields} ticketId={v.id} />
      )}
      {v.contentHash && !boundFields && v.contentBinding?.kind === 'text' && (
        <ContentVerifier contentHash={v.contentHash} ticketId={v.id} {...textVerifierCopy(v)} />
      )}

      {/* Layer 2 — technical, collapsed */}
      <details style={{ marginTop: '1rem' }}>
        <summary style={{ cursor: 'pointer', fontWeight: 600, fontSize: '0.85rem', color: '#333' }}>
          Technical verification
        </summary>
        <div style={{ ...rowsBox, marginTop: '0.6rem' }}>
          <div style={{ ...row, borderTop: 'none' }}>
            <span style={rowLabel}>Authorization</span>
            <span style={{ ...rowVal, fontSize: '0.8rem' }}>{v.profileId}</span>
          </div>
          <div style={row}>
            <span style={rowLabel}>Action type</span>
            <span style={rowVal}>{v.actionType ?? '—'}</span>
          </div>
          <div style={row}>
            <span style={rowLabel}>Authority bound</span>
            <span style={{ ...rowVal, ...mono }}>{v.boundsHashShort}…</span>
          </div>
          {v.contentHash && (
            <div style={row}>
              <span style={rowLabel}>Content fingerprint</span>
              <span style={{ ...rowVal, ...mono, fontSize: '0.74rem' }}>{v.contentHash}</span>
            </div>
          )}
          {boundFields && (
            <div style={row}>
              <span style={rowLabel}>Fields bound</span>
              <span style={{ ...rowVal, ...mono, fontSize: '0.74rem' }}>{boundFields.join(', ')}</span>
            </div>
          )}
          <div style={row}>
            <span style={rowLabel}>Receipt</span>
            <span style={{ ...rowVal, ...mono }}>{v.id}</span>
          </div>
          <div style={row}>
            <span style={rowLabel}>Signature</span>
            <span style={{ ...rowVal, color: '#16a34a' }}>Valid ✓</span>
          </div>
          <div style={row}>
            <span style={rowLabel}>Issuer</span>
            <span style={rowVal}>{v.issuer}</span>
          </div>
        </div>

        {/* One expander rather than eight tooltips. A hover tooltip does not
            exist on touch, and `title=""` renders nothing there at all — it
            would look finished and be invisible to half the readers. One tap
            target, no positioning, correct on every device. */}
        <details style={{ marginTop: '0.6rem' }}>
          <summary style={{ cursor: 'pointer', fontSize: '0.8rem', color: '#666' }}>
            What do these mean?
          </summary>
          <dl style={{ margin: '0.6rem 0 0', fontSize: '0.8rem', color: '#555', lineHeight: 1.55 }}>
            <dt style={dtS}>Authorization</dt>
            <dd style={ddS}>The rulebook this action had to obey — which limits exist and what they mean. Named with a version, because the rules can change and a receipt is tied to the ones in force when it was signed.</dd>
            <dt style={dtS}>Action type</dt>
            <dd style={ddS}>Which category of action this was. Limits are set per category, so sending and deleting can be governed differently under one authority.</dd>
            <dt style={dtS}>Authority bound</dt>
            <dd style={ddS}>The specific permission a human signed — one grant, with its own limits and expiry. Shortened here; it identifies the grant without revealing it.</dd>
            <dt style={dtS}>Content fingerprint</dt>
            <dd style={ddS}>A one-way hash of exactly what was approved. Suveren stores this and never the content itself, so it can prove a match without ever having seen what was written. Anyone holding the content can recompute it and compare.</dd>
            <dt style={dtS}>Fields bound</dt>
            <dd style={ddS}>Which parts of the action that fingerprint covers. Change any one of them and it stops matching. Anything not listed was deliberately left out — usually so the person meant to verify can, without needing to know it.</dd>
            <dt style={dtS}>Receipt</dt>
            <dd style={ddS}>This record&rsquo;s own identifier.</dd>
            <dt style={dtS}>Signature</dt>
            <dd style={ddS}>Whether the record still matches what was signed. Re-checked on every load — so a receipt altered afterwards stops reading as valid. It is the issuer checking its own signature, which is why it confirms integrity rather than replacing trust in the issuer.</dd>
            <dt style={dtS}>Issuer</dt>
            <dd style={ddS}>The Authority Server that issued and signed this receipt.</dd>
          </dl>
        </details>
      </details>

      <div style={{ fontSize: '0.8rem', color: '#666', lineHeight: 1.55, marginTop: '1rem' }}>
        <p style={{ margin: '0 0 0.4rem' }}>
          <strong>What this confirms:</strong> an authorized agent took this action within the
          limits a human set, at the time shown — cryptographically signed by Suveren.
          {v.contentHash && (
            <>
              {' '}The content is fingerprinted: anyone who holds it can recompute the hash and
              confirm this exact content was authorized.
            </>
          )}
        </p>
        <p style={{ margin: 0 }}>
          <strong>What it does not confirm:</strong>{' '}
          {v.identity?.method === 'eudi'
            ? (v.contentHash
                ? 'the content itself — the fingerprint reveals nothing, it only confirms content someone already holds. (Identity is proven against European digital identity.)'
                : 'the exact content of the message. (Identity is proven against European digital identity.)')
            : (v.contentHash
                ? 'the content itself (the fingerprint reveals nothing — it only confirms content someone already holds), or the real-world legal identity of the account holder.'
                : 'the exact content of the message, or the real-world legal identity of the account holder.')}
        </p>
      </div>

      {v.contentHash && (
        <details style={{ marginTop: '1rem', fontSize: '0.8rem', color: '#555', lineHeight: 1.6 }}>
          <summary style={{ cursor: 'pointer', fontWeight: 600, color: '#333' }}>
            {v.contentBinding?.kind === 'text' || boundFields
              ? 'How the check works (verify by hand)'
              : 'How to verify the content yourself'}
          </summary>
          {boundFields ? (
            <ol style={{ margin: '0.6rem 0 0.4rem', paddingLeft: '1.2rem' }}>
              <li>
                Collect exactly these fields as delivered:{' '}
                <strong>{boundFields.join(', ')}</strong>. Anything else that travelled with the
                action — <code>bcc</code>, internal ids — is deliberately <em>not</em> bound, so
                that you can run this check without needing to know it.
              </li>
              <li>
                Remove the Suveren footer from the message text: delete everything from the footer
                line (it starts with <code>-- Sent by</code> or <code>-- Published by</code>) to the
                end.
              </li>
              <li>
                Normalize every string: Unicode NFC, line endings to LF, strip spaces/tabs at the
                end of each line, drop empty lines at the very end.
              </li>
              <li>
                Build a JSON object of just those fields, dropping any that are empty — a field
                with no value is left out rather than included as <code>&quot;&quot;</code>.
              </li>
              <li>
                Serialize it with RFC 8785 (JCS): keys sorted, no whitespace, array order kept.
              </li>
              <li>
                SHA-256 the result (UTF-8), write it as <code style={mono}>sha256:&lt;hex&gt;</code>,
                and compare with the Content fingerprint above.
              </li>
            </ol>
          ) : v.contentBinding?.kind === 'text' ? (
            <ol style={{ margin: '0.6rem 0 0.4rem', paddingLeft: '1.2rem' }}>
              <li>Take the exact {textVerifierCopy(v).label} that was authorized.</li>
              {textVerifierCopy(v).mentionsFooter && (
                <li>
                  Remove the footer: delete everything from the Suveren footer line
                  (it starts with <code>-- Sent by</code> or <code>-- Published by</code>) to the end.
                </li>
              )}
              <li>
                Normalize: Unicode NFC, line endings to LF, strip spaces/tabs at the end of each
                line, drop empty lines at the very end.
              </li>
              <li>
                SHA-256 the result (UTF-8) and write it as <code style={mono}>sha256:&lt;hex&gt;</code>.
              </li>
              <li>Compare with the Content fingerprint above. Equal = this exact content was authorized.</li>
            </ol>
          ) : (
            <p style={{ margin: '0.6rem 0 0.4rem' }}>
              Serialize the record payload with RFC 8785 (JCS), SHA-256 the result (UTF-8), write it
              as <code style={mono}>sha256:&lt;hex&gt;</code>, and compare with the Content
              fingerprint above.
            </p>
          )}
          <p style={{ margin: '0.4rem 0 0' }}>
            Developers:{' '}
            <code>{boundFields ? 'computeFieldsContentHash' : 'computeContentHash'}</code> in the
            MIT-licensed{' '}
            <Link href="https://www.npmjs.com/package/@humanagencyp/hap-core" style={{ color: '#333' }}>
              @humanagencyp/hap-core
            </Link>{' '}
            implements the normalization and hashing (content binding v{v.contentBinding?.version ?? '1'},
            kind &quot;{v.contentBinding?.kind}&quot;
            {boundFields ? `, fields: ${boundFields.join(', ')}` : ''}).
          </p>
        </details>
      )}
    </>
  );
}

function NotVerified({ reason }: { reason: string }) {
  return (
    <>
      <Badge ok={false} />
      <p style={{ color: '#444', lineHeight: 1.55 }}>{reason}</p>
    </>
  );
}

export default async function VerifyTicketPage(props: { params: Promise<{ id: string }> }) {
  const params = await props.params;
  // Same per-caller limit as the public API (shares its bucket -- the key
  // prefix must match /api/as/public-ticket/[id]/route.ts's): this page
  // reads the same data.
  const { ok } = await rateLimit(
    `public-ticket:${callerKey(new Request('http://local', { headers: await headers() }))}`,
    PUBLIC_RECEIPT_LIMIT,
    PUBLIC_RECEIPT_WINDOW_SECONDS,
  );
  const view = ok ? await getPublicReceiptView(params.id) : null;

  let body: React.ReactNode;
  if (!ok) {
    body = <NotVerified reason="Too many lookups from your connection. Please try again in a minute." />;
  } else if (!view) {
    body = (
      <NotVerified reason="This link doesn’t match any receipt we hold. It may be mistyped, or the receipt may not exist." />
    );
  } else if (!view.signatureValid) {
    body = (
      <NotVerified reason="We found this receipt, but its signature could not be verified — treat it as untrusted." />
    );
  } else {
    body = <Verified v={view} />;
  }

  return (
    <main style={wrap}>
      <div style={card}>
        {body}
        <div
          style={{
            marginTop: '1.5rem',
            paddingTop: '1rem',
            borderTop: '1px solid #f0f0f0',
            fontSize: '0.8rem',
            color: '#999',
            display: 'flex',
            justifyContent: 'space-between',
            gap: '1rem',
            flexWrap: 'wrap',
          }}
        >
          {!isProductSite ? (
            // A company's own Authority Server signed this, not
            // Suveren — the brand mark and the suveren.ai link both claim a
            // trust root that isn't the one that actually applies here. Name
            // (not link) the operator's own configured identity instead.
            <span>Secured by {ISSUER_NAME}</span>
          ) : (
            <span style={{ display: 'inline-flex', alignItems: 'center', gap: '0.35rem' }}>
              Secured by{' '}
              <Link
                href="https://www.suveren.ai"
                style={{
                  color: '#111',
                  fontWeight: 600,
                  display: 'inline-flex',
                  alignItems: 'center',
                  gap: '0.3rem',
                }}
              >
                <BrandMark size={14} />
                Suveren
              </Link>
            </span>
          )}
          {/* The protocol, not the product. "Secured by Suveren" above points at
              the Authority Server that signed this; this asks what the protocol
              IS, and belongs on the protocol's own site. */}
          <Link href="https://humanagencyprotocol.org" style={{ color: '#999' }}>
            What is the Human Agency Protocol? →
          </Link>
        </div>
      </div>
    </main>
  );
}
