/**
 * Shared validation for the `outcome`/`note` fields on both proposal-rejection
 * routes (RJ1, 2026-10-11, docs/work-plan.md "Reject or ask for a change").
 *
 * Rules (binding — see temp/briefs/rj-reject-brief.md "Contract → AS"):
 *   - `outcome` defaults to `rejected` when omitted.
 *   - `note` is allowed only alongside `change_needed`, where it is REQUIRED
 *     and must be 1-500 chars after trimming.
 *   - Any other combination (a note on `rejected`/`replaced`, or an unknown
 *     outcome value) is a 400 with the canonical error envelope.
 *
 * PE1 (temp/briefs/pe1-encryption-brief.md, G5): a `change_needed` note may
 * instead be sent as `note_encrypted: { ciphertext, keys }` — encrypted by
 * the deciding gateway for the submitter + mandate owner, since the AS must
 * not read it either. Exactly one of `note`/`note_encrypted` is accepted;
 * the AS cannot check the 1-500 char rule on an encrypted note (the gateway
 * enforces that before encrypting), only its shape and an 8 KB ceiling (see
 * `lib/proposal-content.ts`'s `validateNoteEncrypted`).
 *
 * Both routes call this with whatever the caller put in
 * `outcome`/`note`/`note_encrypted` (parsed from JSON, so the type is
 * `unknown`) and get back either the validated, trimmed values or a
 * `StructuredError` ready for `errorResponse`.
 */
import type { ProposalOutcome } from './proposal-store';
import type { StructuredError } from './error-envelope';
import { validateNoteEncrypted, type NoteEncrypted } from './proposal-content';

const OUTCOMES: readonly ProposalOutcome[] = ['rejected', 'change_needed', 'replaced'];

export type OutcomeNoteResult =
  | { ok: true; outcome: ProposalOutcome; note?: string; noteEncrypted?: NoteEncrypted }
  | { ok: false; error: StructuredError };

export function validateOutcomeNote(
  outcomeInput: unknown,
  noteInput: unknown,
  noteEncryptedInput?: unknown,
): OutcomeNoteResult {
  if (outcomeInput !== undefined && (typeof outcomeInput !== 'string' || !OUTCOMES.includes(outcomeInput as ProposalOutcome))) {
    return {
      ok: false,
      error: {
        code: 'INVALID_REQUEST',
        message: `outcome must be one of ${OUTCOMES.join(', ')}`,
        field: 'outcome',
        actual: outcomeInput,
      },
    };
  }
  const outcome: ProposalOutcome = (outcomeInput as ProposalOutcome | undefined) ?? 'rejected';

  if (outcome === 'change_needed') {
    const hasNote = noteInput !== undefined;
    const hasEncrypted = noteEncryptedInput !== undefined;
    if (hasNote && hasEncrypted) {
      return {
        ok: false,
        error: { code: 'INVALID_REQUEST', message: 'note and note_encrypted are mutually exclusive — send one or the other', field: 'note' },
      };
    }
    if (hasEncrypted) {
      const r = validateNoteEncrypted(noteEncryptedInput);
      if (!r.ok) return r;
      return { ok: true, outcome, noteEncrypted: r.note };
    }
    if (typeof noteInput !== 'string') {
      return {
        ok: false,
        error: {
          code: 'INVALID_REQUEST',
          message: 'note is required (1-500 chars) when outcome is "change_needed" (or send note_encrypted)',
          field: 'note',
        },
      };
    }
    const trimmed = noteInput.trim();
    if (trimmed.length < 1 || trimmed.length > 500) {
      return {
        ok: false,
        error: {
          code: 'INVALID_REQUEST',
          message: 'note must be 1-500 chars after trimming',
          field: 'note',
          actual: trimmed.length,
        },
      };
    }
    return { ok: true, outcome, note: trimmed };
  }

  // note/note_encrypted only make sense alongside change_needed — any other
  // outcome with either present (even an empty string) is a caller error,
  // not silently dropped.
  if (noteInput !== undefined || noteEncryptedInput !== undefined) {
    return {
      ok: false,
      error: {
        code: 'INVALID_REQUEST',
        message: `note is only allowed when outcome is "change_needed" (got outcome "${outcome}")`,
        field: 'note',
      },
    };
  }

  return { ok: true, outcome };
}
