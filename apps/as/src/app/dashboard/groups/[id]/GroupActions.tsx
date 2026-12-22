'use client';

import { useState } from 'react';
import { useRouter } from 'next/navigation';

/**
 * DRAFT (the owner chooses the words; options in the pull request): shown when the team changes its people with a signed member list.
 * The Authority Server refuses the click (LIST_REQUIRED) because only the admin's own gateway can sign the removal.
 */
export const LIST_REQUIRED_TEXT = 'This team removes people on your Suveren Gateway, on the Team page, with your own confirmation. Nothing was changed here.';

export function GroupActions({
  groupId,
  userId,
  isAdmin,
  memberStatus,
  isSelf,
  isOrphan,
  listed,
}: {
  groupId: string;
  userId: string;
  isAdmin: boolean;
  memberStatus: 'active' | 'disabled';
  isSelf: boolean;
  /** True when the user record no longer exists (account was deleted). */
  isOrphan?: boolean;
  /** True when the team's signed member list names this person: only the admin's gateway removes them (a signed list). */
  listed?: boolean;
}) {
  const [loading, setLoading] = useState(false);
  // The refusal's words, shown beside the button (a refused click used to do nothing at all).
  const [refusal, setRefusal] = useState<string | null>(null);
  const router = useRouter();

  /** The answer of a refused change: a team with a signed member list changes people on the admin's gateway, not here. */
  async function refusalOf(res: Response): Promise<string> {
    const body = (await res.json().catch(() => ({}))) as { code?: string; error?: string };
    if (body.code === 'LIST_REQUIRED') return LIST_REQUIRED_TEXT;
    return body.error ?? 'This did not work. Nothing was changed.';
  }

  async function disableMember() {
    if (!confirm('Disable this member? This will revoke their team authorizations and reject their pending proposals. They cannot rejoin without reactivation.')) return;
    setLoading(true);
    try {
      setRefusal(null);
      const res = await fetch(`/api/groups/${groupId}/members/${userId}/disable`, {
        method: 'POST',
      });
      if (res.ok) {
        router.refresh();
      } else {
        setRefusal(await refusalOf(res));
      }
    } finally {
      setLoading(false);
    }
  }

  async function reactivateMember() {
    setLoading(true);
    try {
      setRefusal(null);
      const res = await fetch(`/api/groups/${groupId}/members/${userId}/reactivate`, {
        method: 'POST',
      });
      if (res.ok) {
        router.refresh();
      } else {
        setRefusal(await refusalOf(res));
      }
    } finally {
      setLoading(false);
    }
  }

  async function purgeOrphan() {
    if (!confirm('Remove this orphaned membership from the team? The user account no longer exists, so this just cleans up the row.')) return;
    setLoading(true);
    try {
      const res = await fetch(`/api/groups/${groupId}/members/${userId}`, {
        method: 'DELETE',
      });
      if (res.ok) {
        router.refresh();
      }
    } finally {
      setLoading(false);
    }
  }

  // isSelf = the current admin viewing their own row — no disable/reactivate actions
  if (isSelf) {
    return null;
  }

  // Admin's own row shows nothing (they must use admin-transfer to leave)
  if (isAdmin) {
    return null;
  }

  // Orphan: user account is gone. The only sensible action is to purge the
  // membership row. Disable/Reactivate are meaningless for an account that
  // no longer exists.
  if (isOrphan) {
    return (
      <button
        onClick={purgeOrphan}
        className="btn btn-sm btn-danger"
        disabled={loading}
      >
        Remove from team
      </button>
    );
  }

  // A person the signed member list names changes with a new signed list, made on the admin's gateway. No button here that would be refused.
  if (listed) {
    return <p data-testid="member-listed-note" className="text-sm">{LIST_REQUIRED_TEXT}</p>;
  }

  return (
    <div className="flex gap-1">
      {refusal && <p role="alert" data-testid="member-refusal" className="text-sm text-danger">{refusal}</p>}
      {memberStatus === 'active' && (
        <button
          onClick={disableMember}
          className="btn btn-sm btn-danger"
          disabled={loading}
        >
          Disable
        </button>
      )}
      {memberStatus === 'disabled' && (
        <button
          onClick={reactivateMember}
          className="btn btn-sm btn-secondary"
          disabled={loading}
        >
          Reactivate
        </button>
      )}
    </div>
  );
}
