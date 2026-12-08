'use client';

import { useState } from 'react';
import { useRouter } from 'next/navigation';

export function GroupActions({
  groupId,
  userId,
  isAdmin,
  memberStatus,
  isSelf,
  isOrphan,
}: {
  groupId: string;
  userId: string;
  isAdmin: boolean;
  memberStatus: 'active' | 'disabled';
  isSelf: boolean;
  /** True when the user record no longer exists (account was deleted). */
  isOrphan?: boolean;
}) {
  const [loading, setLoading] = useState(false);
  const router = useRouter();

  async function disableMember() {
    if (!confirm('Disable this member? This will revoke their team authorizations and reject their pending proposals. They cannot rejoin without reactivation.')) return;
    setLoading(true);
    try {
      const res = await fetch(`/api/groups/${groupId}/members/${userId}/disable`, {
        method: 'POST',
      });
      if (res.ok) {
        router.refresh();
      }
    } finally {
      setLoading(false);
    }
  }

  async function reactivateMember() {
    setLoading(true);
    try {
      const res = await fetch(`/api/groups/${groupId}/members/${userId}/reactivate`, {
        method: 'POST',
      });
      if (res.ok) {
        router.refresh();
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

  return (
    <div className="flex gap-1">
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
