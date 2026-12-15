'use client';

import { useState } from 'react';
import { useRouter } from 'next/navigation';

interface MemberOption {
  userId: string;
  name: string;
}

function AdminTransferSection({
  groupId,
  eligibleMembers,
}: {
  groupId: string;
  eligibleMembers: MemberOption[];
}) {
  const router = useRouter();
  const [selectedUserId, setSelectedUserId] = useState(
    eligibleMembers.length > 0 ? eligibleMembers[0].userId : '',
  );
  const [transferring, setTransferring] = useState(false);
  const [error, setError] = useState('');

  async function handleTransfer() {
    if (!selectedUserId) return;
    setTransferring(true);
    setError('');

    try {
      const res = await fetch(`/api/groups/${groupId}/admin-transfer`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ newAdminUserId: selectedUserId }),
      });

      if (!res.ok) {
        const body = await res.json().catch(() => ({}));
        setError(body.error || 'Failed to transfer admin');
        return;
      }

      // After transfer the current user is no longer admin — reload the page
      router.refresh();
    } catch {
      setError('Network error');
    } finally {
      setTransferring(false);
    }
  }

  return (
    <div className="card" style={{ marginBottom: '1.5rem' }}>
      <h3 style={{ marginBottom: '0.5rem' }}>Transfer Admin</h3>
      <p className="text-secondary text-sm" style={{ marginBottom: '0.75rem' }}>
        Transfer admin rights to another active member. After transfer, you become a regular member
        and lose access to admin actions.
      </p>

      {eligibleMembers.length === 0 ? (
        <p className="text-secondary text-sm">
          No other active members to transfer admin to. Add members to the team first.
        </p>
      ) : (
        <>
          <div className="form-group" style={{ marginBottom: '0.75rem' }}>
            <label
              htmlFor="transfer-member-select"
              className="text-sm"
              style={{ display: 'block', marginBottom: '0.25rem' }}
            >
              New admin
            </label>
            <select
              id="transfer-member-select"
              className="form-input"
              value={selectedUserId}
              onChange={(e) => setSelectedUserId(e.target.value)}
              disabled={transferring}
              style={{ width: '100%' }}
            >
              {eligibleMembers.map((m) => (
                <option key={m.userId} value={m.userId}>
                  {m.name}
                </option>
              ))}
            </select>
          </div>

          {error && (
            <div className="alert alert-danger" style={{ marginBottom: '0.75rem' }}>
              {error}
            </div>
          )}

          <button
            className="btn btn-secondary"
            onClick={handleTransfer}
            disabled={!selectedUserId || transferring}
          >
            {transferring ? 'Transferring…' : 'Transfer Admin'}
          </button>
        </>
      )}
    </div>
  );
}

export function DeleteGroupForm({
  groupId,
  groupName,
  eligibleTransferMembers = [],
  allowDelete = true,
}: {
  groupId: string;
  groupName: string;
  eligibleTransferMembers?: MemberOption[];
  /** false on a self-hosted server: accounts are team only and its team is never deleted. */
  allowDelete?: boolean;
}) {
  const router = useRouter();
  const [confirmation, setConfirmation] = useState('');
  const [error, setError] = useState('');
  const [deleting, setDeleting] = useState(false);

  const expected = `Delete team ${groupName}`;
  const isValid = confirmation === expected;

  async function handleDelete() {
    if (!isValid) return;

    setDeleting(true);
    setError('');

    try {
      const res = await fetch(`/api/groups/${groupId}`, {
        method: 'DELETE',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ confirmation }),
      });

      if (!res.ok) {
        const body = await res.json().catch(() => ({}));
        setError(body.error || 'Failed to delete team');
        setDeleting(false);
        return;
      }

      router.push('/dashboard/groups');
    } catch {
      setError('Network error');
      setDeleting(false);
    }
  }

  return (
    <>
      {/* Admin transfer — always shown so the admin can hand off before or instead of deleting */}
      <AdminTransferSection groupId={groupId} eligibleMembers={eligibleTransferMembers} />

      {/* Delete form */}
      {allowDelete && (
      <div className="card" style={{ borderColor: 'var(--text-danger, #dc2626)', borderWidth: '1px', borderStyle: 'solid' }}>
        <p className="text-secondary" style={{ marginBottom: '1rem' }}>
          This removes all members, domain assignments, limits, and path configurations. This action cannot be undone.
        </p>

        <div className="form-group" style={{ marginBottom: '0.75rem' }}>
          <label className="text-sm text-secondary" style={{ display: 'block', marginBottom: '0.25rem' }}>
            Type <strong>{expected}</strong> to confirm
          </label>
          <input
            type="text"
            className="form-input"
            value={confirmation}
            onChange={(e) => setConfirmation(e.target.value)}
            placeholder={expected}
            disabled={deleting}
            style={{ width: '100%' }}
          />
        </div>

        {error && (
          <div className="alert alert-danger" style={{ marginBottom: '0.75rem' }}>
            {error}
          </div>
        )}

        <button
          className="btn btn-danger"
          onClick={handleDelete}
          disabled={!isValid || deleting}
        >
          {deleting ? 'Deleting...' : 'Delete Team'}
        </button>
      </div>
      )}
    </>
  );
}
