'use client';

/**
 * PathDomainsTab — deprecated.
 *
 * Execution paths have been removed from the protocol.
 * Domain requirements are now configured at the profile level in ProfileConfigTab.
 * This component is retained as a stub to avoid breaking any existing imports.
 */

export function PathDomainsTab({ groupId: _groupId }: { groupId: string }) {
  return (
    <p className="text-secondary">
      Execution paths have been removed from the protocol.
      Domain requirements are now configured per profile in the Profiles tab.
    </p>
  );
}
