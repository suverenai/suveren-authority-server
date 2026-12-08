import { permanentRedirect } from 'next/navigation';

/**
 * Redirect for bookmarks (v0.7 wire switch, Group B): moved to
 * /dashboard/mandates.
 */
export default function AttestationsRedirect() {
  permanentRedirect('/dashboard/mandates');
}
