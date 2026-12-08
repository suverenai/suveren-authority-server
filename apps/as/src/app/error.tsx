'use client';

import { useEffect } from 'react';

/**
 * Route-level error boundary.
 *
 * Without one, an unhandled render error shows Next's default screen. This also
 * keeps the failure visible rather than silently degraded — the same rule the
 * enforcement path follows: fail closed, and say so.
 *
 * Plain `<a>`, not `next/link`, for "/" — that route lives in apps/web now
 * (split-plan Commit C), a different app/deployment.
 */
export default function Error({
  error,
  reset,
}: {
  error: Error & { digest?: string };
  reset: () => void;
}) {
  useEffect(() => {
    console.error(error);
  }, [error]);

  return (
    <main className="container">
      <div className="page-header">
        <h1>Something went wrong</h1>
        <p>The page could not be rendered.</p>
      </div>
      <div className="prose">
        <p>
          <button type="button" className="btn btn-sm btn-secondary" onClick={reset}>
            Try again
          </button>
        </p>
        <p>
          If it keeps happening, <a href="/">start from the homepage</a>.
          {error.digest && (
            <>
              {' '}
              Reference: <code>{error.digest}</code>
            </>
          )}
        </p>
      </div>
    </main>
  );
}
