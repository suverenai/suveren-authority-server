import Link from 'next/link';

/**
 * Two-option version filter: "Most recent" (default) | "All versions (N)".
 *
 * Server pages pass `hrefs` (a shareable query param, no JS needed); client
 * components pass `onChange`. Styling reuses the existing btn-sm toggle look
 * from the public catalogue's type filter.
 */
export function VersionFilter({
  showAll,
  total,
  hrefs,
  onChange,
}: {
  showAll: boolean;
  total: number;
  hrefs?: { latest: string; all: string };
  onChange?: (showAll: boolean) => void;
}) {
  const options = [
    { all: false, label: 'Most recent' },
    { all: true, label: `All versions (${total})` },
  ];

  return (
    <div className="flex gap-2 mb-2" role="group" aria-label="Profile versions">
      {options.map((o) => {
        const active = o.all === showAll;
        const className = `btn btn-sm ${active ? 'btn-primary' : 'btn-secondary'}`;
        return hrefs ? (
          <Link
            key={o.label}
            href={o.all ? hrefs.all : hrefs.latest}
            className={className}
            aria-current={active ? 'true' : undefined}
          >
            {o.label}
          </Link>
        ) : (
          <button
            key={o.label}
            type="button"
            className={className}
            aria-pressed={active}
            onClick={() => onChange?.(o.all)}
          >
            {o.label}
          </button>
        );
      })}
    </div>
  );
}
