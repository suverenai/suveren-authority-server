import type { CumulativeState } from '@/lib/receipts-store';
import type { ProfileLimits } from '@/lib/limits-store';

function UsageBar({ value, max, label, unit }: { value: number; max: number; label: string; unit?: string }) {
  const pct = max > 0 ? Math.min((value / max) * 100, 100) : 0;
  const overLimit = value > max && max > 0;

  return (
    <div className="card" style={{ padding: '1rem' }}>
      <p className="text-secondary text-sm">{label}</p>
      <div className="progress-bar mt-1">
        <div
          className={`progress-fill ${overLimit ? 'progress-danger' : ''}`}
          style={{ width: `${pct}%` }}
        />
      </div>
      <p style={{ fontSize: '0.875rem', marginTop: '0.25rem' }}>
        {max > 0 ? (
          <><strong>{unit === '$' ? `$${value.toLocaleString()}` : value.toLocaleString()}</strong> / {unit === '$' ? `$${max.toLocaleString()}` : max.toLocaleString()}</>
        ) : (
          <span className="text-tertiary">No limit set</span>
        )}
      </p>
    </div>
  );
}

export function UsageSummaryCards({
  cumulative,
  byBound,
  limits,
}: {
  /** Profile-wide figures (every action type): the fallback for a limit with no entry in `byBound`. */
  cumulative: CumulativeState;
  /** Per cumulative bound, over the action types that bound governs (`getCumulativeStateByBound`). */
  byBound?: Record<string, CumulativeState>;
  limits: ProfileLimits;
}) {
  // Build bars from the limits fields using naming conventions
  const bars: { value: number; max: number; label: string; unit?: string }[] = [];

  for (const [key, max] of Object.entries(limits)) {
    if (typeof max !== 'number' || max <= 0) continue;

    const c = byBound?.[key] ?? cumulative;
    const isAmount = key.startsWith('amount') || key.startsWith('spend');
    const unit = isAmount ? '$' : undefined;

    if (key.endsWith('_daily_max')) {
      const label = key.replace(/_daily_max$/, '').replace(/_/g, ' ');
      bars.push({
        value: isAmount ? c.daily_amount : c.daily_count,
        max,
        label: `${label} (today)`,
        unit,
      });
    } else if (key.endsWith('_weekly_max')) {
      const label = key.replace(/_weekly_max$/, '').replace(/_/g, ' ');
      bars.push({
        value: isAmount ? c.weekly_amount : c.weekly_count,
        max,
        label: `${label} (this week)`,
        unit,
      });
    } else if (key.endsWith('_monthly_max')) {
      const label = key.replace(/_monthly_max$/, '').replace(/_/g, ' ');
      bars.push({
        value: isAmount ? c.monthly_amount : c.monthly_count,
        max,
        label: `${label} (this month)`,
        unit,
      });
    } else if (key.endsWith('_max')) {
      const label = key.replace(/_max$/, '').replace(/_/g, ' ');
      bars.push({
        value: 0, // per-transaction limits don't have cumulative state
        max,
        label: `${label} (per transaction)`,
        unit,
      });
    }
  }

  if (bars.length === 0) {
    return null;
  }

  return (
    <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(12rem, 1fr))', gap: '0.75rem', marginBottom: '1.5rem' }}>
      {bars.map((bar, i) => (
        <UsageBar key={i} {...bar} />
      ))}
    </div>
  );
}
