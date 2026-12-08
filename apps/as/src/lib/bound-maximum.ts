/**
 * A profile may declare a ceiling on what a mandate can grant for a numeric
 * bound — `boundsSchema.fields.<name>.maximum` (first used by reporting@0.2:
 * `read_max_age_days`, maximum 366). The mandate editor caps its input and the
 * gateway caps the value when it reads it, but both sit on the requester's
 * side: a crafted attest request could still ask the AS to sign more. The AS
 * is the one place that cannot be bypassed, so it refuses here.
 *
 * Schema-driven: no field names in code. `maximum` is read untyped because the
 * published hap-core type does not declare it yet (hap-core branch
 * feat/bound-maximum adds it).
 */
export interface BoundAboveMaximum {
  field: string;
  maximum: number;
  requested: number;
}

export function findBoundAboveMaximum(
  profile: { boundsSchema?: { fields?: Record<string, unknown> } },
  bounds: Record<string, unknown>,
): BoundAboveMaximum | null {
  const fields = profile.boundsSchema?.fields ?? {};
  for (const [field, def] of Object.entries(fields)) {
    const maximum = (def as { maximum?: unknown } | undefined)?.maximum;
    if (typeof maximum !== 'number' || !Number.isFinite(maximum)) continue;
    if (!(field in bounds)) continue;
    const raw = bounds[field];
    const requested = typeof raw === 'number' ? raw : Number(raw);
    // A value that is not a number cannot be shown to be within the ceiling.
    if (!Number.isFinite(requested) || requested > maximum) {
      return { field, maximum, requested };
    }
  }
  return null;
}
