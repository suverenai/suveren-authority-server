/**
 * In-process scheduler for the self-hosted image (started by start.js after the servers listen).
 *
 * The hosted edition on Vercel has no cron at all (vercel.json has none; `api/push/flush` is a manual,
 * secret-protected route): its expiries are applied lazily by the requests that come in. A self-hosted
 * server with no traffic would never clean up, so these jobs run on a timer here, calling the same functions
 * directly (no HTTP, no secret):
 *
 *   housekeeping       housekeeping.ts: expired rate-limit rows (hold caller IPs), unconfirmed registrations,
 *                      resend cooldowns, waitlist keep times. Same step as the lazy sweep (once a minute).
 *   proposal-retention proposal-retention.ts applyProposalRetention: content of ended proposals, the backstop,
 *                      old passkey requests. A no-op with device keys off. Same step as the lazy sweep.
 *   push-flush         push.ts flushHeldNotifications: notifications held after a failed send. A no-op without
 *                      device keys or a VAPID key.
 *   live-events-prune  live-events.ts pruneLog: only with SUVEREN_LIVE_EVENTS on.
 *
 * Every job runs once a minute (the interval the lazy sweeps already use), first run shortly after start.
 *
 * One instance runs a job at a time: each run takes a Postgres advisory lock (a transaction-scoped one, held on a
 * dedicated connection while the job runs, as db.ts does for migrations) and skips the run when another instance
 * holds it. Compose runs one replica; the lock keeps a second one from running the same job at the same moment.
 * It does not stop a second replica from running the job a few seconds after the first: every job is idempotent.
 *
 * Logging: a run is logged only when it changed something or failed, plus one heartbeat line per job per hour
 * (`[scheduler] <job> alive: N runs, nothing to do`) so a quiet log still shows the job is running. A skipped run
 * (another instance holds the lock) is counted, not logged. A failing job is logged and tried again at the next
 * interval; it never stops the others.
 */
import { getPool } from '../lib/db';
import { deleteExpiredRateLimitBuckets, deleteExpiredRegistrations } from '../lib/housekeeping';
import { applyProposalRetention } from '../lib/device-keys/proposal-retention';
import { flushHeldNotifications } from '../lib/device-keys/push';
import { liveEventsEnabled, pruneLog } from '../lib/live-events';

export interface SchedulerJob {
  name: string;
  everyMs: number;
  /** Skipped (not logged as a run) when it returns false: the feature is off in this install. */
  enabled?: () => boolean;
  /** `summary` is a short "key=value" text for the log line; `changed` is true when the run deleted or sent something. */
  run: () => Promise<JobResult>;
}

export interface JobResult {
  summary: string;
  changed: boolean;
}

/** Counts since the last heartbeat line of one job. */
export interface Heartbeat {
  runs: number;
  changed: number;
  since: number;
}

/** One heartbeat line per job per hour. */
export const HEARTBEAT_MS = 60 * 60_000;

export function newHeartbeat(now: number = Date.now()): Heartbeat {
  return { runs: 0, changed: 0, since: now };
}

const MINUTE = 60_000;
/** First run this long after start, so the servers are up and a start-up failure is not mixed with job output. */
export const FIRST_RUN_DELAY_MS = 10_000;
/** Base of the per-job lock keys (job index added); distinct from the migration lock key in db.ts. */
const LOCK_BASE = 5_390_212_004_553_000n;

/** The advisory-lock key of job number `index` (exported for the test that holds it from another connection). */
export function jobLockKey(index: number): string {
  return (LOCK_BASE + BigInt(index)).toString();
}

export const SCHEDULER_JOBS: SchedulerJob[] = [
  {
    name: 'housekeeping',
    everyMs: MINUTE,
    async run() {
      const buckets = await deleteExpiredRateLimitBuckets();
      const r = await deleteExpiredRegistrations();
      return {
        summary: `rate_limit_buckets=${buckets} pending_registrations=${r.pending} resend_cooldowns=${r.cooldowns} waitlist_entries=${r.waitlist}`,
        changed: buckets + r.pending + r.cooldowns + r.waitlist > 0,
      };
    },
  },
  {
    name: 'proposal-retention',
    everyMs: MINUTE,
    async run() {
      const r = await applyProposalRetention();
      return {
        summary: `content=${r.content} backstop=${r.backstop} passkey_requests=${r.passkeyRequests}`,
        changed: r.content + r.backstop + r.passkeyRequests > 0,
      };
    },
  },
  {
    name: 'push-flush',
    everyMs: MINUTE,
    async run() {
      const sent = await flushHeldNotifications();
      return { summary: `sent=${sent}`, changed: sent > 0 };
    },
  },
  {
    name: 'live-events-prune',
    everyMs: MINUTE,
    enabled: liveEventsEnabled,
    async run() {
      // pruneLog throttles itself to one run a minute per process and never throws; the timer may fire a few
      // milliseconds early, so the time is nudged past that throttle.
      await pruneLog(Date.now() + 1_000);
      return { summary: 'done', changed: false };
    },
  },
];

type Log = (line: string) => void;

/** Runs `fn` while holding job lock `index`; returns undefined (fn not run) when another instance holds it. */
export async function withJobLock<T>(index: number, fn: () => Promise<T>): Promise<{ ran: true; value: T } | { ran: false }> {
  const client = await getPool().connect();
  let opened = false;
  try {
    await client.query('begin');
    opened = true;
    const { rows } = await client.query<{ got: boolean }>('select pg_try_advisory_xact_lock($1::bigint) as got', [jobLockKey(index)]);
    if (!rows[0]?.got) return { ran: false };
    const value = await fn();
    return { ran: true, value };
  } finally {
    if (opened) await client.query('commit').catch(() => {});
    client.release();
  }
}

/**
 * One run of one job, with the lock. Logs only a run that changed something or failed, and one heartbeat line
 * once `HEARTBEAT_MS` has passed since the last one. Exported for tests.
 */
export async function runJobOnce(
  job: SchedulerJob,
  index: number,
  log: Log = console.log,
  beat: Heartbeat = newHeartbeat(),
  now: () => number = Date.now,
): Promise<'ok' | 'skipped' | 'failed' | 'off'> {
  if (job.enabled && !job.enabled()) return 'off';
  const t0 = now();
  let outcome: 'ok' | 'skipped' | 'failed';
  try {
    const r = await withJobLock(index, job.run);
    if (!r.ran) {
      outcome = 'skipped';
    } else {
      outcome = 'ok';
      if (r.value.changed) {
        beat.changed++;
        log(`[scheduler] ${job.name} ok in ${now() - t0} ms: ${r.value.summary}`);
      }
    }
  } catch (e) {
    outcome = 'failed';
    log(`[scheduler] ${job.name} failed after ${now() - t0} ms: ${e instanceof Error ? e.message : String(e)}`);
  }
  beat.runs++;
  if (now() - beat.since >= HEARTBEAT_MS) {
    log(`[scheduler] ${job.name} alive: ${beat.runs} runs, ${beat.changed === 0 ? 'nothing to do' : `${beat.changed} changed something`}`);
    beat.runs = 0;
    beat.changed = 0;
    beat.since = now();
  }
  return outcome;
}

export interface SchedulerOptions {
  jobs?: SchedulerJob[];
  firstRunDelayMs?: number;
  log?: Log;
  /** Clock for the hourly heartbeat (tests). */
  now?: () => number;
}

/** Starts the timers. Returns `stop()`. Timers are unref'd: they never keep a process alive on their own. */
export function startScheduler(opts: SchedulerOptions = {}): { stop: () => void } {
  const jobs = opts.jobs ?? SCHEDULER_JOBS;
  const log = opts.log ?? console.log;
  const now = opts.now ?? Date.now;
  const timers: NodeJS.Timeout[] = [];
  let stopped = false;
  jobs.forEach((job, index) => {
    let running = false;
    const beat = newHeartbeat(now());
    const tick = async () => {
      if (stopped || running) return;
      running = true;
      try {
        await runJobOnce(job, index, log, beat, now);
      } finally {
        running = false;
      }
    };
    const first = setTimeout(() => {
      void tick();
      const every = setInterval(() => void tick(), job.everyMs);
      every.unref();
      timers.push(every);
    }, (opts.firstRunDelayMs ?? FIRST_RUN_DELAY_MS) + index * 250);
    first.unref();
    timers.push(first);
  });
  log(`[scheduler] started: ${jobs.map((j) => `${j.name} every ${j.everyMs >= 1000 ? `${Math.round(j.everyMs / 1000)} s` : `${j.everyMs} ms`}`).join(', ')}`);
  return {
    stop() {
      stopped = true;
      for (const t of timers) { clearTimeout(t); clearInterval(t); }
    },
  };
}
