/**
 * The self-hosted scheduler (step 7): real Postgres (the suite's shared database), real timers, no mocks.
 */
import { describe, it, expect, beforeEach, afterEach, vi } from 'vitest';
import { Client } from 'pg';
import { sql } from 'kysely';
import { getDb } from '../lib/db';
import { SCHEDULER_JOBS, runJobOnce, startScheduler, jobLockKey, newHeartbeat, HEARTBEAT_MS, type SchedulerJob } from '../selfhost/scheduler';

const url = () => process.env.SUVEREN_DB_URL!;

describe('the job list', () => {
  it('announces itself on one line with the intervals', () => {
    const lines: string[] = [];
    startScheduler({ jobs: SCHEDULER_JOBS, firstRunDelayMs: 3_600_000, log: (l) => lines.push(l) }).stop();
    expect(lines).toEqual(['[scheduler] started: housekeeping every 60 s, proposal-retention every 60 s, push-flush every 60 s, live-events-prune every 60 s']);
  });

  it('runs every job once a minute, in this order', () => {
    expect(SCHEDULER_JOBS.map((j) => [j.name, j.everyMs])).toEqual([
      ['housekeeping', 60_000],
      ['proposal-retention', 60_000],
      ['push-flush', 60_000],
      ['live-events-prune', 60_000],
    ]);
  });
});

describe('runJobOnce', () => {
  beforeEach(async () => {
    await sql`delete from rate_limit_buckets`.execute(getDb());
  });
  afterEach(() => vi.unstubAllEnvs());

  it('housekeeping deletes an expired rate-limit row directly (no HTTP) and, because it changed something, logs one line', async () => {
    const now = Math.floor(Date.now() / 1000);
    await sql`insert into rate_limit_buckets (key, bucket, count, expires_at) values ('ip:1.2.3.4', 1, 1, ${now - 100}), ('ip:5.6.7.8', 2, 1, ${now + 1000})`.execute(getDb());
    const lines: string[] = [];
    const r = await runJobOnce(SCHEDULER_JOBS[0], 0, (l) => lines.push(l));
    expect(r).toBe('ok');
    expect(lines).toHaveLength(1);
    expect(lines[0]).toMatch(/^\[scheduler\] housekeeping ok in \d+ ms: rate_limit_buckets=1 pending_registrations=0 resend_cooldowns=0 waitlist_entries=0$/);
    const left = await sql<{ key: string }>`select key from rate_limit_buckets`.execute(getDb());
    expect(left.rows.map((x) => x.key)).toEqual(['ip:5.6.7.8']);
  });

  it('a run that finds nothing to do logs nothing (housekeeping, proposal-retention, push-flush)', async () => {
    vi.stubEnv('SUVEREN_DEVICE_KEYS', 'off');
    const lines: string[] = [];
    expect(await runJobOnce(SCHEDULER_JOBS[0], 0, (l) => lines.push(l))).toBe('ok');
    expect(await runJobOnce(SCHEDULER_JOBS[1], 1, (l) => lines.push(l))).toBe('ok');
    expect(await runJobOnce(SCHEDULER_JOBS[2], 2, (l) => lines.push(l))).toBe('ok');
    expect(lines).toEqual([]);
  });

  it('proposal-retention with nothing due reports zero and no change', async () => {
    vi.stubEnv('SUVEREN_DEVICE_KEYS', 'on');
    const r = await SCHEDULER_JOBS[1].run();
    expect(r.summary).toBe('content=0 backstop=0 passkey_requests=0');
    expect(r.changed).toBe(false);
  });

  it('the live-event prune is off (not run) without SUVEREN_LIVE_EVENTS, and runs (quietly) with it', async () => {
    const lines: string[] = [];
    vi.stubEnv('SUVEREN_LIVE_EVENTS', '');
    const beat = newHeartbeat();
    expect(await runJobOnce(SCHEDULER_JOBS[3], 3, (l) => lines.push(l), beat)).toBe('off');
    expect(beat.runs).toBe(0);
    vi.stubEnv('SUVEREN_LIVE_EVENTS', 'on');
    expect(await runJobOnce(SCHEDULER_JOBS[3], 3, (l) => lines.push(l), beat)).toBe('ok');
    expect(beat.runs).toBe(1);
    expect(lines).toEqual([]);
  });

  it('skips the run while another connection holds the job lock, and runs after it is released', async () => {
    let calls = 0;
    const job: SchedulerJob = { name: 'probe', everyMs: 1000, run: async () => { calls++; return { summary: 'x=1', changed: true }; } };
    const other = new Client({ connectionString: url() });
    await other.connect();
    try {
      await other.query('begin');
      await other.query('select pg_advisory_xact_lock($1::bigint)', [jobLockKey(7)]);
      const lines: string[] = [];
      expect(await runJobOnce(job, 7, (l) => lines.push(l))).toBe('skipped');
      expect(calls).toBe(0);
      expect(lines).toEqual([]);
      // A different job has its own lock.
      expect(await runJobOnce(job, 8, () => {})).toBe('ok');
      await other.query('commit');
      expect(await runJobOnce(job, 7, () => {})).toBe('ok');
      expect(calls).toBe(2);
    } finally {
      await other.end();
    }
  });

  it('while a run holds the lock, a second run of the same job (another instance) is skipped', async () => {
    let release!: () => void;
    const gate = new Promise<void>((r) => { release = r; });
    let entered!: () => void;
    const inside = new Promise<void>((r) => { entered = r; });
    const slow: SchedulerJob = { name: 'slow', everyMs: 1000, run: async () => { entered(); await gate; return { summary: 'done', changed: false }; } };
    const first = runJobOnce(slow, 9, () => {});
    await inside;
    expect(await runJobOnce(slow, 9, () => {})).toBe('skipped');
    release();
    expect(await first).toBe('ok');
  });

  it('a failing job is logged on one line, does not throw, and releases its lock', async () => {
    const bad: SchedulerJob = { name: 'bad', everyMs: 1000, run: async () => { throw new Error('boom'); } };
    const lines: string[] = [];
    expect(await runJobOnce(bad, 5, (l) => lines.push(l))).toBe('failed');
    expect(lines).toHaveLength(1);
    expect(lines[0]).toMatch(/^\[scheduler\] bad failed after \d+ ms: boom$/);
    const good: SchedulerJob = { name: 'good', everyMs: 1000, run: async () => ({ summary: 'ok=1', changed: false }) };
    expect(await runJobOnce(good, 5, () => {})).toBe('ok');
  });
});

describe('heartbeat', () => {
  const quiet: SchedulerJob = { name: 'quiet', everyMs: 1000, run: async () => ({ summary: 'n=0', changed: false }) };

  it('one alive line per hour per job, counting the runs; nothing in between', async () => {
    let t = 1_000_000;
    const beat = newHeartbeat(t);
    const lines: string[] = [];
    for (let i = 0; i < 59; i++) {
      t += 60_000;
      await runJobOnce(quiet, 4, (l) => lines.push(l), beat, () => t);
    }
    expect(lines).toEqual([]);
    t += 60_000;
    await runJobOnce(quiet, 4, (l) => lines.push(l), beat, () => t);
    expect(lines).toEqual(['[scheduler] quiet alive: 60 runs, nothing to do']);
    t += 60_000;
    await runJobOnce(quiet, 4, (l) => lines.push(l), beat, () => t);
    expect(lines).toHaveLength(1);
    expect(HEARTBEAT_MS).toBe(3_600_000);
  });

  it('a run that changed something is logged at once and counted in the next heartbeat; a failure is logged at once', async () => {
    let t = 0;
    const beat = newHeartbeat(t);
    const lines: string[] = [];
    const busy: SchedulerJob = { name: 'busy', everyMs: 1000, run: async () => ({ summary: 'rows=3', changed: true }) };
    await runJobOnce(busy, 4, (l) => lines.push(l), beat, () => t);
    expect(lines).toEqual(['[scheduler] busy ok in 0 ms: rows=3']);
    const bad: SchedulerJob = { name: 'bad', everyMs: 1000, run: async () => { throw new Error('boom'); } };
    await runJobOnce(bad, 4, (l) => lines.push(l), beat, () => t);
    expect(lines[1]).toBe('[scheduler] bad failed after 0 ms: boom');
    t = HEARTBEAT_MS;
    await runJobOnce(quiet, 4, (l) => lines.push(l), beat, () => t);
    expect(lines[2]).toBe('[scheduler] quiet alive: 3 runs, 1 changed something');
  });
});

describe('startScheduler (real timers)', () => {
  it('runs each job repeatedly, never overlaps itself, and stops', async () => {
    let active = 0;
    let maxActive = 0;
    let runs = 0;
    const job: SchedulerJob = {
      name: 'tick', everyMs: 40,
      run: async () => { active++; maxActive = Math.max(maxActive, active); runs++; await new Promise((r) => setTimeout(r, 70)); active--; return { summary: `n=${runs}`, changed: true }; },
    };
    const lines: string[] = [];
    const s = startScheduler({ jobs: [job], firstRunDelayMs: 20, log: (l) => lines.push(l) });
    expect(lines[0]).toBe('[scheduler] started: tick every 40 ms');
    await new Promise((r) => setTimeout(r, 450));
    s.stop();
    await new Promise((r) => setTimeout(r, 150));
    const after = runs;
    expect(after).toBeGreaterThanOrEqual(3);
    expect(maxActive).toBe(1);
    expect(lines.filter((l) => /^\[scheduler\] tick ok in \d+ ms: n=\d+$/.test(l)).length).toBe(after);
    await new Promise((r) => setTimeout(r, 200));
    expect(runs).toBe(after);
  });
});
