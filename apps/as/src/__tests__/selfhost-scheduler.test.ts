/**
 * The self-hosted scheduler (step 7): real Postgres (the suite's shared database), real timers, no mocks.
 */
import { describe, it, expect, beforeEach, afterEach, vi } from 'vitest';
import { Client } from 'pg';
import { sql } from 'kysely';
import { getDb } from '../lib/db';
import { SCHEDULER_JOBS, runJobOnce, startScheduler, jobLockKey, type SchedulerJob } from '../selfhost/scheduler';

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

  it('housekeeping deletes an expired rate-limit row directly (no HTTP) and logs one line', async () => {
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

  it('proposal-retention and push-flush run as no-ops with device keys off, one line each', async () => {
    vi.stubEnv('SUVEREN_DEVICE_KEYS', 'off');
    const lines: string[] = [];
    expect(await runJobOnce(SCHEDULER_JOBS[1], 1, (l) => lines.push(l))).toBe('ok');
    expect(await runJobOnce(SCHEDULER_JOBS[2], 2, (l) => lines.push(l))).toBe('ok');
    expect(lines[0]).toMatch(/^\[scheduler\] proposal-retention ok in \d+ ms: content=0 backstop=0 passkey_requests=0$/);
    expect(lines[1]).toMatch(/^\[scheduler\] push-flush ok in \d+ ms: sent=0$/);
  });

  it('the live-event prune is off (not run, not logged) without SUVEREN_LIVE_EVENTS, and runs with it', async () => {
    const lines: string[] = [];
    vi.stubEnv('SUVEREN_LIVE_EVENTS', '');
    expect(await runJobOnce(SCHEDULER_JOBS[3], 3, (l) => lines.push(l))).toBe('off');
    expect(lines).toEqual([]);
    vi.stubEnv('SUVEREN_LIVE_EVENTS', 'on');
    expect(await runJobOnce(SCHEDULER_JOBS[3], 3, (l) => lines.push(l))).toBe('ok');
    expect(lines[0]).toMatch(/^\[scheduler\] live-events-prune ok in \d+ ms: done$/);
  });

  it('skips the run while another connection holds the job lock, and runs after it is released', async () => {
    let calls = 0;
    const job: SchedulerJob = { name: 'probe', everyMs: 1000, run: async () => { calls++; return 'x=1'; } };
    const other = new Client({ connectionString: url() });
    await other.connect();
    try {
      await other.query('begin');
      await other.query('select pg_advisory_xact_lock($1::bigint)', [jobLockKey(7)]);
      const lines: string[] = [];
      expect(await runJobOnce(job, 7, (l) => lines.push(l))).toBe('skipped');
      expect(calls).toBe(0);
      expect(lines).toEqual(['[scheduler] probe skipped: another instance is running it']);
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
    const slow: SchedulerJob = { name: 'slow', everyMs: 1000, run: async () => { entered(); await gate; return 'done'; } };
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
    const good: SchedulerJob = { name: 'good', everyMs: 1000, run: async () => 'ok=1' };
    expect(await runJobOnce(good, 5, () => {})).toBe('ok');
  });
});

describe('startScheduler (real timers)', () => {
  it('runs each job repeatedly, never overlaps itself, and stops', async () => {
    let active = 0;
    let maxActive = 0;
    let runs = 0;
    const job: SchedulerJob = {
      name: 'tick', everyMs: 40,
      run: async () => { active++; maxActive = Math.max(maxActive, active); runs++; await new Promise((r) => setTimeout(r, 70)); active--; return `n=${runs}`; },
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
