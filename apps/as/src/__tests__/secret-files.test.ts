import { describe, it, expect, afterAll } from 'vitest';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { applySecretFiles } from '../lib/secret-files';

const dir = mkdtempSync(join(tmpdir(), 'suveren-secret-files-'));
afterAll(() => rmSync(dir, { recursive: true, force: true }));
const file = (name: string, text: string) => { const p = join(dir, name); writeFileSync(p, text); return p; };

describe('applySecretFiles', () => {
  it('reads SUVEREN_DB_URL and SMTP_URL from their files, trimmed', () => {
    const env: Record<string, string | undefined> = {
      SUVEREN_DB_URL_FILE: file('db', 'postgres://u:p@db:5432/x\n'),
      SMTP_URL_FILE: file('smtp', '  smtps://a:b@mail:465  '),
    };
    expect(applySecretFiles(env)).toEqual(['SUVEREN_DB_URL', 'SMTP_URL']);
    expect(env.SUVEREN_DB_URL).toBe('postgres://u:p@db:5432/x');
    expect(env.SMTP_URL).toBe('smtps://a:b@mail:465');
  });
  it('changes nothing when no file is named', () => {
    const env = { SUVEREN_DB_URL: 'postgres://x' };
    expect(applySecretFiles(env)).toEqual([]);
    expect(env.SUVEREN_DB_URL).toBe('postgres://x');
  });
  it('both the value and the file is an error naming both settings, without the value', () => {
    const env = { SUVEREN_DB_URL: 'postgres://secret', SUVEREN_DB_URL_FILE: file('db2', 'postgres://other') };
    expect(() => applySecretFiles(env)).toThrow('Set only one of SUVEREN_DB_URL and SUVEREN_DB_URL_FILE, not both.');
  });
  it('an unreadable or empty file is an error', () => {
    expect(() => applySecretFiles({ SMTP_URL_FILE: join(dir, 'nope') })).toThrow(/Could not read SMTP_URL_FILE .*ENOENT/);
    expect(() => applySecretFiles({ SMTP_URL_FILE: file('empty', '\n') })).toThrow(/is empty/);
  });
});
