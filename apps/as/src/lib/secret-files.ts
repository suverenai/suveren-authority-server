/**
 * `<NAME>_FILE` settings for secrets that arrive as files (Docker/Compose secrets, a secret-store mount), the same
 * pattern as SUVEREN_SIGNING_KEY_FILE and SUVEREN_VAPID_PRIVATE_KEY_FILE. Self-hosted start and the `suveren-as`
 * command call this once, before anything reads the environment; hosted never does.
 *
 * Setting both NAME and NAME_FILE is an error (which one counts would be a guess). The file's text, trimmed of
 * surrounding whitespace, becomes the value of NAME in this process; an unreadable or empty file is an error.
 * Values are never printed.
 */
import { readFileSync } from 'node:fs';

/** The settings that can be given as a file (the signing and push keys have their own `_FILE` readers). */
export const SECRET_FILE_SETTINGS = ['SUVEREN_DB_URL', 'SMTP_URL'] as const;

export function applySecretFiles(env: Record<string, string | undefined> = process.env): string[] {
  const applied: string[] = [];
  for (const name of SECRET_FILE_SETTINGS) {
    const fileVar = `${name}_FILE`;
    const file = env[fileVar]?.trim();
    if (!file) continue;
    if (env[name]) throw new Error(`Set only one of ${name} and ${fileVar}, not both.`);
    let text: string;
    try {
      text = readFileSync(file, 'utf8').trim();
    } catch (err) {
      throw new Error(`Could not read ${fileVar} (${file}): ${(err as NodeJS.ErrnoException).code ?? 'read error'}`);
    }
    if (!text) throw new Error(`${fileVar} (${file}) is empty.`);
    env[name] = text;
    applied.push(name);
  }
  return applied;
}
