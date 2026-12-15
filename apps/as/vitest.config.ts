import { defineConfig } from 'vitest/config';
import path from 'path';

export default defineConfig({
  test: {
    environment: 'node',
    globals: true,
    // A fresh Postgres database for the whole run (see src/test/global-setup.ts) —
    // there is no in-memory fallback (lib/db.ts): every store needs a real DB.
    globalSetup: ['src/test/global-setup.ts'],
    // Several companies with suveren.ai's values unless a test chooses otherwise (src/test/hosted-defaults.ts).
    setupFiles: ['src/test/hosted-defaults.ts', 'src/test/profile-fixtures.ts'],
    // Test files share ONE Postgres database (not one per file, unlike the old
    // per-process in-memory Maps) and a number of older unit tests call a
    // reset*Store() between tests that now truncates real tables. Running
    // files in parallel against a shared database would let one file's
    // truncate wipe another file's in-flight fixtures — so file-level
    // parallelism is off. Tests within a file still run sequentially as before.
    fileParallelism: false,
    // Only pick up tests inside src/ — excludes e2e/ (Playwright) and scripts/.
    include: ['src/**/*.test.ts', 'src/**/*.spec.ts'],
    // Each test file gets a fresh module registry (important: stores use globalThis
    // singletons keyed by Symbol — tests must reset them between runs).
    isolate: true,
    // Vitest's 5s default is wall-clock, not CPU time. These tests are fast —
    // the whole suite runs in about six seconds — but they sign real Ed25519
    // payloads, and on a busy machine (a CI runner, or a laptop building
    // something in another terminal) a test that normally takes a fifth of a
    // second can wait past 5s for CPU and fail as a timeout. That is red for a
    // reason unrelated to the code, and a suite that goes red for unrelated
    // reasons teaches people to hit re-run instead of looking — which is how
    // the nightly stayed broken for ten days.
    //
    // 15s costs nothing: a genuinely hung test still fails, ten seconds later
    // than before, against a suite that finishes in six.
    testTimeout: 15_000,
    hookTimeout: 30_000,
  },
  // tsconfig says jsx "preserve" (Next compiles JSX itself); tests that render a component need it compiled here.
  oxc: { jsx: { runtime: 'automatic' } },
  resolve: {
    alias: {
      '@': path.resolve(__dirname, './src'),
    },
  },
});
