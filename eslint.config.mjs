// Deliberately narrow: only React's rules of hooks. A hook after an early
// return compiles and typechecks, then crashes the page at runtime (React
// #310) — that took down the team Profiles tab (#92). This catches the whole
// class before merge. Add rules here only when a bug class earns it.
import tsParser from '@typescript-eslint/parser';
import reactHooks from 'eslint-plugin-react-hooks';

export default [
  { ignores: ['**/node_modules/**', '**/.next/**', '**/dist/**'] },
  {
    files: ['apps/as/src/**/*.{ts,tsx}'],
    languageOptions: {
      parser: tsParser,
      parserOptions: { ecmaFeatures: { jsx: true } },
    },
    plugins: { 'react-hooks': reactHooks },
    // Inline disables name rules this config doesn't load (e.g. no-explicit-any)
    // and must not switch off rules-of-hooks either.
    linterOptions: { noInlineConfig: true, reportUnusedDisableDirectives: 'off' },
    rules: { 'react-hooks/rules-of-hooks': 'error' },
  },
];
