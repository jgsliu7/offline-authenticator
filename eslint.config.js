// Lint rules for the extension and its tests. Development tooling only: the extension itself
// has no dependencies at all.
//
// ESLint's recommended rules catch mistakes such as a misspelt variable (no-undef); the rules
// below add what matters for this project in particular.
import js from '@eslint/js';
import plugin from 'eslint-plugin-no-unsanitized';

// The extension's scripts are plain pages, not modules: they see each other through these globals.
const EXTENSION_GLOBALS = {
  MFA_TOTP: 'readonly', MFA_VAULT: 'readonly', MFA_STORE: 'readonly', MFA_UI: 'readonly', MFA_PAGE: 'readonly',
  COMMON_PASSWORDS: 'readonly',
};

export default [
  {
    files: ['**/*.js', '**/*.mjs'],
    ignores: ['extension/common-passwords.js'],   // generated data
    languageOptions: {
      ecmaVersion: 2023,
      sourceType: 'module',
      globals: {
        chrome: 'readonly', document: 'readonly', window: 'readonly', navigator: 'readonly', location: 'readonly',
        crypto: 'readonly', btoa: 'readonly', atob: 'readonly', TextEncoder: 'readonly', TextDecoder: 'readonly',
        URL: 'readonly', URLSearchParams: 'readonly', Blob: 'readonly', Node: 'readonly', DOMParser: 'readonly',
        setTimeout: 'readonly', clearTimeout: 'readonly', setInterval: 'readonly', clearInterval: 'readonly',
        requestAnimationFrame: 'readonly', fetch: 'readonly', WebSocket: 'readonly', process: 'readonly',
        Buffer: 'readonly', globalThis: 'readonly', console: 'readonly',   // the extension must not log: see below
        ...EXTENSION_GLOBALS,
      },
    },
    plugins: { 'no-unsanitized': plugin },
    rules: {
      ...js.configs.recommended.rules,
      'no-unsanitized/method': 'error',
      'no-unsanitized/property': 'error',
      'no-eval': 'error',
      'no-implied-eval': 'error',
      'no-new-func': 'error',
      'no-restricted-globals': ['error', { name: 'open', message: 'Use the helpers in ui.js.' }],
      eqeqeq: ['error', 'always', { null: 'ignore' }],
      'no-var': 'error',
      'prefer-const': 'error',
      'no-constant-condition': ['error', { checkLoops: false }],
      // Our settings for two rules the recommended set has as well.
      'no-unused-vars': ['error', { args: 'after-used', caughtErrors: 'none' }],
      'no-empty': ['error', { allowEmptyCatch: true }],
    },
  },
  {
    // The extension never logs: a log could end up holding a secret.
    files: ['extension/**/*.js'],
    ignores: ['extension/common-passwords.js'],
    rules: {
      'no-restricted-properties': ['error', { object: 'console', message: 'The extension never logs: a log could end up holding a secret.' }],
    },
  },
];
