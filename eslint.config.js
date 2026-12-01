// Lint rules for the extension and its tests. Development tooling only: the extension itself
// has no dependencies at all.
import plugin from 'eslint-plugin-no-unsanitized';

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
        globalThis: 'readonly',
      },
    },
    plugins: { 'no-unsanitized': plugin },
    rules: {
      'no-unsanitized/method': 'error',
      'no-unsanitized/property': 'error',
      'no-eval': 'error',
      'no-implied-eval': 'error',
      'no-new-func': 'error',
      'no-restricted-globals': ['error', { name: 'open', message: 'Use the helpers in ui.js.' }],
      eqeqeq: ['error', 'always', { null: 'ignore' }],
      'no-var': 'error',
      'prefer-const': 'error',
      'no-unreachable': 'error',
      'no-dupe-keys': 'error',
      'no-dupe-class-members': 'error',
      'no-self-assign': 'error',
      'no-unneeded-ternary': 'error',
      'no-useless-catch': 'error',
      'no-constant-condition': ['error', { checkLoops: false }],
      'no-fallthrough': 'error',
      'no-prototype-builtins': 'error',
      'no-setter-return': 'error',
      'no-unused-vars': ['error', { args: 'after-used', caughtErrors: 'none' }],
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
