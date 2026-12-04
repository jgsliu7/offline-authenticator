# Contributing

Thank you for helping. The rules below are short because the project is small; keeping it small is
most of the work.

## Security problems

Do not open an issue or a pull request for a vulnerability. Report it privately as described in
[SECURITY.md](SECURITY.md).

## Questions and conduct

Questions are welcome as issues; see [SUPPORT.md](SUPPORT.md). Never put a seed, a master password
or a backup file in an issue. Everyone taking part follows the [code of conduct](CODE_OF_CONDUCT.md).

## Getting started

```sh
git clone https://github.com/jgsliu7/offline-authenticator-for-chrome
cd offline-authenticator
npm ci
npm test
```

You need Node 22 or newer (the browser tests use its built-in `WebSocket`), Python 3.9 or newer,
and Google Chrome. `node tests/run.mjs <suite>` runs
one suite; the list is in the [README](README.md#development). Only `tools/compose_screenshots.py`
needs Pillow.

## Rules

**The extension stays small and dependency-free.** No libraries, no build step for the extension
itself, no framework. Development tooling (the linter, the tests) may use dependencies; they live in
the repository's `devDependencies` and never ship.

**The extension cannot make a network request.** The content security policy is part of the design,
not a setting. Do not add `fetch`, do not add a host permission, do not add remote code.

**Never build a page from a string.** Use `textContent` and `createElement`, or the `h()` helper in
`ui.js`. The linter rejects `innerHTML`; that rule is there on purpose. (The one exception is the
static SVG icons in `ui.js`, which are constants.)

**Never log.** The extension does not call `console` at all. A log line is a place where a seed
could end up. The lint rules include ESLint's recommended set, which catches a misspelt variable
before it becomes a bug; keep them clean.

**Validate everything that comes from outside.** Anything read from storage or from a file goes
through `vault.js`. Add a rule there if you add a field.

**No real secrets in this repository.** Tests use the sample seeds in `tests/samples.mjs`, which come
from the RFCs. Never paste a seed of your own into a test, a screenshot or an issue.

**Both languages, always.** Every string the interface shows lives in
`extension/_locales/en/messages.json` and `extension/_locales/zh_CN/messages.json`. Add it to both;
the `static` suite fails otherwise.

**Keep the specification and the code in step.** The backup format is
[docs/FORMAT.md](docs/FORMAT.md). If you change `vault.js`, change the document, the reference
vectors in `tests/vector.mjs`, and the recovery tool in the same pull request, and make sure the
`interop` suite passes.

## Tests

Every change comes with a test that fails without it. Run `npm test` before you push; it takes about
two minutes. The `extension` suite installs the extension in a real headless Chrome and checks, among
other things, that no plaintext secret ever reaches the disk; if you touch storage or locking, that
is the suite that matters.

`npm run lint` must pass as well.

## Releasing

Only the maintainer tags releases; the steps are in [docs/RELEASING.md](docs/RELEASING.md). A pull
request that changes behaviour says so, so that the changelog can be written from it.

## Pull requests

Keep them small and say why, not only what. By sending one you agree that your contribution is
licensed under the Apache-2.0 licence of the repository.

## What would help most

- Testing by hand. The suites run on macOS, Linux and Windows, but nobody has yet tried the
  extension with a screen reader (NVDA or JAWS on Windows, VoiceOver on macOS), at 200% zoom, in
  Windows High Contrast mode, in Edge or Brave, or on a slow machine. Accounts of what that was
  like are welcome, and so are the fixes that follow from them.
- Reading the code. The extension was written with AI assistance and has been read by independent
  automated reviewers, but not by a security professional. Reports of anything that looks wrong, in
  the crypto, the storage or the locking, are the most valuable contributions there are.
- Translations. Adding a language is adding one file in `extension/_locales/`, a case in
  `language()` in `ui.js`, and the locale in `tests/extension.test.mjs`.
