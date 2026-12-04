# Support

## Something does not work, or you have a question

Open an issue: [bug report](https://github.com/jgsliu7/offline-authenticator-for-chrome/issues/new?template=bug_report.md)
or [feature request](https://github.com/jgsliu7/offline-authenticator-for-chrome/issues/new?template=feature_request.md).
Questions are welcome as issues too; say that it is a question.

**Never put a secret, a seed, a master password or a backup file in an issue.** The sample seeds
used in the tests (`JBSWY3DPEHPK3PXP`, `GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ`) are public and safe to
use when you describe a problem.

The maintainer is one person with a job, so an answer can take a few days. Issues are read in order.

## A security problem

Do not open an issue. Report it privately; see [SECURITY.md](SECURITY.md).

## You are locked out of your vault

If you set a master password and forgot it, nothing can open the vault; that is the point of it. If
you have a backup file and remember its password, the [recovery tool](tools/recover.py) reads it
without the extension. If the password is gone, the accounts are gone: reset, and set the accounts up again with
the services (every service lets you re-enrol an authenticator).

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md). The best contributions are described there, and the first
one is reading the code.
