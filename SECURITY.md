# Security policy

## Report a vulnerability

[Report a vulnerability privately](https://github.com/0xprasanth/tlk/security/advisories/new)
through GitHub. Keep details out of public issues and pull requests.

Include the output of `tlk --version`, your operating system,
the impact, and steps to reproduce the problem with sample data.
Never send real passphrases, keys, or personal files.

## Scope

For a development build, include the commit ID
from `git rev-parse HEAD` in your report.

Read the [security limits](README.md#security-and-limits) before use.
Keep a protected backup. The filename and file length remain visible.
Editors and backups can retain plaintext. There is no passphrase recovery.

## Request for independent review

We seek an independent security review of the v1.0.0 candidate before
the stable release.
Start with the [threat model](docs/threat-model.md) and the
[version 1 file format](docs/file-format.md).

- Compare the documented format and authentication rules with [tlk.c](src/tlk.c).
  Check when plaintext becomes available to each command.
- Review terminal restoration, temporary file permissions, and the checks
  before replacement. Include incomplete ciphertext snapshots, interrupted
  batches, and the handling of skipped files during `--resume`.
- Check how [editor.c](src/editor.c) handles temporary plaintext when the
  editor fails or changes the working file.

Run `make test` and `make test-sanitize` with disposable data. Include the
commit, platforms, scope, and any untested paths in your report. Use the
[private reporting channel](#report-a-vulnerability) for suspected
vulnerabilities. Passing tests alone do not constitute a security review.
