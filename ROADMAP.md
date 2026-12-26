# tlk roadmap

## v1.0.0 candidate

- Define which CLI behaviors and file formats stay compatible across 1.x.
- Verify that earlier releases and the candidate can read each other's files.
- Complete the [independent security review](SECURITY.md#request-for-independent-review).
  Record its scope, resolve findings and repeat affected tests before the stable release.

## Released

[Version 0.5.0](https://github.com/0xprasanth/tlk/releases/tag/v0.5.0) includes
the work since v0.1.0. The intermediate milestones had no separate releases.

| Milestone | Delivered |
| --- | --- |
| v0.5.0 | Failure tests, [threat model](docs/threat-model.md) and [TLOCK v1 specification](docs/file-format.md) |
| v0.4.0 | Resumable batches, recursive traversal and large file streaming |
| v0.3.0 | Binary archives, signed GitHub attestations, checksums and Homebrew support |
| v0.2.0 | Status, verification, passphrase changes and shell completions |
| v0.1.0 | In-place encryption, view, edit, unlock and per-user installation |

See the [changelog](CHANGELOG.md) for release details.
Use [GitHub issues](https://github.com/0xprasanth/tlk/issues) to suggest a
change. Follow the [security policy](SECURITY.md) for vulnerabilities.
