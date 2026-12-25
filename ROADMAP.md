# tlk roadmap

## v0.1.0

The [first release](CHANGELOG.md) covers in-place encryption, viewing,
editing, and unlocking text files on macOS and Linux. It preserves the
version 1 file format and includes a per-user installer.

## Proposed milestones

The versions below describe priorities. Scope and release dates can change.

| Version | Goal | Proposed work |
| --- | --- | --- |
| v0.2.0 | Make common tasks easier | Add `status`, `passwd`, and `verify`. Improve help and errors. Add shell completions. |
| v0.3.0 | Simplify installation | Automate releases. Provide signed binaries, checksums, a Homebrew formula, and uninstall instructions. |
| v0.4.0 | Handle more files | Support batches, directories, and large files. Define how to resume after an interruption before enabling bulk changes. |
| v0.5.0 | Test failure scenarios | The [threat model](docs/threat-model.md), [file format](docs/file-format.md), and expanded [CLI tests](tests/cli.py) are in place. [Independent review](SECURITY.md#request-for-independent-review) remains open. |
| v1.0.0 | Stabilize the CLI and file format | Publish compatibility guarantees, verify upgrades, and resolve security review findings. |

Use [GitHub issues](https://github.com/0xprasanth/tlk/issues) to suggest a
change. Follow the [security policy](SECURITY.md) for vulnerabilities.
