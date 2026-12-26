# tlk roadmap

## v0.1.0

The [first release](CHANGELOG.md) covers in-place encryption, viewing,
editing, and unlocking text files on macOS and Linux. It preserves the
version 1 file format and includes a per-user installer.

## v0.2.0 (unreleased)

Use `status` to inspect the header, `verify` to authenticate a file, and
`passwd` to change its passphrase. This version adds command-specific help,
clearer errors, and [Bash and Zsh completions](README.md#enable-shell-completions).

## v0.3.0 (unreleased)

The [release workflow](.github/workflows/release.yml) builds signed macOS
and Linux packages and publishes SHA-256 checksums. See the
[Homebrew formula](Formula/tlk.rb), [verification steps](RELEASING.md),
and [uninstall instructions](README.md#uninstall).

## v0.4.0 (unreleased)

[Lock or unlock a batch](README.md#lock-or-unlock-a-batch) with one passphrase.
Use `--recursive` for directories and `--resume` after an interruption.

## Proposed milestones

The versions below describe priorities. Scope and release dates can change.

| Version | Goal | Proposed work |
| --- | --- | --- |
| v0.5.0 | Test failure scenarios | The [threat model](docs/threat-model.md), [file format](docs/file-format.md), and expanded [CLI tests](tests/cli.py) are in place. [Independent review](SECURITY.md#request-for-independent-review) remains open. |
| v1.0.0 | Stabilize the CLI and file format | Publish compatibility guarantees, verify upgrades, and resolve security review findings. |

Use [GitHub issues](https://github.com/0xprasanth/tlk/issues) to suggest a
change. Follow the [security policy](SECURITY.md) for vulnerabilities.
