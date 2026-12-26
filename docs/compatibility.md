# Compatibility in tlk 1.x

This policy takes effect with the stable v1.0.0 release. The release candidate
is available for testing while independent security review is pending.

## Files

All 1.x releases will read and write [TLOCK version 1](file-format.md) by
default. Files created by v0.1.0 and v0.5.0 need no conversion. Installing
or upgrading tlk leaves your files alone. A new format will require a
different version byte and explicit opt-in during 1.x.

File size and available memory still matter. Earlier readers can run out
of memory on large files. Keep a protected backup before changing files
or passphrases. A passphrase change requires the new passphrase on every
reader, including an older one.

## Scripts

The [documented commands and flags](../README.md#commands) keep their meanings
through 1.x. This includes `--` before filenames, `--keep-original`,
`--recursive` and `--resume`. New commands and options can be added.

| Interface | Guarantee |
| --- | --- |
| Exit status | 0 for success, 1 for operation failure, 2 for incorrect usage |
| `tlk status FILE` | Prints `locked` or `unlocked` with a newline on success. This checks the header and size only. |
| `tlk verify FILE` | Authenticates without writing plaintext or changing the file. |
| `tlk view FILE` | Writes authenticated plaintext bytes to standard output without adding a newline. |
| `tlk --version` | Prints `tlk`, a space, the version and a newline. |

Use the exit status to detect failures. Prompt wording, diagnostics, help
formatting and shell completions can change. Security fixes can reject
unsafe inputs. The changelog will describe any such restriction.

## Check an upgrade

Build this checkout with `make`. Set `TLK_PREVIOUS_BINARY` to the path of
an older executable and run the test on disposable files.

```sh
TLK_PREVIOUS_BINARY=/path/to/older/tlk python3 tests/upgrade.py
```

The test locks a file with one version, views and unlocks it with the
other, then reverses the roles. It compares the plaintext byte for byte
and checks that viewing leaves the encrypted file untouched.
