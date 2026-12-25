# Changelog

## 0.5.0 (unreleased)

- Document the [threat model](docs/threat-model.md) and the unchanged
  [version 1 format](docs/file-format.md).
- Check compatibility with fixed empty and binary files. Test failed
  writes, busy destinations, editor failures, and cleanup.
- [Request an independent security review](SECURITY.md#request-for-independent-review).

## 0.4.0 (unreleased)

- Lock or unlock multiple files with one passphrase. Use `--recursive` for directories.
- [Resume a partial batch](README.md#resume-after-an-interruption) with `--resume`.
- Process large files in chunks with `lock`, `unlock`, and `view`. The version 1 format stays compatible.

## 0.1.0 (2026-12-25)

First public release of tlk for macOS and Linux.

- Encrypt a text file in place with `tlk lock` and restore it with `tlk unlock`.
  Use `--keep-original` to write a separate encrypted copy with a `.tlk` suffix.
- Read a locked file with `tlk view` or edit a temporary copy with `tlk edit`.
  The original stays encrypted.
- Open existing version 1 `TLOCK` files, including files with a `.tlock` suffix.
- Install from source with `sh install.sh` and check the installed version with
  `tlk --version`.

Read the [security limits](README.md#security-and-limits) before locking a file.
There is no recovery key.
