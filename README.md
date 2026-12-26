# ![tlk](assets/tlk-banner.png)

tlk encrypts text files in place on macOS and Linux. It keeps the filename
and extension, so `notes.txt` stays `notes.txt`. Use `tlk view` to read the
note or `tlk edit` to change it without unlocking the original.

The CLI is written in C and uses OpenSSL. Before `lock`, `edit`, or `passwd` replaces
a file, tlk reads back the encrypted copy, decrypts it, and checks every
byte against the original text or your saved edits.

> [!IMPORTANT]
> **There is no recovery key.** Use a long, unique passphrase and keep a
> protected backup. Locking a file does not securely erase earlier copies.

This checkout builds **v1.0.0-rc.1**. The [1.x compatibility policy](docs/compatibility.md)
covers files and scripts. Independent security review is pending. Read the [threat model](docs/threat-model.md)
and [review request](SECURITY.md#request-for-independent-review).

## Install

The downloads and Homebrew formula below install v0.5.0. To try the
candidate, run `make` in this checkout and use `./tlk`.

### Homebrew

The [Homebrew formula](Formula/tlk.rb) builds tlk from source.

```sh
brew tap 0xprasanth/tlk https://github.com/0xprasanth/tlk.git
brew install 0xprasanth/tlk/tlk
tlk --version
```

### Signed binaries

[GitHub Releases](https://github.com/0xprasanth/tlk/releases/latest) provides
macOS and Linux binaries for arm64 and x86_64. See
[Verify and install a release](RELEASING.md#verify-and-install-a-release)
for the download, signature, and SHA-256 checks.

### Build from source

You need Git, a C11 compiler, Make, and the OpenSSL development headers.
To install the published v0.5.0 release, run this command in a directory
without a `tlk` folder.

```sh
git clone --depth 1 --branch v0.5.0 https://github.com/0xprasanth/tlk.git && sh tlk/install.sh
```

To build the current checkout, run `sh install.sh` from the repository root.
The [installer](install.sh) builds tlk, checks that it runs, and installs
it in `$HOME/.local/bin`. It leaves your shell configuration alone.

If your shell can't find `tlk`, add this line to `~/.zshrc` or `~/.bashrc`
and run it in the current terminal.

```sh
export PATH="$HOME/.local/bin:$PATH"
```

Run `tlk --version` to check which version you installed.
Run `tlk --help` for usage. To install elsewhere, use
an absolute path, such as `PREFIX="$HOME/tools" sh install.sh`.

### Install build dependencies

**macOS** with Xcode Command Line Tools and Homebrew

```sh
brew install openssl
```

**Debian or Ubuntu**

```sh
sudo apt-get install git build-essential libssl-dev
```

For a custom OpenSSL installation, run `OPENSSL_PREFIX=/path/to/openssl sh install.sh`.
To build without installing, run `make` and use `./tlk` in the examples below.

## Uninstall

Keep a way to run tlk if you still have locked files. Uninstalling tlk
leaves those files encrypted.

For Homebrew, run `brew uninstall 0xprasanth/tlk/tlk`. To remove the tap
too, run `brew untap 0xprasanth/tlk`.

For the installer or a binary archive, remove only the files below.
If you chose a custom prefix, replace `$HOME/.local` with that path.
For `make install`, the default prefix is `/usr/local`.

```sh
prefix="$HOME/.local"
rm -f "$prefix/bin/tlk" \
  "$prefix/share/licenses/tlk/LICENSE" \
  "$prefix/share/licenses/tlk/LICENSE-OpenSSL" \
  "$prefix/share/bash-completion/completions/tlk" \
  "$prefix/share/zsh/site-functions/_tlk"
```

Remove any tlk completion lines you added to your shell configuration.

## Lock and read a sample note

Run each command in the same terminal. The first command creates a temporary
directory for the note. Enter a passphrase twice to lock the note and once
more to read it. The terminal hides your input.

```sh
demo=$(mktemp -d)
printf 'Meet at noon.\n' > "$demo/notes.txt"
tlk lock "$demo/notes.txt"
tlk view "$demo/notes.txt"
```

The `view` command prints the note and leaves the file encrypted.

```text
Meet at noon.
```

Use `unlock` to restore the readable file.

```sh
tlk unlock "$demo/notes.txt"
```

## Commands

Run `tlk COMMAND --help` for usage, such as `tlk passwd --help`.
If a filename starts with a dash, use `--` before it, as in `tlk status -- -notes.txt`.

| Command | Result |
| --- | --- |
| `tlk lock notes.txt` | Replaces the text in `notes.txt` with encrypted data. |
| `tlk lock --keep-original notes.txt` | Leaves `notes.txt` readable and creates `notes.txt.tlk`. Fails if the copy already exists. |
| `tlk status notes.txt` | Prints `locked` or `unlocked` based on the header and file size. Requires no passphrase. |
| `tlk verify notes.txt` | Checks the passphrase and authenticates the entire file. On success, exits silently after the prompt. |
| `tlk passwd notes.txt` | Checks the current passphrase, then asks for the new one twice. Re-encrypts the same contents in place. |
| `tlk view notes.txt` | Prints the text to standard output and leaves the encrypted file unchanged. |
| `tlk edit notes.txt` | Opens a temporary copy in your editor. Saves changes under the same passphrase when the editor exits successfully. |
| `tlk unlock notes.txt` | Replaces the encrypted file with readable text. |

A damaged file can still appear `locked`. Use `verify` to check its integrity.
`status` reports an error for a truncated `TLOCK` header or an unsupported
version. Both `status` and `verify` leave the file unchanged.

tlk exits with `0` on success, `1` if the operation fails, or `2` for incorrect
usage. Both `status` results count as success.

If authentication fails, tlk leaves the file unchanged. Changing the
passphrase affects only the selected file. Older copies still use the old
passphrase.

If you used `--keep-original`, pass the encrypted copy to subsequent commands,
such as `tlk view notes.txt.tlk`. tlk recognizes locked files by their
header, so names like `.env` and `secrets` work too.
Existing `.tlock` files still work. Run `tlk view notes.txt.tlock` without
renaming or re-encrypting the file.

## Lock or unlock a batch

Pass several files to share one passphrase prompt. Use `--recursive` to
include directories. This includes hidden files and subdirectories, so
choose a directory that contains only files you want to change.

```sh
tlk lock notes.txt budget.csv
tlk unlock notes.txt budget.csv
tlk lock --recursive private/
tlk unlock --recursive private/
```

Use `--` before names that start with a dash. Keep `view`, `edit`, `status`,
`verify`, `passwd`, and `lock --keep-original` to one file each.

Before prompting, tlk checks the paths and file headers. It rejects links,
special files, and files already in the requested state. It processes files
in byte order by path, with a fresh salt and nonce for each lock.
Each replacement is atomic. If one fails, tlk stops and leaves completed
changes in place. The batch as a whole can be partly locked or unlocked.

### Resume after an interruption

Check the reported path and fix the cause of the failure. Keep the same
files in the directory. Run the original command with `--resume` and the
same passphrase. For example, to finish locking the directory, run

```sh
tlk lock --recursive --resume private/
```

- `lock --resume` authenticates every locked file before it encrypts any
  remaining plaintext. It leaves verified files alone.
- `unlock --resume` skips files without the `TLOCK` prefix and authenticates
  each remaining file before replacing it. A damaged prefix can look like
  plaintext. Check your files against a trusted backup if you suspect damage.

tlk rescans the paths on each run. It keeps no journal, so a new file
can join the batch. A crash can leave a temporary file named `.tlk.`
followed by six characters. It can contain plaintext. Recursive scans stop
if they find such a file. Inspect it and move it out of the tree before retrying.

## Enable shell completions

The installer copies Bash and Zsh completions under `$HOME/.local/share`.
If you set `PREFIX`, replace `$HOME/.local` with that path.

For Bash, add this line to `~/.bashrc`.

```bash
source "$HOME/.local/share/bash-completion/completions/tlk"
```

For Zsh, add the first line to `~/.zshrc` before `compinit` runs.
If your shell already runs `compinit`, skip the second line.

```zsh
fpath=("$HOME/.local/share/zsh/site-functions" $fpath)
autoload -Uz compinit && compinit
```

Open a new shell and type `tlk sta`, then press Tab to complete `status`.

## Choose an editor

Use a trusted editor that waits until you finish editing. If nano is at
`/usr/bin/nano`, you can edit a locked note with this command.

```sh
EDITOR=/usr/bin/nano tlk edit notes.txt
```

tlk checks `EDITOR` first, then `VISUAL`. The first nonempty value must be
an absolute path to an executable. tlk never searches `PATH` for the editor.
For editor options, use a trusted wrapper script.
If both variables are empty or unset, tlk runs `/usr/bin/vi`.

Save your changes and exit the editor. If the editor fails or tlk detects
that another process changed the original, tlk discards your edits.

## Security and limits

Read the [threat model](docs/threat-model.md) for what a locked file
protects and what can remain on disk after an interruption.

- **Visible data.** The filename and content length remain visible. Backups,
  snapshots, and programs with the original file open can retain readable text.
- **Plaintext exposure.** Use a trusted computer, terminal, editor, and temporary directory.
  Terminal scrollback and redirected output can retain text from `view`.
  The `edit` command writes plaintext to a private temporary directory.
  A crash can leave files behind, and editor plugins can save copies elsewhere.
- **Passphrases.** tlk accepts 1 to 128 bytes at a foreground terminal.
  It never takes a passphrase as a command argument or saves a key.
  It tries to keep the passphrase, confirmation, and key in RAM with `mlock`.
  If that fails, tlk warns you and continues. It clears these buffers after use.
  This protection excludes file contents, OpenSSL internals, and editor memory.
- **Files.** Use a regular file in a directory you control. Avoid concurrent
  writes. tlk rejects symbolic links and files with multiple hard links.
  Replacements have owner-only permissions (`0600`) and a new inode.
  Ownership, timestamps, and extended attributes may change.
- **Memory.** `lock`, `unlock`, and `view` process file contents in chunks.
  Allow about 128 MiB for key derivation and space for the list of paths.
  `edit` and `passwd` still hold file contents in memory. The version 1 format limits
  each plaintext file to 64 GiB minus 32 bytes.
- **Disk space.** Replacements need space beside the original for the new file.
  `view` and `unlock` also need temporary space for a copy of the ciphertext.

## How in-place encryption works

1. OpenSSL derives a 256-bit key from the passphrase and a fresh random salt
   with scrypt (`N=131072`, `r=8`, `p=1`). AES-256-GCM encrypts the contents
   and authenticates both the header and the contents.
2. tlk writes a temporary file in the same directory, syncs it to disk,
   and reopens it. For encrypted output, tlk decrypts the file before
   comparing it with the intended plaintext.
3. Before replacing the original, tlk checks whether the file is busy or
   has changed. If the checks pass, it renames the verified file into place.

The [version 1 format](docs/file-format.md) uses a fresh random salt and nonce for each encryption.

```text
TLOCK | 0x01 | salt (16 bytes) | nonce (12 bytes) | ciphertext | tag (16 bytes)
```

To prevent double encryption, `lock` refuses any file whose first five bytes
are `TLOCK`, even if the rest is plain text.

## Run the tests

The [CLI tests](tests/cli.py) read fixed version 1 files and drive the CLI
through a pseudo-terminal. They check passphrase prompts, round trips,
damaged files, failed writes, busy files, and editor cleanup.

```sh
make test           # Requires Python 3
make test-sanitize  # Also requires Clang
```

The second command builds `tlk-sanitize` and runs the same tests under
AddressSanitizer and UndefinedBehaviorSanitizer.
[GitHub Actions](.github/workflows/test.yml) runs both commands on macOS and Linux.

## Project information

See the [changelog](CHANGELOG.md) for released changes and the
[roadmap](ROADMAP.md) for proposed milestones. Read the
[contribution guide](CONTRIBUTING.md) to submit a change or the
[security policy](SECURITY.md) to report a vulnerability.

## License

[ISC License](LICENSE) © 2026 Prasanth A R
