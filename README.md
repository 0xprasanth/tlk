# ![tlk](assets/tlk-banner.png)

tlk encrypts text files in place on macOS and Linux. It keeps the filename
and extension, so `notes.txt` stays `notes.txt`. Use `tlk view` to read the
note or `tlk edit` to change it without unlocking the original.

The CLI is written in C and uses OpenSSL. Before `lock` or `edit` replaces
a file, tlk reads back the encrypted copy, decrypts it, and checks every
byte against the original text or your saved edits.

> [!IMPORTANT]
> **There is no recovery key.** Use a long, unique passphrase and keep a
> protected backup. Locking a file does not securely erase earlier copies.

## Install

### Homebrew

Once the [formula](Formula/tlk.rb) lands on the default branch, use this
repository as a tap. The formula currently builds v0.1.0 from source.

```sh
brew tap 0xprasanth/tlk https://github.com/0xprasanth/tlk.git
brew install 0xprasanth/tlk/tlk
tlk --version
```

### Signed binaries

Starting with v0.3.0, the [release workflow](.github/workflows/release.yml)
packages macOS and Linux binaries for arm64 and x86_64. See
[Verify and install a release](RELEASING.md#verify-and-install-a-release)
for the download, signature, and SHA-256 checks. The first binary release
is still pending.

### Build from source

You need Git, a C11 compiler, Make, and the OpenSSL development headers.
To install the published v0.1.0 release, run this command in a directory
without a `tlk` folder.

```sh
git clone --depth 1 --branch v0.1.0 https://github.com/0xprasanth/tlk.git && sh tlk/install.sh
```

To build the unreleased v0.3.0, run
`sh install.sh` from the root of this checkout.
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
  "$prefix/share/licenses/tlk/LICENSE-OpenSSL"
```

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

When you run `view`, `edit`, or `unlock`, tlk checks the passphrase and
authenticates the file before it reveals any text. If authentication fails,
the file stays unchanged.

| Command | Result |
| --- | --- |
| `tlk lock notes.txt` | Replaces the text in `notes.txt` with encrypted data. |
| `tlk lock --keep-original notes.txt` | Leaves `notes.txt` readable and creates `notes.txt.tlk`. Fails if the copy already exists. |
| `tlk view notes.txt` | Prints the text to standard output and leaves the encrypted file unchanged. |
| `tlk edit notes.txt` | Opens a temporary copy in your editor. Saves changes under the same passphrase when the editor exits successfully. |
| `tlk unlock notes.txt` | Replaces the encrypted file with readable text. |

If you used `--keep-original`, pass the encrypted copy to subsequent commands,
such as `tlk view notes.txt.tlk`. tlk recognizes locked files by their
header, so names like `.env` and `secrets` work too.
Existing `.tlock` files still work. Run `tlk view notes.txt.tlock` without
renaming or re-encrypting the file.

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
- **Memory.** Allow room for multiple copies of the file in RAM and about
  128 MiB for key derivation. The format limits plaintext to 64 GiB minus 32 bytes.

## How in-place encryption works

1. OpenSSL derives a 256-bit key from the passphrase and a fresh random salt
   with scrypt (`N=131072`, `r=8`, `p=1`). AES-256-GCM encrypts the contents
   and authenticates both the header and the contents.
2. tlk writes a temporary file in the same directory, syncs it to disk,
   and reopens it. For encrypted output, tlk decrypts the file before
   comparing it with the intended plaintext.
3. Before replacing the original, tlk checks whether the file is busy or
   has changed. If the checks pass, it renames the verified file into place.

The [version 1 format](tlk.c) uses a fresh random salt and nonce for each encryption.

```text
TLOCK | 0x01 | salt (16 bytes) | nonce (12 bytes) | ciphertext | tag (16 bytes)
```

To prevent double encryption, `lock` refuses any file whose first five bytes
are `TLOCK`, even if the rest is plain text.

## Run the tests

The [CLI tests](tests/cli.py) use a pseudo-terminal to check passphrase prompts,
round trips, tampered data, failed writes, and conflicting edits.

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
