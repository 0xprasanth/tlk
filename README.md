# tlock

Encrypt a text file in place on macOS or Linux. The name and extension stay the same.
Use `tlock` in a terminal to view, edit, or unlock the file. Finder, VS Code, and
`cat` see binary data when they open a locked file directly.

## Build

Install a C11 compiler, Make, and OpenSSL with development headers.

On macOS with Xcode Command Line Tools and Homebrew, run

```sh
brew install openssl
make
```

On Debian or Ubuntu, run

```sh
sudo apt-get install build-essential libssl-dev
make
```

For a custom OpenSSL installation, run `make OPENSSL_PREFIX=/path/to/openssl`.
Run `make test` with Python 3 installed to exercise the CLI through a terminal.

To install for your account, run `make install PREFIX="$HOME/.local"`.
Add `$HOME/.local/bin` to your `PATH` to use `tlock` from any directory.

## Try it on a sample file

Run this example in a directory without an existing `notes.txt`.
Use a long, unique passphrase. If you lose it, tlock has no recovery key.
Keep a backup of important data while you evaluate this first version.

```sh
printf 'Meet at noon.\n' > notes.txt
./tlock lock notes.txt
./tlock view notes.txt
./tlock edit notes.txt
./tlock unlock notes.txt
```

- `lock` asks twice and replaces the file with verified ciphertext.
- `view` asks every time and writes the authenticated text to standard output.
  The file stays encrypted. Your terminal scrollback or a redirected command can retain plaintext.
- `edit` asks once. Save and exit the editor to re-encrypt your changes with the same passphrase.
  An editor failure leaves the original alone. If another process changes the original,
  tlock refuses to replace it and discards the edit.
- `unlock` permanently replaces the ciphertext with plaintext.

To keep the readable original, run `./tlock lock --keep-original notes.txt`.
This creates `notes.txt.tlock` and refuses to overwrite an existing copy.
The same commands work with dotfiles and extensionless names, such as `.env` and `secrets`.

## Choose an editor

Set `EDITOR` to one executable that waits until editing finishes, for example
`EDITOR=nano ./tlock edit notes.txt`. Use a wrapper script for options.
If `EDITOR` is empty, tlock tries `VISUAL`, then `vi`.

Editing writes plaintext to a private temporary directory. Use a trusted editor
and temporary directory. An editor can create backups or history elsewhere.
A crash or forced termination can leave temporary files behind. Use `view`
when you only want to read.

## File and security limits

- Use a regular file with a single link in a directory you control. tlock rejects
  symbolic links and multiply linked files. Avoid simultaneous writes.
- Replacements use owner-only permissions, mode `0600`. The filename stays the same,
  but the inode changes. Prior permissions, ownership, extended attributes, and
  timestamps may change. Backups, snapshots, and already-open handles can retain
  earlier contents. Locking does not securely erase them.
- The passphrase prompt accepts 1 to 128 bytes in a foreground terminal. It hides
  input. tlock accepts no passphrase argument and saves no key.
- Files must fit in memory. Allow space for multiple copies and about 128 MiB for
  key derivation. The format limits plaintext to 64 GiB minus 32 bytes.
- Version 1 stores `TLOCK`, version byte `0x01`, a random 16-byte salt, a random
  12-byte nonce, ciphertext, and a 16-byte authentication tag. The first five
  bytes are reserved. Locking refuses any input that already starts with `TLOCK`.
- OpenSSL derives a 256-bit key with scrypt using `N=131072`, `r=8`, and `p=1`.
  AES-256-GCM authenticates the header and contents. The name and length remain visible.
  Before replacing a file, tlock syncs and reopens the staged output, decrypts it
  if encrypted, and compares every plaintext byte to the intended contents.
