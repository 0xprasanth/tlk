# What tlk protects

tlk protects the contents of a locked file if someone copies it without
your passphrase. It also checks whether the file authenticates under the
passphrase you enter. This model covers individual files and batches on
macOS and Linux. The [version 1 format](file-format.md) defines the bytes that
tlk authenticates.

## Someone obtains a locked file

The file reveals the exact plaintext length. Encryption leaves the
filename, path, and filesystem metadata visible on disk. Someone with
a copy can try passphrases offline. Use a long, unique passphrase.
There is no recovery key.

A wrong passphrase or damaged record causes authentication to fail.
Before authentication succeeds, tlk withholds plaintext from standard
output, the editor, and the unlock destination. Anyone with the passphrase
can create a valid file. The record gives no proof of authorship or
freshness. An older valid copy or a different valid file encrypted under
the same passphrase can pass the same check.

`view` and `unlock` copy the encrypted record into a temporary file while
authenticating it. They read that snapshot again to produce plaintext.
Both commands need temporary space for the full encrypted record. If
the snapshot write fails, neither command releases plaintext.

## Where plaintext can remain

Use a trusted machine, terminal, editor, and filesystem. A process with
access to your account or elevated privileges can observe secrets while
you work. tlk tries to lock the passphrase and key buffers in memory and
warns if that fails. File data, library buffers, and editor memory can
reach swap or crash dumps.

| Operation | Exposure |
| --- | --- |
| `lock` | Replacing the file leaves earlier copies in open file descriptors, snapshots, and backups. It does not securely erase storage. |
| `lock --keep-original` | The original remains readable alongside the encrypted copy. |
| `view` | Terminal scrollback, pipes, and redirected output can retain plaintext. If the output fails, a recipient may already have some bytes. |
| `edit` | The editor receives a plaintext file in a private directory under an absolute `TMPDIR` or under `/tmp`. Editor plugins, backups, and child processes can keep copies elsewhere. |
| `unlock` | Both the temporary output and the restored file contain plaintext. |

## Concurrent changes and failures

Use a regular file in a directory you control. Every parent directory
must be trustworthy. tlk rejects a final symlink and files with multiple hard links.
Before replacing the original, it tries to take an advisory lock and
compares the device, inode, size, and change time with the original
snapshot. These checks can catch conflicting edits. Another writer can
ignore the lock or change the path after the check.

tlk stages output in a mode `0600` file alongside the destination. It
syncs the file and checks the bytes it reads back before renaming the
file into place. A failure before that rename leaves the original in
place unless another process changes it. The new inode can have different
ownership, timestamps, and extended attributes. For `--keep-original`,
tlk creates the destination with a hard link. If a copy already exists,
the command fails and leaves that copy intact.

A crash, forced termination, or cleanup error can leave a `.tlk.*` file
beside the destination or a `tlk-edit.*` directory in temporary storage.
Treat those files as sensitive. An interruption can occur after the new
file becomes visible. Check the destination before retrying. tlk does
not sync the parent directory, so it cannot promise that a replacement
will survive power loss. See the [Linux fsync manual](https://man7.org/linux/man-pages/man2/fsync.2.html).
Keep a protected backup.

## Partial batches

Each file has its own authenticated record. A batch has no shared record
of its membership, order, or completion. If one file fails, earlier
replacements remain in place. [Resuming a batch](../README.md#resume-after-an-interruption)
rescans the paths, so new files can enter the batch.

`lock --resume` authenticates existing locked files before it locks the
rest. `unlock --resume` skips files without the `TLOCK` signature. Those
files can include damaged ciphertext. Compare the result with a trusted
backup if the files or directory contents may have changed.
