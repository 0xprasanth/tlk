"""Drive the installed terminal interface without putting secrets in argv."""

import errno
import os
from pathlib import Path
import pty
import resource
import select
import shlex
import signal
import stat
import subprocess
import tempfile
import termios
import unittest

BINARY = Path(__file__).resolve().parents[1] / "tlock"
SECRET = "a test passphrase with spaces 🔐".encode()


class CliTest(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.source = self.root / "notes 日本語.txt"
        self.locked = self.root / (self.source.name + ".tlock")
        self.plaintext = b"private text\r\n\x00" + bytes(range(256))
        self.source.write_bytes(self.plaintext)
        self.source.chmod(0o644)

    def cli(self, *args, answers=(), success=True, editor=None, write_limit=None):
        with tempfile.TemporaryFile() as stdout:
            pid, terminal = pty.fork()
            if pid == 0:
                try:
                    os.chdir(self.root)
                    os.dup2(stdout.fileno(), 1)
                    if editor is not None:
                        os.environ["EDITOR"] = str(editor)
                    if write_limit is not None:
                        resource.setrlimit(resource.RLIMIT_FSIZE, (write_limit, write_limit))
                    os.execv(BINARY, [BINARY, *args])
                finally:
                    os._exit(127)

            done = 0
            transcript = b""
            try:
                for answer in answers:
                    prompt = b""
                    while not prompt.endswith(b": "):
                        ready, _, _ = select.select([terminal], [], [], 3)
                        self.assertTrue(ready, (args, prompt))
                        chunk = os.read(terminal, 4096)
                        self.assertTrue(chunk, (args, prompt))
                        prompt += chunk
                    transcript += prompt
                    self.assertFalse(termios.tcgetattr(terminal)[3] & termios.ECHO)
                    if answer is None:
                        os.kill(pid, signal.SIGINT)
                    else:
                        os.write(terminal, answer + b"\n")

                while True:
                    ready, _, _ = select.select([terminal], [], [], 10)
                    self.assertTrue(ready, (args, transcript))
                    try:
                        chunk = os.read(terminal, 4096)
                    except OSError as e:
                        if e.errno == errno.EIO:
                            break
                        raise
                    if not chunk:
                        break
                    transcript += chunk
                done, status = os.waitpid(pid, 0)
                self.assertTrue(termios.tcgetattr(terminal)[3] & termios.ECHO)
            finally:
                os.close(terminal)
                if not done:
                    os.kill(pid, signal.SIGKILL)
                    os.waitpid(pid, 0)

            self.assertNotIn(SECRET, transcript)
            self.assertEqual(transcript.lower().count(b"passphrase: "), len(answers),
                             (args, transcript))
            self.assertTrue(os.WIFEXITED(status), (args, status, transcript))
            self.assertEqual(os.WEXITSTATUS(status) == 0, success, (args, transcript))
            stdout.seek(0)
            output = stdout.read()
            if not success:
                self.assertEqual(output, b"")
            return output

    def lock(self, secret=SECRET):
        self.cli("lock", self.source, answers=[secret, secret])
        self.assertEqual(list(self.root.iterdir()), [self.source])
        self.assertEqual(stat.S_IMODE(self.source.stat().st_mode), 0o600)
        ciphertext = self.source.read_bytes()
        self.assertTrue(ciphertext.startswith(b"TLOCK"))
        return ciphertext

    def test_view_and_restore(self):
        with self.source.open("rb") as original:
            ciphertext = self.lock()
            self.assertEqual(original.read(), self.plaintext)
        self.assertNotIn(self.plaintext[:32], ciphertext)
        for _ in range(2):
            self.assertEqual(self.cli("view", self.source, answers=[SECRET]), self.plaintext)
        self.assertEqual(self.source.read_bytes(), ciphertext)
        with self.source.open("rb") as original:
            self.cli("unlock", self.source, answers=[SECRET])
            self.assertEqual(original.read(), ciphertext)
        self.assertEqual(self.source.read_bytes(), self.plaintext)
        self.assertEqual(stat.S_IMODE(self.source.stat().st_mode), 0o600)
        self.assertEqual(list(self.root.iterdir()), [self.source])

    def test_empty_file_and_fresh_encryption(self):
        self.source.write_bytes(b"")
        first = self.lock()
        self.assertEqual(self.cli("view", self.source, answers=[SECRET]), b"")
        self.cli("unlock", self.source, answers=[SECRET])
        self.assertEqual(self.source.read_bytes(), b"")
        self.assertNotEqual(first, self.lock())

    def test_authentication_failure(self):
        ciphertext = self.lock()
        for command in ("view", "unlock"):
            self.cli(command, self.source, answers=[b"wrong password"], success=False)
        self.assertEqual(self.source.read_bytes(), ciphertext)
        for changed in (ciphertext[:-1], ciphertext + b"x",
                        ciphertext[:-1] + bytes([ciphertext[-1] ^ 1]),
                        ciphertext[:100] + bytes([ciphertext[100] ^ 1]) + ciphertext[101:]):
            self.source.write_bytes(changed)
            self.cli("view", self.source, answers=[SECRET], success=False)
        self.cli("unlock", self.source, answers=[SECRET], success=False)
        self.assertEqual(self.source.read_bytes(), changed)
        self.assertEqual(list(self.root.iterdir()), [self.source])

    def test_rejects_tlock_prefix_before_prompt(self):
        ciphertext = self.lock()
        for content in (ciphertext, b"TLOCK", b"TLOCK\xffunknown version"):
            self.source.write_bytes(content)
            self.cli("lock", self.source, success=False)
            self.assertEqual(self.source.read_bytes(), content)
        self.assertEqual(list(self.root.iterdir()), [self.source])

    def test_keep_original_and_refuse_to_overwrite(self):
        self.cli("lock", "--keep-original", self.source, answers=[SECRET, SECRET])
        self.assertEqual(self.source.read_bytes(), self.plaintext)
        self.assertEqual(stat.S_IMODE(self.locked.stat().st_mode), 0o600)
        ciphertext = self.locked.read_bytes()
        self.assertEqual(self.cli("view", self.locked, answers=[SECRET]), self.plaintext)
        self.cli("lock", "--keep-original", self.source, answers=[SECRET, SECRET], success=False)
        self.assertEqual(self.locked.read_bytes(), ciphertext)
        self.assertEqual(self.source.read_bytes(), self.plaintext)
        self.assertEqual(set(self.root.iterdir()), {self.source, self.locked})

    def test_failed_writes_preserve_the_original(self):
        self.cli("lock", self.source, answers=[SECRET, SECRET], success=False, write_limit=8)
        self.assertEqual(self.source.read_bytes(), self.plaintext)
        ciphertext = self.lock()
        self.cli("unlock", self.source, answers=[SECRET], success=False, write_limit=8)
        self.assertEqual(self.source.read_bytes(), ciphertext)
        self.assertEqual(list(self.root.iterdir()), [self.source])

    def test_rejects_links_before_prompt(self):
        link = self.root / "link"
        link.symlink_to(self.source)
        self.cli("lock", link, success=False)
        self.assertTrue(link.is_symlink())
        self.assertEqual(self.source.read_bytes(), self.plaintext)
        link.unlink()
        os.link(self.source, link)
        self.cli("lock", link, success=False)
        self.assertTrue(link.samefile(self.source))
        self.assertEqual(self.source.read_bytes(), self.plaintext)
        self.assertEqual(set(self.root.iterdir()), {self.source, link})

    def edit(self, script, success=True):
        editor = self.root / "test editor"
        editor.write_text(
            '#!/bin/sh\nset -eu\nprintf "%s" "$1" > editor-path\n'
            'cp "$1" editor-input\ncp "$1" "$1~"\n' + script
        )
        editor.chmod(0o700)
        self.cli("edit", self.source, answers=[SECRET], editor=editor, success=success)
        workfile = self.root / (self.root / "editor-path").read_text()
        self.assertNotEqual(workfile, self.source)
        self.assertFalse(workfile.exists())
        self.assertFalse(workfile.parent.exists())
        self.assertEqual((self.root / "editor-input").read_bytes(), self.plaintext)

    def test_edit_requires_authentication(self):
        ciphertext = self.lock()
        self.cli("edit", self.source, answers=[b"wrong"], success=False, editor="/bin/true")
        self.assertEqual(self.source.read_bytes(), ciphertext)

    def test_edit_updates_ciphertext(self):
        ciphertext = self.lock()
        self.edit('printf edited > "$1"\n')
        self.assertNotEqual(self.source.read_bytes(), ciphertext)
        self.assertEqual(stat.S_IMODE(self.source.stat().st_mode), 0o600)
        self.assertEqual(self.cli("view", self.source, answers=[SECRET]), b"edited")

    def test_edit_failure_preserves_ciphertext(self):
        ciphertext = self.lock()
        self.edit('printf edited > "$1"\nexit 1\n', success=False)
        self.assertEqual(self.source.read_bytes(), ciphertext)

    def test_edit_refuses_to_overwrite_concurrent_change(self):
        self.lock()
        self.edit('printf edited > "$1"\nprintf concurrent > '
                  + shlex.quote(str(self.source)) + "\n", success=False)
        self.assertEqual(self.source.read_bytes(), b"concurrent")

    def test_invalid_passphrases_and_interrupt(self):
        for answers in ([b""], [SECRET, b"different"], [b"x" * 129], [b"x\x00y"], [None]):
            self.cli("lock", self.source, answers=answers, success=False)
            self.assertEqual(self.source.read_bytes(), self.plaintext)
            self.assertEqual(list(self.root.iterdir()), [self.source])

    def test_large_file_with_maximum_passphrase(self):
        expected = bytes(range(256)) * 4097
        secret = "é".encode() * 64
        self.source.write_bytes(expected)
        self.lock(secret)
        self.assertEqual(self.cli("view", self.source, answers=[secret]), expected)
        self.cli("unlock", self.source, answers=[secret])
        self.assertEqual(self.source.read_bytes(), expected)

    def test_noninteractive_input_rejected(self):
        result = subprocess.run([BINARY, "lock", self.source], start_new_session=True,
                                input=(SECRET + b"\n") * 2, capture_output=True, timeout=5)
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(self.source.read_bytes(), self.plaintext)
        self.assertEqual(list(self.root.iterdir()), [self.source])


if __name__ == "__main__":
    unittest.main(verbosity=2)
