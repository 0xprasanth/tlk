"""Drive the installed terminal interface without putting secrets in argv."""

import errno
import fcntl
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

DEFAULT_BINARY = Path(__file__).resolve().parents[1] / "tlk"
BINARY = Path(os.environ.get("TLK_TEST_BINARY", DEFAULT_BINARY)).resolve()
SECRET = "a test passphrase with spaces 🔐".encode()
NEW_SECRET = b"shorter secret"


class TerminalTest(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.source = self.root / "notes 日本語.txt"
        self.locked = self.root / (self.source.name + ".tlk")
        self.plaintext = b"private text\r\n\x00" + bytes(range(256))
        self.source.write_bytes(self.plaintext)
        self.source.chmod(0o644)

    def cli(self, *args, answers=(), success=True, env=None, write_limit=None,
            diagnostic=None, interrupt_after=None, readonly_stdout=False, binary=BINARY):
        child_env = os.environ.copy()
        child_env.pop("EDITOR", None)
        child_env.pop("VISUAL", None)
        child_env.update(env or {})
        with (open(os.devnull, "rb") if readonly_stdout else tempfile.TemporaryFile()) as stdout:
            pid, terminal = pty.fork()
            if pid == 0:
                try:
                    os.chdir(self.root)
                    os.dup2(stdout.fileno(), 1)
                    if write_limit is not None:
                        resource.setrlimit(resource.RLIMIT_FSIZE, (write_limit, write_limit))
                    os.execve(binary, [binary, *args], child_env)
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
                    if interrupt_after and interrupt_after in transcript:
                        os.kill(pid, signal.SIGINT)
                        interrupt_after = None
                done, status = os.waitpid(pid, 0)
                self.assertTrue(termios.tcgetattr(terminal)[3] & termios.ECHO)
            finally:
                os.close(terminal)
                if not done:
                    os.kill(pid, signal.SIGKILL)
                    os.waitpid(pid, 0)

            self.assertNotIn(SECRET, transcript)
            self.assertNotIn(NEW_SECRET, transcript)
            self.assertEqual(transcript.lower().count(b"passphrase: "), len(answers),
                             (args, transcript))
            self.assertTrue(os.WIFEXITED(status), (args, status, transcript))
            self.assertEqual(os.WEXITSTATUS(status), 0 if success else 1, (args, transcript))
            if diagnostic is not None:
                self.assertIn(diagnostic, transcript, (args, transcript))
            stdout.seek(0)
            output = stdout.read()
            if not success:
                self.assertEqual(output, b"")
            return output


class CliTest(TerminalTest):
    def lock(self, secret=SECRET):
        size = self.source.stat().st_size
        self.cli("lock", self.source, answers=[secret, secret])
        self.assertEqual(list(self.root.iterdir()), [self.source])
        self.assertEqual(stat.S_IMODE(self.source.stat().st_mode), 0o600)
        ciphertext = self.source.read_bytes()
        self.assertEqual(ciphertext[:6], b"TLOCK\x01")
        self.assertEqual(len(ciphertext), size + 50)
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

    def test_reads_legacy_v1_copy(self):
        # Created with the pre-rename CLI at 22ffd1c using SECRET.
        legacy = self.root / "example.txt.tlock"
        legacy.write_bytes(bytes.fromhex(
            "544c4f434b01916973fd76a1cfc9c2d851d0af1e71690dfdebd54d8211971873"
            "27ec4fa778b6d3b4787b0d1e76763acf378466ea04d8625bbfc1659168694d"
        ))
        self.assertEqual(self.cli("status", legacy), b"locked\n")
        self.assertEqual(self.cli("verify", legacy, answers=[SECRET]), b"")
        self.assertEqual(self.cli("view", legacy, answers=[SECRET]), b"Legacy note.\n")
        self.cli("unlock", legacy, answers=[SECRET])
        self.assertEqual(legacy.read_bytes(), b"Legacy note.\n")

    def test_empty_file_and_fresh_encryption(self):
        self.source.write_bytes(b"")
        first = self.lock()
        self.assertEqual(self.cli("view", self.source, answers=[SECRET]), b"")
        self.cli("unlock", self.source, answers=[SECRET])
        self.assertEqual(self.source.read_bytes(), b"")
        second = self.lock()
        self.assertNotEqual(first[6:22], second[6:22])
        self.assertNotEqual(first[22:34], second[22:34])

    def test_reads_v1_files_from_node_crypto(self):
        for plaintext, encoded in (
            (b"", "544c4f434b01000102030405060708090a0b0c0d0e0f101112131415161718191a1b"
                  "d8be655dbc54f34d360b3a3064a24eb6"),
            (bytes.fromhex("0001ff0d0ac3a900"),
             "544c4f434b01202122232425262728292a2b2c2d2e2f303132333435363738393a3b"
             "607d21bbf536bc01111c9d9023a477681a37cfde2d73eb04"),
        ):
            with self.subTest(plaintext=plaintext):
                ciphertext = bytes.fromhex(encoded)
                self.source.write_bytes(ciphertext)
                self.assertEqual(self.cli("view", self.source, answers=[SECRET]), plaintext)
                self.assertEqual(self.source.read_bytes(), ciphertext)
                self.cli("unlock", self.source, answers=[SECRET])
                self.assertEqual(self.source.read_bytes(), plaintext)

    def test_rejects_malformed_v1_files_before_prompt(self):
        for content in (b"TLOCK\x01" + bytes(43), b"TLOCK\x02" + bytes(44),
                        b"OTHER\x01" + bytes(44)):
            with self.subTest(header=content[:6]):
                self.source.write_bytes(content)
                for command in ("view", "unlock", "edit"):
                    self.cli(command, self.source, success=False)
                    self.assertEqual(self.source.read_bytes(), content)

    def test_rejects_changed_salt_or_nonce(self):
        ciphertext = self.lock()
        for field, offset in (("salt", 6), ("nonce", 22)):
            with self.subTest(field=field):
                damaged = bytearray(ciphertext)
                damaged[offset] ^= 1
                self.source.write_bytes(damaged)
                for command in ("view", "unlock"):
                    self.cli(command, self.source, answers=[SECRET], success=False)
                    self.assertEqual(self.source.read_bytes(), damaged)
                self.assertEqual(list(self.root.iterdir()), [self.source])

    def test_authentication_failure(self):
        ciphertext = self.lock()
        for command in ("view", "unlock", "verify", "passwd"):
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

    def test_status_and_verify_leave_the_file_untouched(self):
        self.assertEqual(self.noninteractive("status", self.source).stdout, b"unlocked\n")
        self.assertEqual(self.source.read_bytes(), self.plaintext)
        ciphertext = self.lock()
        original = self.source.stat()
        self.assertEqual(self.noninteractive("status", self.source).stdout, b"locked\n")
        self.assertEqual(self.cli("verify", self.source, answers=[SECRET]), b"")
        self.assertEqual(self.source.read_bytes(), ciphertext)
        self.assertEqual(self.source.stat().st_ino, original.st_ino)
        self.assertEqual(self.source.stat().st_mtime_ns, original.st_mtime_ns)

        damaged = ciphertext[:-1] + bytes([ciphertext[-1] ^ 1])
        self.source.write_bytes(damaged)
        self.assertEqual(self.cli("status", self.source), b"locked\n")
        for command in ("verify", "passwd"):
            self.cli(command, self.source, answers=[SECRET], success=False)
        self.assertEqual(self.source.read_bytes(), damaged)

    def test_invalid_headers_fail_before_prompt(self):
        for content, reason in ((b"TLOCK", b"truncated"), (b"TLOCK\x01short", b"truncated"),
                                (b"TLOCK\x02" + bytes(100), b"unsupported")):
            self.source.write_bytes(content)
            for command in ("status", "verify", "passwd"):
                self.cli(command, self.source, success=False, diagnostic=reason)
            self.assertEqual(self.source.read_bytes(), content)
        self.source.write_bytes(b"")
        self.assertEqual(self.cli("status", self.source), b"unlocked\n")
        for command in ("verify", "passwd"):
            self.cli(command, self.source, success=False)

    def test_passwd_preserves_contents_and_replaces_passphrase(self):
        ciphertext = self.lock()
        self.assertEqual(self.cli("passwd", self.source, answers=[SECRET, NEW_SECRET, NEW_SECRET]), b"")
        self.assertNotEqual(self.source.read_bytes(), ciphertext)
        self.assertEqual(stat.S_IMODE(self.source.stat().st_mode), 0o600)
        self.cli("verify", self.source, answers=[SECRET], success=False)
        self.assertEqual(self.cli("view", self.source, answers=[NEW_SECRET]), self.plaintext)
        self.assertEqual(list(self.root.iterdir()), [self.source])

    def test_failed_passwd_preserves_ciphertext(self):
        ciphertext = self.lock()
        for answers in ([SECRET, NEW_SECRET, b"mismatch"], [SECRET, b""],
                        [SECRET, None], [SECRET, NEW_SECRET, None]):
            self.cli("passwd", self.source, answers=answers, success=False)
            self.assertEqual(self.source.read_bytes(), ciphertext)
        answers = [SECRET, NEW_SECRET, NEW_SECRET]
        self.cli("passwd", self.source, answers=answers, success=False, write_limit=8)
        with self.source.open("rb") as busy:
            fcntl.flock(busy, fcntl.LOCK_EX)
            self.cli("passwd", self.source, answers=answers, success=False, diagnostic=b"busy")
        self.assertEqual(self.source.read_bytes(), ciphertext)
        self.assertEqual(list(self.root.iterdir()), [self.source])

    def test_rejects_reserved_prefix_before_prompt(self):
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
        record_size = len(self.plaintext) + 50
        for options in ((), ("--keep-original",)):
            for limit in (8, record_size - 1):
                with self.subTest(options=options, limit=limit):
                    self.cli("lock", *options, self.source, answers=[SECRET, SECRET],
                             success=False, write_limit=limit)
                    self.assertEqual(self.source.read_bytes(), self.plaintext)
                    self.assertEqual(list(self.root.iterdir()), [self.source])

    def test_incomplete_ciphertext_snapshot_releases_no_plaintext(self):
        ciphertext = self.lock()
        for command in ("view", "unlock"):
            with self.subTest(command=command):
                self.cli(command, self.source, answers=[SECRET], success=False,
                         write_limit=len(ciphertext) - 1)
                self.assertEqual(self.source.read_bytes(), ciphertext)
                self.assertEqual(list(self.root.iterdir()), [self.source])

    def test_view_fails_when_stdout_cannot_accept_bytes(self):
        ciphertext = self.lock()
        self.cli("view", self.source, answers=[SECRET], success=False,
                 readonly_stdout=True, diagnostic=b"stdout")
        self.assertEqual(self.source.read_bytes(), ciphertext)
        self.assertEqual(list(self.root.iterdir()), [self.source])

    def test_unlock_busy_file(self):
        ciphertext = self.lock()
        with self.source.open("rb") as held:
            fcntl.flock(held, fcntl.LOCK_EX | fcntl.LOCK_NB)
            self.cli("unlock", self.source, answers=[SECRET], success=False,
                     diagnostic=b"File busy or changed")
            self.assertEqual(self.source.read_bytes(), ciphertext)
            self.assertEqual(list(self.root.iterdir()), [self.source])
        self.cli("unlock", self.source, answers=[SECRET])
        self.assertEqual(self.source.read_bytes(), self.plaintext)

    def test_rejects_links_before_prompt(self):
        link = self.root / "link"
        link.symlink_to(self.source)
        for command in ("lock", "status"):
            self.cli(command, link, success=False)
        self.assertTrue(link.is_symlink())
        self.assertEqual(self.source.read_bytes(), self.plaintext)
        link.unlink()
        os.link(self.source, link)
        for command in ("lock", "status"):
            self.cli(command, link, success=False)
        self.assertTrue(link.samefile(self.source))
        self.assertEqual(self.source.read_bytes(), self.plaintext)
        self.assertEqual(set(self.root.iterdir()), {self.source, link})

    def test_overlapping_paths_and_stale_stages_stop_before_prompt(self):
        self.cli("lock", "--recursive", ".", self.source, success=False)
        stage = self.root / ".tlk.abcdef"
        stage.write_bytes(b"partial")
        self.cli("lock", "--recursive", "--resume", ".", success=False)
        self.assertEqual(stage.read_bytes(), b"partial")
        self.assertEqual(self.source.read_bytes(), self.plaintext)

    def test_resume_after_interrupt_between_files(self):
        last = self.root / "z-last"
        last.write_bytes(b"second")
        args = (self.source, last)
        self.cli("lock", *args, answers=[SECRET, SECRET], success=False,
                 interrupt_after=b"Locked ", diagnostic=b"Interrupted.")
        first = self.source.read_bytes()
        self.assertEqual(last.read_bytes(), b"second")
        self.cli("lock", "--resume", *args, answers=[SECRET, SECRET])
        self.assertEqual(self.source.read_bytes(), first)
        self.cli("lock", "--resume", *args, answers=[SECRET])
        self.cli("unlock", *args, answers=[SECRET])
        self.cli("unlock", "--resume", *args)
        self.assertEqual(self.source.read_bytes(), self.plaintext)
        self.assertEqual(last.read_bytes(), b"second")
        self.assertEqual(set(self.root.iterdir()), set(args))

    def test_batch_preflights_every_target_before_prompt(self):
        invalid = self.root / "z-invalid"
        invalid.mkdir()
        plain = invalid / "plain"
        plain.write_bytes(b"plaintext")
        reserved = invalid / "reserved"
        reserved.write_bytes(b"TLOCK")
        link_target = self.root / "link-target"
        link_target.write_bytes(b"link target")
        symlink = invalid / "symlink"
        symlink.symlink_to(link_target)
        hardlink = invalid / "hardlink"
        os.link(link_target, hardlink)
        fifo = invalid / "fifo"
        os.mkfifo(fifo)
        bad_paths = (symlink, hardlink, fifo, invalid / "missing")

        for path in (*bad_paths, reserved, invalid):
            with self.subTest(command="lock", path=path.name):
                self.cli("lock", self.source, path, success=False)
                self.assertEqual(self.source.read_bytes(), self.plaintext)
        self.cli("lock", "--recursive", self.source, invalid, success=False)
        self.assertEqual(self.source.read_bytes(), self.plaintext)

        self.cli("lock", self.source, answers=[SECRET, SECRET])
        ciphertext = self.source.read_bytes()
        for path in (*bad_paths, plain, reserved, invalid):
            with self.subTest(command="unlock", path=path.name):
                self.cli("unlock", self.source, path, success=False)
                self.assertEqual(self.source.read_bytes(), ciphertext)

    def test_batch_recurses_into_hidden_and_nested_directories(self):
        tree = self.root / "tree"
        files = {
            tree / ".hidden" / "note": b"hidden",
            tree / "nested" / "deep" / "note": b"nested",
            self.root / "-note": b"explicit",
        }
        for path, content in files.items():
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(content)
        args = ("--recursive", "--", "-note", "tree")
        self.cli("lock", *args, answers=[SECRET, SECRET])
        for path, content in files.items():
            self.assertEqual(self.cli("view", path, answers=[SECRET]), content)
        self.cli("unlock", *args, answers=[SECRET])
        for path, content in files.items():
            self.assertEqual(path.read_bytes(), content)
        self.assertEqual(self.source.read_bytes(), self.plaintext)

    def test_batch_stops_at_first_failure_and_can_resume(self):
        first, middle, last = (self.root / name for name in ("B-first", "a-middle", "z-last"))
        contents = (b"first", b"middle" * 2048, b"last")
        for path, content in zip((first, middle, last), contents):
            path.write_bytes(content)
        args = (last, middle, first)

        self.cli("lock", *args, answers=[SECRET, SECRET], success=False, write_limit=4096)
        first_ciphertext = first.read_bytes()
        self.assertEqual(self.cli("view", first, answers=[SECRET]), contents[0])
        self.assertEqual(middle.read_bytes(), contents[1])
        self.assertEqual(last.read_bytes(), contents[2])
        self.cli("lock", *args, success=False)
        self.cli("lock", "--resume", *args, answers=[SECRET, SECRET])
        self.assertEqual(first.read_bytes(), first_ciphertext)

        middle_ciphertext = middle.read_bytes()
        last_ciphertext = last.read_bytes()
        self.cli("unlock", *args, answers=[SECRET], success=False, write_limit=4096)
        self.assertEqual(first.read_bytes(), contents[0])
        self.assertEqual(middle.read_bytes(), middle_ciphertext)
        self.assertEqual(last.read_bytes(), last_ciphertext)
        self.cli("unlock", *args, success=False)
        self.cli("unlock", "--resume", *args, answers=[SECRET])
        for path, content in zip((first, middle, last), contents):
            self.assertEqual(path.read_bytes(), content)
        self.assertEqual(set(self.root.iterdir()), {self.source, first, middle, last})

    def test_lock_resume_authenticates_completed_targets_before_changes(self):
        ciphertext = self.lock()
        pending = self.root / "a-pending"
        pending.write_bytes(b"pending")
        tampered = ciphertext[:-1] + bytes([ciphertext[-1] ^ 1])
        for data, secret in ((ciphertext, b"wrong"), (tampered, SECRET)):
            with self.subTest(tampered=data == tampered):
                self.source.write_bytes(data)
                self.cli("lock", "--resume", self.source, pending, answers=[secret, secret],
                         success=False)
                self.assertEqual(pending.read_bytes(), b"pending")
                self.assertEqual(self.source.read_bytes(), data)

    def make_editor(self, script):
        editor = self.root / "test editor"
        editor.write_text("#!/bin/sh\nset -eu\n" + script)
        editor.chmod(0o700)
        return editor

    def edit(self, script, success=True):
        editor = self.make_editor('printf "%s" "$1" > editor-path\n'
                                  'cp "$1" editor-input\ncp "$1" "$1~"\n' + script)
        self.cli("edit", self.source, answers=[SECRET], env={"EDITOR": str(editor)}, success=success)
        workfile = self.root / (self.root / "editor-path").read_text()
        self.assertNotEqual(workfile, self.source)
        self.assertFalse(workfile.exists())
        self.assertFalse(workfile.parent.exists())
        self.assertEqual((self.root / "editor-input").read_bytes(), self.plaintext)

    def test_edit_requires_authentication(self):
        ciphertext = self.lock()
        editor = self.make_editor('printf launched > editor-launched\n')
        marker = self.root / "editor-launched"
        env = {"EDITOR": str(editor)}
        self.cli("edit", self.source, answers=[b"wrong"], success=False, env=env)
        self.assertFalse(marker.exists())
        self.assertEqual(self.source.read_bytes(), ciphertext)

        self.cli("edit", self.source, answers=[SECRET], env=env)
        self.assertEqual(marker.read_bytes(), b"launched")
        self.assertEqual(self.source.read_bytes(), ciphertext)

    def test_edit_rejects_bare_and_relative_editor_paths(self):
        ciphertext = self.lock()
        editor = self.make_editor('printf launched > editor-launched\n')
        for variable in ("EDITOR", "VISUAL"):
            for path, tmpdir in ((editor.name, self.root), ("./" + editor.name, self.root / "missing")):
                with self.subTest(variable=variable, path=path):
                    env = {"PATH": str(self.root), "TMPDIR": str(tmpdir),
                           "EDITOR": "", "VISUAL": str(editor)}
                    env[variable] = path
                    self.cli("edit", self.source, answers=[SECRET], success=False, env=env,
                             diagnostic=f"{variable} must be an absolute path".encode())
                    self.assertFalse((self.root / "editor-launched").exists())
                    self.assertEqual(self.source.read_bytes(), ciphertext)

    def test_edit_editor_precedence(self):
        ciphertext = self.lock()
        editor = self.make_editor('printf launched > editor-launched\n')
        marker = self.root / "editor-launched"
        for env in ({"EDITOR": str(editor), "VISUAL": "invalid"},
                    {"EDITOR": "", "VISUAL": str(editor)}, {"VISUAL": str(editor)}):
            with self.subTest(env=env):
                self.cli("edit", self.source, answers=[SECRET], env=env)
                self.assertEqual(marker.read_bytes(), b"launched")
                marker.unlink()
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

    def test_edit_setup_failures(self):
        ciphertext = self.lock()
        editor = self.make_editor('printf launched > editor-launched\n')
        missing = self.root / "missing"
        for tmpdir, executable, limit, diagnostic in (
            (missing, editor, None, b"creating editor directory"),
            (self.root, editor, 8, b"writing editor file"),
            (self.root, missing, None, b"cannot launch editor"),
        ):
            with self.subTest(failure=diagnostic):
                self.cli("edit", self.source, answers=[SECRET], success=False,
                         env={"TMPDIR": str(tmpdir), "EDITOR": str(executable)},
                         write_limit=limit, diagnostic=diagnostic)
                self.assertEqual(self.source.read_bytes(), ciphertext)
                self.assertEqual(set(self.root.iterdir()), {self.source, editor})

    def test_edit_missing_workfile(self):
        ciphertext = self.lock()
        self.edit('rm "$1"\n', success=False)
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

    def test_tampered_large_file_releases_no_plaintext(self):
        self.source.write_bytes(bytes(range(256)) * 8193)
        ciphertext = self.lock()
        tampered = ciphertext[:-1] + bytes([ciphertext[-1] ^ 1])
        self.source.write_bytes(tampered)
        self.cli("view", self.source, answers=[SECRET], success=False)
        self.cli("unlock", self.source, answers=[SECRET], success=False)
        self.assertEqual(self.source.read_bytes(), tampered)
        self.assertEqual(list(self.root.iterdir()), [self.source])

    def noninteractive(self, *args, code=0):
        result = subprocess.run([BINARY, *args], start_new_session=True,
                                stdin=subprocess.DEVNULL, capture_output=True, timeout=5)
        self.assertEqual(result.returncode, code, (args, result.stderr))
        if code == 0:
            self.assertEqual(result.stderr, b"")
        else:
            self.assertEqual(result.stdout, b"")
            self.assertTrue(result.stderr)
        return result

    def test_help_and_usage_errors(self):
        help_text = self.noninteractive("--help").stdout
        for command in ("lock", "view", "edit", "unlock", "status", "verify", "passwd"):
            self.assertIn(command.encode(), help_text)
            self.assertIn(command.encode(), self.noninteractive(command, "--help").stdout)
            self.noninteractive(command, code=2)
            if command not in ("lock", "unlock"):
                self.noninteractive(command, self.source, "extra", code=2)
            else:
                self.assertIn(b"--resume", self.noninteractive(command, "--help").stdout)
        self.noninteractive("unknown", self.source, code=2)
        self.noninteractive("lock", "--keep-original", code=2)
        self.noninteractive("verify", "--keep-original", code=2)

    def test_end_of_options(self):
        self.source.rename(self.root / "--help")
        self.assertEqual(self.cli("status", "--", "--help"), b"unlocked\n")
        self.cli("lock", "--keep-original", "--", "--help", answers=[SECRET, SECRET])
        self.assertEqual(self.cli("view", "--", "--help.tlk", answers=[SECRET]), self.plaintext)

    def test_version(self):
        self.assertEqual(self.noninteractive("--version").stdout, b"tlk 1.0.0-rc.1\n")

    def test_version_rejects_extra_arguments(self):
        result = self.noninteractive("--version", "extra", code=2)
        self.assertIn(b"tlk --version", result.stderr)

    def test_noninteractive_input_rejected(self):
        result = subprocess.run([BINARY, "lock", self.source], start_new_session=True,
                                input=(SECRET + b"\n") * 2, capture_output=True, timeout=5)
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertEqual(self.source.read_bytes(), self.plaintext)
        self.assertEqual(list(self.root.iterdir()), [self.source])


if __name__ == "__main__":
    unittest.main(verbosity=2)
