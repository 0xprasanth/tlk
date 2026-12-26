"""Run with TLK_PREVIOUS_BINARY pointing to a previous tlk executable."""

import os
from pathlib import Path
import unittest

import cli


class UpgradeTest(cli.TerminalTest):
    def test_interoperability(self):
        previous = Path(os.environ["TLK_PREVIOUS_BINARY"]).resolve()
        for writer, reader in ((previous, cli.BINARY), (cli.BINARY, previous)):
            with self.subTest(writer=writer, reader=reader):
                self.source.write_bytes(self.plaintext)
                self.cli("lock", self.source, answers=[cli.SECRET] * 2, binary=writer)
                locked = self.source.read_bytes()
                self.assertNotEqual(locked, self.plaintext)
                self.assertEqual(self.cli("view", self.source, answers=[cli.SECRET],
                                          binary=reader), self.plaintext)
                self.assertEqual(self.source.read_bytes(), locked)
                self.cli("unlock", self.source, answers=[cli.SECRET], binary=reader)
                self.assertEqual(self.source.read_bytes(), self.plaintext)


if __name__ == "__main__":
    unittest.main(verbosity=2)
