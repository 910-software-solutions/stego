#!/usr/bin/env python3
"""Check scripts/runtime-bump-records.py, the step of scripts/runtime-bump.sh that writes the new entry of the
migration identity and the new row of docs/upgrade.md.

Each test writes the two files in a temporary folder and runs the script there as a process, with the environment
that runtime-bump.sh gives it. It reaches no network.
"""

import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

SCRIPT = Path(__file__).resolve().parent / "runtime-bump-records.py"
OLD_SUM = "h1:" + "A" * 43 + "="
NEW_SUM = "h1:" + "B" * 43 + "="
ENV = {"OLD_VERSION": "v0.263.0", "OLD_SUM": OLD_SUM, "NEW_VERSION": "v0.264.0", "NEW_SUM": NEW_SUM,
       "OLD_REST": "3.353.0", "NEW_REST": "3.354.0", "NEW_BROWSER": "1.354.0", "NOTE": "a test of it changed"}
IDENTITY = ('package migrationidentity\n\nvar runtimes = map[string]string{\n\t"v0.262.0": "h1:' + "C" * 43
            + '=",\n\t"v0.263.0": "' + OLD_SUM + '",\n}\n')
HEAD = "| rest-crud | browser-service | rpc-service | What changes | How to upgrade |\n| --- | --- | --- | --- | --- |\n"
ROW_352 = "| 3.352.0 | 1.352.0 | 1.352.0 | Runtime v0.262.0. It holds each change of 3.351.0 too. | |\n"
ROW_353 = "| 3.353.0 | 1.353.0 | 1.353.0 | Runtime v0.263.0. It holds each change of 3.352.0 too. | |\n"
NOTE_353 = ("| 3.353.0 | 1.353.0 | 1.353.0 | **Security fix: take it on each deployed service**. postgres-adapter and "
            "the runtime library (runtime v0.263.0). | [Take the code-point order of text](#take) |\n")
TAIL = "\n## Take the code-point order of text\n"
NEW_ROW = ("| 3.354.0 | 1.354.0 | 1.354.0 | Runtime v0.264.0. It holds each change of 3.353.0 too. The archetypes pin "
           "`github.com/910-software-solutions/stego/registry/runtime` v0.264.0 at " + NEW_SUM + ". Runtime v0.264.0 "
           "is v0.263.0 with a test of it changed; no package of the runtime changes. |\n")


class Checkout:
    """A temporary folder with the two files the script writes."""

    def __init__(self, folder, upgrade):
        self.folder = Path(folder)
        (self.folder / "internal/migrationidentity").mkdir(parents=True)
        (self.folder / "docs").mkdir()
        self.identity_path = self.folder / "internal/migrationidentity/migration_identity.go"
        self.upgrade_path = self.folder / "docs/upgrade.md"
        self.identity_path.write_text(IDENTITY, encoding="utf-8")
        self.upgrade_path.write_text(upgrade, encoding="utf-8")

    def bump(self):
        return subprocess.run([sys.executable, "-B", str(SCRIPT)], cwd=self.folder, env={**os.environ, **ENV},
                              capture_output=True, text=True, timeout=60)

    def upgrade(self):
        return self.upgrade_path.read_text(encoding="utf-8")

    def identity(self):
        return self.identity_path.read_text(encoding="utf-8")


class UpgradeRows(unittest.TestCase):
    def bumped(self, upgrade):
        with tempfile.TemporaryDirectory() as folder:
            checkout = Checkout(folder, upgrade)
            result = checkout.bump()
            return result, checkout.upgrade(), checkout.identity()

    def test_runtime_row_is_found_and_new_row_follows_the_release(self):
        with self.subTest("ST-STD-RUNTIME-R04-T06 The runtime bump puts the new runtime row after the last row of "
                          "the old release, beside a note row of that release, and refuses when the old release "
                          "has no runtime row or two"):
            with self.subTest(case="one row"):
                result, upgrade, identity = self.bumped(HEAD + ROW_352 + ROW_353 + TAIL)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(upgrade, HEAD + ROW_352 + ROW_353 + NEW_ROW + TAIL)
                self.assertIn('\t"v0.263.0": "' + OLD_SUM + '",\n\t// v0.264.0 is v0.263.0 with a test of it '
                              'changed; no package source changes. Parts and WorkerParts are those of\n\t// v0.263.0.\n'
                              '\t"v0.264.0": "' + NEW_SUM + '",\n}\n', identity)

            with self.subTest(case="a runtime row and a note row"):
                result, upgrade, _ = self.bumped(HEAD + ROW_352 + ROW_353 + NOTE_353 + TAIL)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(upgrade, HEAD + ROW_352 + ROW_353 + NOTE_353 + NEW_ROW + TAIL)

            with self.subTest(case="a note row first, then the runtime row"):
                result, upgrade, _ = self.bumped(HEAD + ROW_352 + NOTE_353 + ROW_353 + TAIL)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(upgrade, HEAD + ROW_352 + NOTE_353 + ROW_353 + NEW_ROW + TAIL)

            for case, upgrade in (("two runtime rows", HEAD + ROW_352 + ROW_353 + NOTE_353 + ROW_353 + TAIL),
                                  ("a note row and no runtime row", HEAD + ROW_352 + NOTE_353 + TAIL),
                                  ("no row of the old release", HEAD + ROW_352 + TAIL)):
                with self.subTest(case=case):
                    result, after, identity = self.bumped(upgrade)
                    self.assertNotEqual(result.returncode, 0)
                    self.assertIn("runtime-bump: docs/upgrade.md has no single row for 3.353.0 that names "
                                  "Runtime v0.263.0", result.stderr)
                    self.assertEqual(after, upgrade)
                    self.assertEqual(identity, IDENTITY)


if __name__ == "__main__":
    unittest.main()
