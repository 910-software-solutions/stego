#!/usr/bin/env python3
"""Check scripts/runtime-bump-records.py, the step of scripts/runtime-bump.sh that writes the new entry of the
migration identity and the new row of docs/upgrade.md.

Each test writes the two files in a temporary folder and runs the script there as a process, with the environment
that runtime-bump.sh gives it. It reaches no network.
"""

import os
from pathlib import Path
import runpy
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
ROW_352 = "| 3.352.0 | 1.352.0 | 1.352.0 | Runtime v0.262.0. It holds each change of 3.351.0 too. | None. |\n"
ROW_353 = "| 3.353.0 | 1.353.0 | 1.353.0 | Runtime v0.263.0. It holds each change of 3.352.0 too. | None. |\n"
NOTE_353 = ("| 3.353.0 | 1.353.0 | 1.353.0 | **Security fix: take it on each deployed service**. postgres-adapter and "
            "the runtime library (runtime v0.263.0). | [Take the code-point order of text](#take) |\n")
TAIL = "\n## Take the code-point order of text\n"
NEW_ROW = ("| 3.354.0 | 1.354.0 | 1.354.0 | Runtime v0.264.0. It holds each change of 3.353.0 too. The archetypes pin "
           "`github.com/910-software-solutions/stego/registry/runtime` v0.264.0 at " + NEW_SUM + ". Runtime v0.264.0 "
           "is v0.263.0 with a test of it changed; no package of the runtime changes. | None. |\n")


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
    def bumped(self, upgrade, page=""):
        with tempfile.TemporaryDirectory() as folder:
            checkout = Checkout(folder, upgrade)
            (checkout.folder / "docs/operations.md").write_text(page, encoding="utf-8")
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

    def test_a_row_of_the_next_release_gets_its_version(self):
        with self.subTest("ST-STD-RUNTIME-R04-T07 The runtime bump gives each row of the next stego release the new "
                          "versions, and refuses while a page of docs/ leaves a version unnamed"):
            coming = "| the next stego release | the next stego release | the next stego release |"
            one, two = " **Breaking.** The first change. | Do this. |\n", " The second change. | None. |\n"
            new = "| 3.354.0 | 1.354.0 | 1.354.0 |"
            with self.subTest(case="two rows, one of them before the release"):
                result, upgrade, _ = self.bumped(HEAD + coming + one + ROW_352 + ROW_353 + coming + two + TAIL)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(upgrade, HEAD + ROW_352 + ROW_353 + NEW_ROW + new + one + new + two + TAIL)

            for case, row, page, place in (
                    ("the text of a row", " The next stego release repairs it. | None. |\n", "", "docs/upgrade.md:4"),
                    ("a version that follows", " jwt-auth (its version follows in the bump). | None. |\n", "", "docs/upgrade.md:4"),
                    ("another page", one, "# Operations\n\nFrom the next stego\nrelease, it waits.\n",
                     "docs/operations.md:3")):
                with self.subTest(case=case):
                    before = HEAD + ROW_353 + coming + row + TAIL
                    result, after, identity = self.bumped(before, page)
                    self.assertNotEqual(result.returncode, 0)
                    self.assertIn(place, result.stderr)
                    self.assertEqual(after, before)
                    self.assertEqual(identity, IDENTITY)

    def test_each_row_has_an_action(self):
        with self.subTest("ST-STD-RUNTIME-R04-T08 Each row of the table of versions in docs/upgrade.md says what to "
                          "do, and the runtime bump refuses while one does not"):
            start = "| 3.351.0 | 1.351.0 | 1.351.0 | "
            for case, row in (("no cell", start + "A change. |\n"), ("an empty cell", start + "A change. | |\n"),
                              ("a | in code, and no cell", start + "Give `a | b`. |\n"),
                              ("a | after a backslash, and no cell", start + "Give a \\| b. |\n")):
                with self.subTest(case=case):
                    before = HEAD + row + ROW_353 + TAIL
                    result, after, identity = self.bumped(before)
                    self.assertNotEqual(result.returncode, 0)
                    self.assertIn("in the Action of docs/upgrade.md:3\n", result.stderr)
                    self.assertEqual(after, before)
                    self.assertEqual(identity, IDENTITY)

            with self.subTest(case="a | in code, and an action"):
                result, _, _ = self.bumped(HEAD + start + "Give `a | b`. | Run it. |\n" + ROW_353 + TAIL)
                self.assertEqual(result.returncode, 0, result.stderr)

            with self.subTest(case="the page of this repository"):
                records = runpy.run_path(str(SCRIPT))
                page = (SCRIPT.parent.parent / "docs/upgrade.md").read_text(encoding="utf-8")
                self.assertEqual(page.count("\n" + records["TABLE"]), 1)
                self.assertEqual(records["without_action"]("docs/upgrade.md", page), [])


if __name__ == "__main__":
    unittest.main()
