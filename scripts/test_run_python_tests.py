#!/usr/bin/env python3
"""Check that the Python runner writes each unittest result as assure record reads it."""

import contextlib
import importlib.util
import io
import json
from pathlib import Path
import sys
import tempfile
import unittest


spec = importlib.util.spec_from_file_location("runner", Path(__file__).with_name("run-python-tests.py"))
runner = importlib.util.module_from_spec(spec)
spec.loader.exec_module(runner)

SUITE = '''
import unittest


class Fixture(unittest.TestCase):
    def test_cases(self):
        with self.subTest("ST-FIX-INV01-T holds"):
            self.assertEqual(4, 2 + 2)
        with self.subTest("ST-FIX-INV02-T breaks"):
            self.assertEqual(5, 2 + 2)
        with self.subTest("ST-FIX-INV03-T waits"):
            self.skipTest("no network")

    @unittest.expectedFailure
    def test_known_gap(self):
        self.assertEqual(5, 2 + 2)

    @unittest.expectedFailure
    def test_gap_closed(self):
        with self.subTest("ST-FIX-INV04-T was a gap"):
            self.assertEqual(4, 2 + 2)
'''


class RunnerChecks(unittest.TestCase):
    def test_results(self):
        with self.subTest("ST-ASR-DS01-T03 The Python runner counts only a real pass as passed, and names each subtest by its description"):
            with tempfile.TemporaryDirectory() as folder:
                suite = Path(folder) / "suite"
                suite.mkdir()
                (suite / "test_fixture.py").write_text(SUITE)
                output = Path(folder) / "results.json"
                with contextlib.redirect_stderr(io.StringIO()):
                    code = runner.main(["--start", str(suite), "--output", str(output)])
                sys.modules.pop("test_fixture", None)
                self.assertEqual(0, code)
                document = json.loads(output.read_text())
            self.assertEqual(1, document["format"])
            results = {entry["name"]: (entry["result"], entry["detail"]) for entry in document["tests"]}
            self.assertEqual(("passed", ""), results["[ST-FIX-INV01-T holds]"])
            self.assertEqual("failed", results["[ST-FIX-INV02-T breaks]"][0])
            self.assertIn("5 != 4", results["[ST-FIX-INV02-T breaks]"][1])
            self.assertEqual(("skipped", "no network"), results["[ST-FIX-INV03-T waits]"])
            self.assertEqual(("failed", "a subtest failed"), results["test_cases"])
            self.assertEqual("skipped", results["test_known_gap"][0])
            self.assertTrue(results["test_known_gap"][1].startswith("expected failure"))
            self.assertEqual(("failed", "unexpected success"), results["test_gap_closed"])
            self.assertEqual(("failed", "unexpected success"), results["[ST-FIX-INV04-T was a gap]"])
            for entry in document["tests"]:
                self.assertIn(entry["result"], ("passed", "failed", "skipped"))

    def test_selection(self):
        with self.subTest("ST-ASR-DS01-T05 The Python runner runs only the tests it is given by name, and a name that does not load fails"):
            with tempfile.TemporaryDirectory() as folder:
                suite = Path(folder) / "suite"
                suite.mkdir()
                (suite / "test_fixture_chosen.py").write_text(SELECTED)
                (suite / "test_fixture_other.py").write_text(SELECTED.replace("Chosen", "Other"))
                output = Path(folder) / "results.json"
                with contextlib.redirect_stderr(io.StringIO()):
                    code = runner.main(["--start", str(suite), "--output", str(output),
                                        "--test", "test_fixture_chosen.Chosen",
                                        "--test", "test_fixture_chosen.Missing"])
                for module in ("test_fixture_chosen", "test_fixture_other"):
                    sys.modules.pop(module, None)
                self.assertEqual(0, code)
                document = json.loads(output.read_text())
            results = {entry["test"]: entry["result"] for entry in document["tests"]}
            self.assertEqual("passed", results.pop("test_fixture_chosen.Chosen.test_runs"))
            self.assertEqual("passed", results.pop("test_fixture_chosen.Chosen.test_also_runs"))
            # The name that does not load is a failed test; no test of the other file or class runs.
            self.assertEqual(["failed"], list(results.values()), results)
            self.assertTrue(all("Other" not in test for test in results), results)


SELECTED = '''
import unittest


class Chosen(unittest.TestCase):
    def test_runs(self):
        pass

    def test_also_runs(self):
        pass


class Left(unittest.TestCase):
    def test_left_out(self):
        pass
'''


if __name__ == "__main__":
    unittest.main()
