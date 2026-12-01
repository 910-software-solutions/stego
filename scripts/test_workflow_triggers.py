#!/usr/bin/env python3
"""Check that check-workflow-triggers.py fails closed on workflows it cannot read and on loose push and guard forms."""

import importlib.util
from pathlib import Path
import tempfile
import unittest


spec = importlib.util.spec_from_file_location("triggers", Path(__file__).with_name("check-workflow-triggers.py"))
triggers = importlib.util.module_from_spec(spec)
spec.loader.exec_module(triggers)

GUARD = triggers.GUARD
GOOD = f"""name: good
on:
  push:
    branches: [main]
  pull_request:
    types: [opened, synchronize, reopened, ready_for_review]
jobs:
  test:
    if: {GUARD}
    runs-on: ubuntu-24.04
    steps:
      - run: true
"""


def problems(text):
    with tempfile.TemporaryDirectory() as folder:
        path = Path(folder) / "w.yml"
        path.write_text(text)
        return triggers.check(path)


class Layout(unittest.TestCase):
    """sec-81 L1: an on: or jobs: block that is not a map at two spaces is a problem, not a pass with no checks."""

    def test_good_workflow_passes(self):
        self.assertEqual(problems(GOOD), [])

    def test_four_space_on_block_is_a_problem(self):
        text = "on:\n    push:\n    pull_request:\njobs:\n    test:\n        runs-on: ubuntu-24.04\n"
        self.assertEqual(problems(text), ["w.yml: on: block keys are not at two spaces"])

    def test_list_on_block_is_a_problem(self):
        text = "on:\n  - push\n  - pull_request\njobs:\n  test:\n    runs-on: ubuntu-24.04\n"
        self.assertEqual(problems(text), ["w.yml: on: block line is not a key at two spaces: - push"])

    def test_empty_on_block_is_a_problem(self):
        self.assertEqual(problems("on:\njobs:\n  test:\n    runs-on: ubuntu-24.04\n"), ["w.yml: on: block has no keys"])

    def test_four_space_jobs_block_is_a_problem(self):
        text = GOOD.replace("jobs:\n  test:\n", "jobs:\n    test:\n")
        self.assertEqual(problems(text), ["w.yml: jobs: block keys are not at two spaces"])

    def test_own_workflows_pass(self):
        folder = Path(__file__).resolve().parent.parent / ".github" / "workflows"
        files = sorted(list(folder.glob("*.yml")) + list(folder.glob("*.yaml")))
        self.assertTrue(files)
        self.assertEqual([problem for path in files for problem in triggers.check(path)], [])


class PushBranches(unittest.TestCase):
    """sec-81 L2: tags do not turn off the branch check of a push trigger."""

    def push(self, block):
        return problems(GOOD.replace("  push:\n    branches: [main]\n", "  push:\n" + block))

    def test_all_branches_with_tags_is_a_problem(self):
        self.assertEqual(self.push("    branches: ['**']\n    tags: ['v*']\n"),
                         ["w.yml: push needs branches: [main] (or tags only)"])

    def test_branches_ignore_with_tags_is_a_problem(self):
        self.assertEqual(self.push("    branches-ignore: [lane]\n    tags: ['v*']\n"),
                         ["w.yml: push branches-ignore is not allowed"])

    def test_main_with_tags_passes(self):
        self.assertEqual(self.push("    branches: [main]\n    tags: ['v*']\n"), [])

    def test_tags_only_passes(self):
        self.assertEqual(self.push("    tags: ['v*']\n"), [])


class Guard(unittest.TestCase):
    """sec-81 L3: the own condition before the draft guard must be one term in parentheses."""

    def test_guard_joined_to_one_term_is_guarded(self):
        self.assertTrue(triggers.guarded("${{ (github.ref == 'refs/heads/main' || inputs.all) && (" + GUARD + ") }}"))

    def test_or_outside_the_first_term_is_not_guarded(self):
        self.assertFalse(triggers.guarded("${{ (true) || (true) && (" + GUARD + ") }}"))

    def test_job_with_or_outside_the_first_term_is_a_problem(self):
        text = GOOD.replace(f"if: {GUARD}", "if: ${{ (true) || (true) && (" + GUARD + ") }}")
        self.assertEqual(problems(text), [f"w.yml: job test runs on a draft pull request: its if: needs {GUARD}"])


if __name__ == "__main__":
    unittest.main()
