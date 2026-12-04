#!/usr/bin/env python3
"""Check that check-work-item-ids.py refuses a commit of a change that names no work item, accepts the Work-Item
trailer of Cockpit's commit contract with a full work item id, and that STEGO's sdlc.yaml keeps to Cockpit's settings
format (sdlc.settings/1)."""

import contextlib
import importlib.util
import io
import os
from pathlib import Path
import re
import subprocess
import tempfile
import unittest

import yaml


spec = importlib.util.spec_from_file_location("workitems", Path(__file__).with_name("check-work-item-ids.py"))
workitems = importlib.util.module_from_spec(spec)
spec.loader.exec_module(workitems)

ROOT = Path(__file__).resolve().parent.parent
ID = "01a23f60-1111-7aaa-8bbb-0123456789ab"
OTHER = "01a23f60-2222-7aaa-8bbb-0123456789ab"
GIT_ENV = {"GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@example.invalid", "GIT_COMMITTER_NAME": "t",
           "GIT_COMMITTER_EMAIL": "t@example.invalid", "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": os.devnull}


class Repository:
    """A throwaway git repository with one base commit."""

    def __init__(self, folder):
        self.folder = Path(folder)
        self.git("init", "-q", "-b", "main")
        self.commit("base")
        self.base = self.git("rev-parse", "HEAD").strip()

    def git(self, *arguments):
        env = {**os.environ, **GIT_ENV}
        return subprocess.run(["git", "-C", str(self.folder), *arguments], check=True, capture_output=True,
                              text=True, env=env, timeout=30).stdout

    def commit(self, message):
        self.git("commit", "-q", "--allow-empty", "--no-verify", "-m", message)
        return self.git("rev-parse", "HEAD").strip()

    def problems(self, branch=None, main=None, subject="accept"):
        return workitems.check(self.folder, self.base, "HEAD", branch, main, subject)


def run(*arguments):
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        code = workitems.main(list(arguments))
    return code, out.getvalue(), err.getvalue()


class Refused(unittest.TestCase):
    def test_commit_without_trailer_is_refused(self):
        with self.subTest("ST-ASR-UC02-R09-T01 a commit of a change that names no work item is refused"):
            with tempfile.TemporaryDirectory() as folder:
                repository = Repository(folder)
                good = repository.commit(f"Add the check\n\nWork-Item: {ID}")
                bad = repository.commit("Fix a typo\n\nNo trailer here.")
                problems = repository.problems()
                self.assertEqual(len(problems), 1)
                self.assertIn(bad[:12], problems[0])
                self.assertNotIn(good[:12], problems[0])
                self.assertIn("Work-Item: <work item id>", problems[0])

    def test_refusal_exits_one_and_names_each_commit(self):
        with self.subTest("ST-ASR-UC02-R09-T01 a commit of a change that names no work item is refused: exit 1,"
                          " merge commits too"):
            with tempfile.TemporaryDirectory() as folder:
                repository = Repository(folder)
                first = repository.commit("one")
                second = repository.commit("Merge branch 'main' into feature")
                code, out, _ = run("--repo", folder, "--base", repository.base)
                self.assertEqual(code, 1)
                self.assertEqual([line.split()[1] for line in out.splitlines()], [first[:12], second[:12]])

    def test_id_outside_a_trailer_or_not_a_full_id_is_refused(self):
        with self.subTest("ST-ASR-UC02-R09-T01 a commit of a change that names no work item is refused: the id"
                          " only in the subject or body, another key, a short or changed id"):
            with tempfile.TemporaryDirectory() as folder:
                repository = Repository(folder)
                messages = [
                    f"body\n\nThe body names {ID} in a sentence.",
                    f"space key\n\nWork item: {ID}",
                    f"other key\n\nWork-Items: {ID}",
                    f"paragraph after\n\nWork-Item: {ID}\n\nA paragraph after the trailer.",
                    "short\n\nWork-Item: 01a23f60",
                    f"upper\n\nWork-Item: {ID.upper()}",
                    f"two in one\n\nWork-Item: {ID} {OTHER}",
                    f"braces\n\nWork-Item: {{{ID}}}",
                ]
                for message in messages:
                    repository.commit(message)
                problems = repository.problems(subject="refuse")
                self.assertEqual(len(problems), len(messages), problems)
                self.assertEqual(len(repository.problems()), len(messages), problems)

    def test_one_bad_trailer_beside_a_good_one_is_refused(self):
        with self.subTest("ST-ASR-UC02-R09-T01 a commit of a change that names no work item is refused: one bad"
                          " Work-Item line beside a good one"):
            with tempfile.TemporaryDirectory() as folder:
                repository = Repository(folder)
                repository.commit(f"mixed\n\nWork-Item: {ID}\nWork-Item: WI-3")
                problems = repository.problems()
                self.assertEqual(len(problems), 1)
                self.assertIn("WI-3", problems[0])


class Accepted(unittest.TestCase):
    def test_work_item_trailer_passes(self):
        with self.subTest("ST-ASR-UC02-R09-T02 a Work-Item trailer with the full work item id is accepted"):
            with tempfile.TemporaryDirectory() as folder:
                repository = Repository(folder)
                repository.commit(f"Add tests\n\nWhy they are needed.\n\nWork-Item: {ID}")
                repository.commit(f"Add docs\n\nWork-Item: {ID}\nSigned-off-by: t <t@example.invalid>")
                repository.commit(f"Any case of key\n\nwork-item: {ID}")
                repository.commit(f"Batch conflict fix\n\nWork-Item: {ID}\nWork-Item: {OTHER}")
                repository.commit("Another version of UUID\n\nWork-Item: 0b6c1c2e-4d3a-4f5e-9a8b-7c6d5e4f3a2b")
                self.assertEqual(repository.problems(), [])
                code, out, _ = run("--repo", folder, "--base", repository.base)
                self.assertEqual((code, out), (0, ""))

    def test_base_commit_is_not_checked(self):
        with self.subTest("ST-ASR-UC02-R09-T02 a Work-Item trailer with the full work item id is accepted: only the"
                          " change's commits"):
            with tempfile.TemporaryDirectory() as folder:
                repository = Repository(folder)
                self.assertEqual(repository.problems(), [])

    def test_branch_name_is_checked_when_given(self):
        with self.subTest("ST-ASR-UC02-R09-T03 a branch is wi/<work item id> or a Conveyor batch branch"):
            with tempfile.TemporaryDirectory() as folder:
                repository = Repository(folder)
                repository.commit(f"start\n\nWork-Item: {ID}")
                self.assertEqual(repository.problems(f"wi/{ID}"), [])
                self.assertEqual(repository.problems("conveyor-build/batch-7"), [])
                self.assertEqual(repository.problems("conveyor/batch-12"), [])
                for branch in ["feat/the-check", f"wi/{ID}-slug", "wi/01a23f60", f"feature/wi/{ID}",
                               "batch/stego-2026-12-04-07", "conveyor/batch-", "conveyor/batch-7x",
                               "conveyor-build/batch-x", "conveyor/other-7"]:
                    self.assertEqual(repository.problems(branch),
                                     [f"branch {branch} is not wi/<work item id> or a Conveyor batch branch"])

    def test_unknown_revision_exits_two(self):
        with self.subTest("ST-ASR-UC02-R09-T03 a branch is wi/<work item id> or a Conveyor batch branch: a revision"
                          " that is not one exits 2"):
            with tempfile.TemporaryDirectory() as folder:
                Repository(folder)
                for base in ["no-such-ref", "--output=x", ""]:
                    code, out, err = run("--repo", folder, "--base=" + base)
                    self.assertEqual((code, out), (2, ""))
                    self.assertTrue(err)
                code, out, err = run("--repo", folder, "--base=HEAD", "--main=no-such-ref")
                self.assertEqual((code, out), (2, ""))
                self.assertTrue(err)


class Subject(unittest.TestCase):
    def test_full_id_in_subject_passes_until_switched_off(self):
        with self.subTest("ST-ASR-UC02-R09-T05 the full id in the subject passes until the subject form is switched"
                          " off"):
            with tempfile.TemporaryDirectory() as folder:
                repository = Repository(folder)
                first = repository.commit(f"{ID}: the id at the start")
                second = repository.commit(f"fix(check): the id in parentheses ({ID})")
                self.assertEqual(repository.problems(), [])
                refused = repository.problems(subject="refuse")
                self.assertEqual([line.split()[1] for line in refused], [first[:12], second[:12]])
                code, out, _ = run("--repo", folder, "--base", repository.base, "--subject", "refuse")
                self.assertEqual(code, 1)
                self.assertEqual(len(out.splitlines()), 2)

    def test_switch_comes_from_the_environment(self):
        with self.subTest("ST-ASR-UC02-R09-T05 the full id in the subject passes until the subject form is switched"
                          " off: WORK_ITEM_SUBJECT"):
            with tempfile.TemporaryDirectory() as folder:
                repository = Repository(folder)
                repository.commit(f"{ID} in the subject")
                for value, expected in [(None, 0), ("", 0), ("accept", 0), ("refuse", 1), ("off", 2)]:
                    saved = os.environ.pop("WORK_ITEM_SUBJECT", None)
                    try:
                        if value is not None:
                            os.environ["WORK_ITEM_SUBJECT"] = value
                        code, _, _ = run("--repo", folder, "--base", repository.base)
                    finally:
                        os.environ.pop("WORK_ITEM_SUBJECT", None)
                        if saved is not None:
                            os.environ["WORK_ITEM_SUBJECT"] = saved
                    self.assertEqual(code, expected, value)

    def test_partial_or_changed_id_in_subject_is_refused(self):
        with self.subTest("ST-ASR-UC02-R09-T05 the full id in the subject passes until the subject form is switched"
                          " off: only a full id that stands alone"):
            with tempfile.TemporaryDirectory() as folder:
                repository = Repository(folder)
                subjects = [f"short {ID[:8]}", f"upper {ID.upper()}", f"longer {ID}0", f"joined x{ID}",
                            f"suffix {ID}-2", f"body only\n\nThe body names {ID}."]
                for subject in subjects:
                    repository.commit(subject)
                self.assertEqual(len(repository.problems()), len(subjects))

    def test_bad_trailer_fails_even_with_id_in_subject(self):
        with self.subTest("ST-ASR-UC02-R09-T05 the full id in the subject passes until the subject form is switched"
                          " off: a bad trailer still fails"):
            with tempfile.TemporaryDirectory() as folder:
                repository = Repository(folder)
                repository.commit(f"{ID} in the subject\n\nWork-Item: WI-3")
                self.assertEqual(len(repository.problems()), 1)


class Merges(unittest.TestCase):
    def branch_with_merge(self, folder, merged_into_main):
        """A work branch from base with one commit, then a merge of a second line of commits into it. When
        merged_into_main, the second line is main's; else it is another branch that main does not have."""
        repository = Repository(folder)
        repository.git("checkout", "-q", "-b", "wi")
        work = repository.commit(f"work\n\nWork-Item: {ID}")
        repository.git("checkout", "-q", "-b", "other", repository.base)
        other = repository.commit("a commit of main or of another branch, with no id")
        main = repository.git("rev-parse", "HEAD").strip() if merged_into_main else repository.base
        repository.git("checkout", "-q", "wi")
        repository.git("merge", "-q", "--no-ff", "--no-edit", "other")
        merge = repository.git("rev-parse", "HEAD").strip()
        return repository, main, work, other, merge

    def test_merge_of_main_is_exempt(self):
        with self.subTest("ST-ASR-UC02-R09-T06 a merge of main into a work branch is exempt"):
            with tempfile.TemporaryDirectory() as folder:
                repository, main, _, _, _ = self.branch_with_merge(folder, True)
                problems = workitems.check(repository.folder, main, "wi", main=main)
                self.assertEqual(problems, [])
                code, out, _ = run("--repo", folder, "--base", main)
                self.assertEqual((code, out), (0, ""))

    def test_merge_of_another_branch_is_not_exempt(self):
        with self.subTest("ST-ASR-UC02-R09-T06 a merge of main into a work branch is exempt: not a merge of another"
                          " branch, nor its commits"):
            with tempfile.TemporaryDirectory() as folder:
                repository, main, _, other, merge = self.branch_with_merge(folder, False)
                problems = workitems.check(repository.folder, main, "wi", main=main)
                self.assertEqual([line.split()[1] for line in problems], [other[:12], merge[:12]])

    def test_first_parent_on_main_does_not_exempt(self):
        with self.subTest("ST-ASR-UC02-R09-T06 a merge of main into a work branch is exempt: not when only its"
                          " first parent is on main"):
            with tempfile.TemporaryDirectory() as folder:
                repository = Repository(folder)
                repository.git("checkout", "-q", "-b", "other")
                other = repository.commit("a commit of another branch, with no id")
                repository.git("checkout", "-q", "-b", "wi", repository.base)
                repository.git("merge", "-q", "--no-ff", "--no-edit", "other")
                merge = repository.git("rev-parse", "HEAD").strip()
                problems = workitems.check(repository.folder, repository.base, "wi")
                self.assertEqual([line.split()[1] for line in problems], [other[:12], merge[:12]])

    def test_merge_with_its_own_id_passes(self):
        with self.subTest("ST-ASR-UC02-R09-T06 a merge of main into a work branch is exempt: another merge passes"
                          " with its id"):
            with tempfile.TemporaryDirectory() as folder:
                repository, main, _, other, merge = self.branch_with_merge(folder, False)
                repository.git("commit", "-q", "--amend", "-m", f"Merge branch 'other'\n\nWork-Item: {ID}")
                problems = workitems.check(repository.folder, main, "HEAD", main=main)
                self.assertEqual([line.split()[1] for line in problems], [other[:12]])


FIELDS = {"schema", "repo", "project", "engineer", "review", "reviewer", "go_live", "merge", "checks_run_in", "setup",
          "checks", "inputs", "e2e", "nightly", "cluster", "batch"}
REQUIRED = {"schema", "repo", "project", "engineer", "review", "go_live", "checks_run_in", "checks"}
CHECK_FIELDS = {"id", "run", "cwd", "env", "timeout", "needs", "optional"}
E2E_FIELDS = {"id", "run", "workflow", "job", "runs"}


class OwnSettings(unittest.TestCase):
    def test_stego_settings_keep_to_the_format(self):
        with self.subTest("ST-ASR-UC02-R09-T04 STEGO's sdlc.yaml keeps to Cockpit's settings format"):
            settings = yaml.safe_load((ROOT / "sdlc.yaml").read_text(encoding="utf-8"))
            self.assertLessEqual(set(settings), FIELDS)
            self.assertLessEqual(REQUIRED, set(settings))
            self.assertEqual(settings["schema"], "sdlc.settings/1")
            self.assertEqual(settings["repo"], "910-software-solutions/stego")
            self.assertTrue(workitems.ID.fullmatch(settings["project"]))
            self.assertEqual(settings["review"], "required")
            self.assertTrue(settings["reviewer"])
            self.assertEqual(settings["go_live"], "release")
            self.assertEqual(settings["checks_run_in"], "cluster")
            if "cluster" in settings:
                self.assertRegex(settings["cluster"]["image"], r"^[^@\s]+@sha256:[0-9a-f]{64}$")
                self.assertEqual(settings["cluster"]["services"], ["postgres"])
            ids = [check["id"] for check in settings["checks"]]
            self.assertEqual(len(ids), len(set(ids)))
            for check in settings["checks"]:
                self.assertLessEqual(set(check), CHECK_FIELDS, check["id"])
                self.assertRegex(check["id"], r"^[a-z0-9][a-z0-9-]*$")
                self.assertLessEqual(len(check["id"]), 40)
                self.assertIsInstance(check["run"], str)
                self.assertRegex(check.get("timeout", "15m"), r"^[0-9]+(s|m|h)$")
                self.assertLessEqual(set(check.get("needs", [])), {"postgres"})
                self.assertTrue(all(isinstance(value, str) for value in check.get("env", {}).values()))
            work_items = [check for check in settings["checks"] if check["id"] == "work-item-ids"]
            self.assertEqual(len(work_items), 1)
            self.assertIn("scripts/check-work-item-ids.py", work_items[0]["run"])
            self.assertIn(work_items[0]["env"]["WORK_ITEM_SUBJECT"], workitems.SUBJECT_MODES)
            e2e_ids = [suite["id"] for suite in settings["e2e"]]
            self.assertEqual(len(e2e_ids), len(set(e2e_ids)))
            workflows = ROOT / ".github" / "workflows"
            for suite in settings["e2e"]:
                self.assertLessEqual(set(suite), E2E_FIELDS, suite["id"])
                self.assertRegex(suite["id"], r"^[a-z0-9][a-z0-9-]*$")
                self.assertTrue((ROOT / suite["workflow"]).parent == workflows and (ROOT / suite["workflow"]).is_file(),
                                suite["id"])
                jobs = yaml.safe_load((ROOT / suite["workflow"]).read_text(encoding="utf-8"))["jobs"]
                self.assertIn(suite["job"], jobs, suite["id"])
                self.assertLessEqual(set(suite.get("runs", [])), {"nightly", "release", "manual"})


if __name__ == "__main__":
    unittest.main()
