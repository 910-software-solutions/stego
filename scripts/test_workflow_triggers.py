#!/usr/bin/env python3
"""Check that check-workflow-triggers.py refuses each workflow form that can run CI on a draft or on another branch
than main (security reviews sec-81 and sec-83), and that the workflows of the repository pass."""

import contextlib
import importlib.util
import io
from pathlib import Path
import tempfile
import unittest
from unittest import mock


spec = importlib.util.spec_from_file_location("triggers", Path(__file__).with_name("check-workflow-triggers.py"))
triggers = importlib.util.module_from_spec(spec)
spec.loader.exec_module(triggers)

GUARD = triggers.GUARD
TYPES = "types: [opened, synchronize, reopened, ready_for_review]"
UNGUARDED = f"w.yml: job test runs on a draft pull request: its if: needs {GUARD}"
GOOD = f"""name: good
on:
  push:
    branches: [main]
  pull_request:
    {TYPES}
  workflow_dispatch:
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


def with_if(condition):
    return GOOD.replace(f"    if: {GUARD}\n", f"    if: {condition}\n")


class Repository(unittest.TestCase):
    def test_good_workflow_passes(self):
        self.assertEqual(problems(GOOD), [])

    def test_own_workflows_pass(self):
        folder = Path(__file__).resolve().parent.parent / ".github" / "workflows"
        files = sorted(list(folder.glob("*.yml")) + list(folder.glob("*.yaml")))
        self.assertTrue(files)
        self.assertEqual([problem for path in files for problem in triggers.check(path)], [])


class Layout(unittest.TestCase):
    """sec-81 L1: the check reads the parsed YAML, so another layout is checked, not passed with no checks."""

    def test_four_space_layout_is_checked(self):
        text = "on:\n    push:\n    pull_request:\njobs:\n    test:\n        runs-on: ubuntu-24.04\n"
        self.assertEqual(problems(text), [
            "w.yml: pull_request needs types: [opened, synchronize, reopened, ready_for_review]",
            "w.yml: push needs branches: [main] (or tags only)",
            UNGUARDED])

    def test_list_on_block_is_checked(self):
        text = "on:\n  - push\n  - pull_request\njobs:\n  test:\n    runs-on: ubuntu-24.04\n"
        self.assertEqual(problems(text), [
            "w.yml: pull_request needs types: [opened, synchronize, reopened, ready_for_review]",
            "w.yml: push needs branches: [main] (or tags only)",
            UNGUARDED])

    def test_empty_on_block_is_a_problem(self):
        self.assertEqual(problems("on:\njobs:\n  test:\n    runs-on: ubuntu-24.04\n"), ["w.yml: no on: block"])

    def test_flow_and_quoted_on_pass(self):
        text = GOOD.replace("on:\n  push:\n    branches: [main]\n  pull_request:\n    " + TYPES + "\n  workflow_dispatch:\n",
                            "\"on\": {push: {branches: [main]}, pull_request: {" + TYPES + "}}\n")
        self.assertIn('"on": {push', text)
        self.assertEqual(problems(text), [])


class Document(unittest.TestCase):
    """sec-83 K2, K6, K7: the file is one plain YAML document, read as GitHub reads it."""

    def test_quoted_branches_beside_tags_is_a_problem(self):
        # K2
        text = GOOD.replace("    branches: [main]\n", "    tags: ['v*']\n    \"branches\": ['**']\n")
        self.assertEqual(problems(text), ["w.yml: push needs branches: [main] (or tags only)"])

    def test_quoted_branches_ignore_beside_tags_is_a_problem(self):
        # K2
        text = GOOD.replace("    branches: [main]\n", "    tags: ['v*']\n    'branches-ignore': [lane]\n")
        self.assertEqual(problems(text), ["w.yml: push branches-ignore is not allowed"])

    def test_decoy_blocks_in_a_quoted_scalar_are_not_read(self):
        # K6, top level
        text = f"""name: "decoy
on:
  pull_request:
    {TYPES}
jobs:
  test:
    if: {GUARD}
"
"on":
  pull_request:
"jobs":
  test:
    runs-on: ubuntu-24.04
    steps:
      - run: echo hi
"""
        self.assertEqual(problems(text), [
            "w.yml: pull_request needs types: [opened, synchronize, reopened, ready_for_review]", UNGUARDED])

    def test_decoy_if_in_a_quoted_scalar_is_not_read(self):
        # K6, job level
        text = GOOD.replace(f"    if: {GUARD}\n", f"    env:\n      X: \"a\n    if: {GUARD}\n      \"\n")
        self.assertEqual(problems(text), [UNGUARDED])

    def test_second_document_is_a_problem(self):
        # K7
        self.assertEqual(problems(GOOD + "---\nname: other\n"), ["w.yml: 2 YAML documents, want 1"])

    def test_anchor_and_alias_are_a_problem(self):
        text = GOOD.replace("    branches: [main]\n", "    branches: &b [main]\n    tags: *b\n")
        self.assertEqual(problems(text), ["w.yml: anchors and aliases are not allowed"])

    def test_duplicate_key_is_a_problem(self):
        text = GOOD.replace("name: good\n", "name: good\n\"on\":\n  workflow_dispatch:\n")
        self.assertEqual(problems(text), ["w.yml: top level: duplicate key on"])

    def test_merge_key_is_a_problem(self):
        text = GOOD.replace("    branches: [main]\n", "    branches: [main]\n    <<: {tags: ['v*']}\n")
        self.assertEqual(problems(text), ["w.yml: top level.on.push: merge key << is not allowed"])

    def test_deep_nesting_is_a_problem_of_its_file(self):
        # K10
        deep = GOOD + "env:\n  X: " + "[" * 1000 + "]" * 1000 + "\n"
        self.assertEqual(problems(deep), ["w.yml: unreadable: nested too deep"])
        with tempfile.TemporaryDirectory() as folder:
            (Path(folder) / "a.yml").write_text(deep)
            (Path(folder) / "b.yml").write_text(GOOD.replace(TYPES, "types: [opened]"))
            output = io.StringIO()
            with mock.patch("sys.argv", ["check", "--workflows", folder]), contextlib.redirect_stdout(output):
                self.assertEqual(triggers.main(), 1)
        self.assertEqual(output.getvalue().splitlines(), [
            "a.yml: unreadable: nested too deep",
            "b.yml: pull_request needs types: [opened, synchronize, reopened, ready_for_review]",
            "2 workflows, 2 problems"])

    def test_explicit_tag_is_a_problem(self):
        # K11
        for tag in ["!!python/object/apply:os.system ['true']", "!!binary aGk=", "!!timestamp 2026-12-01", "!local x"]:
            with self.subTest(tag):
                text = GOOD + f"env:\n  X: {tag}\n"
                self.assertEqual(len(problems(text)), 1)
                self.assertRegex(problems(text)[0], r"^w\.yml: tag \S+ is not allowed$")

    def test_core_tags_pass(self):
        text = GOOD + "env:\n  A: !!str 1\n  B: !!int 2\n  C: !!bool true\n  D: !!null ''\n  E: !!float 1.5\n  F: !!seq [a]\n  G: !!map {a: b}\n"
        self.assertEqual(problems(text), [])

    def test_text_that_is_not_yaml_is_a_problem(self):
        self.assertEqual(problems("on: [push\n")[0][:15], "w.yml: not YAML")


class Triggers(unittest.TestCase):
    """sec-83 K1: only push, pull_request, workflow_dispatch, schedule and workflow_call are allowed."""

    def test_other_events_are_problems(self):
        for event in ["pull_request_target", "pull_request_review", "pull_request_review_comment", "issue_comment",
                      "create", "workflow_run", "merge_group", "check_suite", "check_run", "status", "deployment"]:
            with self.subTest(event):
                text = f"name: x\non:\n  {event}:\njobs:\n  test:\n    runs-on: ubuntu-24.04\n"
                self.assertEqual(problems(text), [
                    f"w.yml: trigger {event} is not allowed (allowed: push, pull_request, workflow_dispatch, schedule, workflow_call)"])

    def test_pull_request_review_reproduction_is_a_problem(self):
        text = "name: x\non:\n  pull_request_review:\n    types: [submitted]\njobs:\n  test:\n    runs-on: ubuntu-24.04\n    steps:\n      - run: echo hi\n"
        self.assertEqual(len(problems(text)), 1)

    def test_allowed_events_pass(self):
        text = "on:\n  workflow_dispatch:\n  schedule:\n    - cron: '0 3 * * *'\n  workflow_call:\njobs:\n  test:\n    runs-on: ubuntu-24.04\n"
        self.assertEqual(problems(text), [])

    def test_pull_request_types_must_match(self):
        text = GOOD.replace(TYPES, "types: [opened, synchronize, reopened]")
        self.assertEqual(problems(text), ["w.yml: pull_request needs types: [opened, synchronize, reopened, ready_for_review]"])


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

    def test_push_without_branches_is_a_problem(self):
        self.assertEqual(self.push("    paths: ['**']\n"), ["w.yml: push needs branches: [main] (or tags only)"])

    def test_push_to_main_without_pull_request_is_a_problem(self):
        text = GOOD.replace("  pull_request:\n    " + TYPES + "\n", "")
        self.assertEqual(problems(text), [
            "w.yml: push to main without a pull_request trigger: its checks do not run on a ready pull request"])


class Guard(unittest.TestCase):
    """sec-81 L3 and sec-83 K3, K4, K5: a job of a pull request workflow must skip a draft."""

    def test_guard_joined_to_one_term_passes(self):
        self.assertEqual(problems(with_if("${{ (github.ref == 'refs/heads/main' || inputs.all) && (" + GUARD + ") }}")), [])

    def test_wrapped_guard_passes(self):
        self.assertEqual(problems(with_if("${{ " + GUARD + " }}")), [])

    def test_or_outside_the_first_term_is_a_problem(self):
        # L3
        self.assertEqual(problems(with_if("${{ (true) || (true) && (" + GUARD + ") }}")), [UNGUARDED])

    def test_parentheses_in_string_literals_do_not_count(self):
        # K3
        self.assertEqual(problems(with_if("${{ ('(' == '(') || (')' == ')') && (" + GUARD + ") }}")), [UNGUARDED])

    def test_escaped_quote_in_a_literal_does_not_end_it(self):
        self.assertEqual(problems(with_if("${{ ('it''s (' == 'x') && (" + GUARD + ") }}")), [])

    def test_unterminated_literal_is_a_problem(self):
        self.assertEqual(problems(with_if("${{ ('x == 'y') && (" + GUARD + ") }}")), [UNGUARDED])

    def test_text_outside_the_expression_is_a_problem(self):
        # K4
        self.assertEqual(problems(with_if("${{ true }} && github.event_name == 'push' && ${{ true }}")), [UNGUARDED])
        self.assertEqual(problems(with_if("${{ true }} && (" + GUARD + ")")), [UNGUARDED])

    def test_white_space_around_the_expression_is_a_problem(self):
        # K8
        for value in ["|\n      ${{ github.event_name == 'push' }}",
                      "\" ${{ github.event_name == 'push' }}\"",
                      "\"${{ github.event_name == 'push' }} \"",
                      "${{ github.event_name == 'push' && (true) }}}",
                      "|\n      ${{ " + GUARD + " }}"]:
            with self.subTest(value):
                self.assertEqual(problems(with_if(value)), [UNGUARDED])

    def test_second_expression_start_is_a_problem(self):
        self.assertEqual(problems(with_if("${{ (" + GUARD + ") && ${{ true }}")), [UNGUARDED])

    def test_braces_in_a_string_literal_do_not_end_the_expression(self):
        self.assertEqual(problems(with_if("${{ contains(github.ref, '}}') && (" + GUARD + ") }}")), [])

    def test_block_expression_without_braces_passes(self):
        self.assertEqual(problems(with_if("|\n      (" + GUARD + ")\n      && true")), [])

    def test_push_only_conjunction_passes(self):
        self.assertEqual(problems(with_if("${{ github.event_name == 'push' && github.ref == 'refs/heads/main' }}")), [])

    def test_push_term_beside_an_or_is_a_problem(self):
        self.assertEqual(problems(with_if("github.event_name == 'push' && true || true")), [UNGUARDED])

    def job_after_guarded(self, condition):
        return problems(GOOD + f"  after:\n    needs: test\n    if: {condition}\n    runs-on: ubuntu-24.04\n")

    def test_need_of_a_skipped_job_passes(self):
        self.assertEqual(problems(GOOD + "  after:\n    needs: [test]\n    runs-on: ubuntu-24.04\n"), [])

    def test_success_or_true_after_a_skipped_need_is_a_problem(self):
        # K5
        self.assertEqual(self.job_after_guarded("success() || true"),
                         [f"w.yml: job after runs on a draft pull request: its if: needs {GUARD}"])

    def test_status_function_in_another_case_is_a_problem(self):
        # K9
        for condition in ["Always()", "${{ SUCCESS() || true }}", "${{ !Cancelled() }}"]:
            with self.subTest(condition):
                self.assertEqual(self.job_after_guarded(condition),
                                 [f"w.yml: job after runs on a draft pull request: its if: needs {GUARD}"])

    def test_always_after_a_skipped_need_is_a_problem(self):
        self.assertEqual(self.job_after_guarded("${{ always() }}"),
                         [f"w.yml: job after runs on a draft pull request: its if: needs {GUARD}"])

    def test_unguarded_reusable_call_is_a_problem(self):
        text = GOOD.replace(f"    if: {GUARD}\n    runs-on: ubuntu-24.04\n    steps:\n      - run: true\n",
                            "    uses: ./.github/workflows/other.yml\n")
        self.assertEqual(problems(text), [UNGUARDED])


if __name__ == "__main__":
    unittest.main()
