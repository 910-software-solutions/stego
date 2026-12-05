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
        with self.subTest("ST-ASR-UC02-R08-T01 a workflow file that is not one plain YAML document is refused: good workflow passes"):
            self.assertEqual(problems(GOOD), [])

    def test_own_workflows_pass(self):
        with self.subTest("ST-ASR-UC02-R08-T06 the workflows of STEGO pass the trigger check: own workflows pass"):
            folder = Path(__file__).resolve().parent.parent / ".github" / "workflows"
            files = sorted(list(folder.glob("*.yml")) + list(folder.glob("*.yaml")))
            self.assertTrue(files)
            self.assertEqual([problem for path in files for problem in triggers.check(path)], [])


class Layout(unittest.TestCase):
    """sec-81 L1: the check reads the parsed YAML, so another layout is checked, not passed with no checks."""

    def test_four_space_layout_is_checked(self):
        with self.subTest("ST-ASR-UC02-R08-T01 a workflow file that is not one plain YAML document is refused: four space layout is checked"):
            text = "on:\n    push:\n    pull_request:\njobs:\n    test:\n        runs-on: ubuntu-24.04\n"
            self.assertEqual(problems(text), [
                "w.yml: pull_request needs types: [opened, synchronize, reopened, ready_for_review]",
                "w.yml: push needs branches: [main] (or tags only)",
                UNGUARDED])

    def test_list_on_block_is_checked(self):
        with self.subTest("ST-ASR-UC02-R08-T01 a workflow file that is not one plain YAML document is refused: list on block is checked"):
            text = "on:\n  - push\n  - pull_request\njobs:\n  test:\n    runs-on: ubuntu-24.04\n"
            self.assertEqual(problems(text), [
                "w.yml: pull_request needs types: [opened, synchronize, reopened, ready_for_review]",
                "w.yml: push needs branches: [main] (or tags only)",
                UNGUARDED])

    def test_empty_on_block_is_a_problem(self):
        with self.subTest("ST-ASR-UC02-R08-T01 a workflow file that is not one plain YAML document is refused: empty on block is a problem"):
            self.assertEqual(problems("on:\njobs:\n  test:\n    runs-on: ubuntu-24.04\n"), ["w.yml: no on: block"])

    def test_flow_and_quoted_on_pass(self):
        with self.subTest("ST-ASR-UC02-R08-T01 a workflow file that is not one plain YAML document is refused: flow and quoted on pass"):
            text = GOOD.replace("on:\n  push:\n    branches: [main]\n  pull_request:\n    " + TYPES + "\n  workflow_dispatch:\n",
                                "\"on\": {push: {branches: [main]}, pull_request: {" + TYPES + "}}\n")
            self.assertIn('"on": {push', text)
            self.assertEqual(problems(text), [])


class Document(unittest.TestCase):
    """sec-83 K2, K6, K7: the file is one plain YAML document, read as GitHub reads it."""

    def test_quoted_branches_beside_tags_is_a_problem(self):
        # K2
        with self.subTest("ST-ASR-UC02-R08-T01 a workflow file that is not one plain YAML document is refused: quoted branches beside tags is a problem"):
            text = GOOD.replace("    branches: [main]\n", "    tags: ['v*']\n    \"branches\": ['**']\n")
            self.assertEqual(problems(text), ["w.yml: push needs branches: [main] (or tags only)"])

    def test_quoted_branches_ignore_beside_tags_is_a_problem(self):
        # K2
        with self.subTest("ST-ASR-UC02-R08-T01 a workflow file that is not one plain YAML document is refused: quoted branches ignore beside tags is a problem"):
            text = GOOD.replace("    branches: [main]\n", "    tags: ['v*']\n    'branches-ignore': [lane]\n")
            self.assertEqual(problems(text), ["w.yml: push branches-ignore is not allowed"])

    def test_decoy_blocks_in_a_quoted_scalar_are_not_read(self):
        # K6, top level
        with self.subTest("ST-ASR-UC02-R08-T01 a workflow file that is not one plain YAML document is refused: decoy blocks in a quoted scalar are not read"):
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
        with self.subTest("ST-ASR-UC02-R08-T01 a workflow file that is not one plain YAML document is refused: decoy if in a quoted scalar is not read"):
            text = GOOD.replace(f"    if: {GUARD}\n", f"    env:\n      X: \"a\n    if: {GUARD}\n      \"\n")
            self.assertEqual(problems(text), [UNGUARDED])

    def test_second_document_is_a_problem(self):
        # K7
        with self.subTest("ST-ASR-UC02-R08-T01 a workflow file that is not one plain YAML document is refused: second document is a problem"):
            self.assertEqual(problems(GOOD + "---\nname: other\n"), ["w.yml: 2 YAML documents, want 1"])

    def test_anchor_and_alias_are_a_problem(self):
        with self.subTest("ST-ASR-UC02-R08-T01 a workflow file that is not one plain YAML document is refused: anchor and alias are a problem"):
            text = GOOD.replace("    branches: [main]\n", "    branches: &b [main]\n    tags: *b\n")
            self.assertEqual(problems(text), ["w.yml: anchors and aliases are not allowed"])

    def test_duplicate_key_is_a_problem(self):
        with self.subTest("ST-ASR-UC02-R08-T01 a workflow file that is not one plain YAML document is refused: duplicate key is a problem"):
            text = GOOD.replace("name: good\n", "name: good\n\"on\":\n  workflow_dispatch:\n")
            self.assertEqual(problems(text), ["w.yml: top level: duplicate key on"])

    def test_merge_key_is_a_problem(self):
        with self.subTest("ST-ASR-UC02-R08-T01 a workflow file that is not one plain YAML document is refused: merge key is a problem"):
            text = GOOD.replace("    branches: [main]\n", "    branches: [main]\n    <<: {tags: ['v*']}\n")
            self.assertEqual(problems(text), ["w.yml: top level.on.push: merge key << is not allowed"])

    def test_deep_nesting_is_a_problem_of_its_file(self):
        # K10
        with self.subTest("ST-ASR-UC02-R08-T01 a workflow file that is not one plain YAML document is refused: deep nesting is a problem of its file"):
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
        with self.subTest("ST-ASR-UC02-R08-T01 a workflow file that is not one plain YAML document is refused: explicit tag is a problem"):
            for tag in ["!!python/object/apply:os.system ['true']", "!!binary aGk=", "!!timestamp 2026-12-01", "!local x"]:
                with self.subTest(tag):
                    text = GOOD + f"env:\n  X: {tag}\n"
                    self.assertEqual(len(problems(text)), 1)
                    self.assertRegex(problems(text)[0], r"^w\.yml: tag \S+ is not allowed$")

    def test_core_tags_pass(self):
        with self.subTest("ST-ASR-UC02-R08-T01 a workflow file that is not one plain YAML document is refused: core tags pass"):
            text = GOOD + "env:\n  A: !!str 1\n  B: !!int 2\n  C: !!bool true\n  D: !!null ''\n  E: !!float 1.5\n  F: !!seq [a]\n  G: !!map {a: b}\n"
            self.assertEqual(problems(text), [])

    def test_text_that_is_not_yaml_is_a_problem(self):
        with self.subTest("ST-ASR-UC02-R08-T01 a workflow file that is not one plain YAML document is refused: text that is not yaml is a problem"):
            self.assertEqual(problems("on: [push\n")[0][:15], "w.yml: not YAML")


class Triggers(unittest.TestCase):
    """sec-83 K1: only push, pull_request, workflow_dispatch, schedule and workflow_call are allowed."""

    def test_other_events_are_problems(self):
        with self.subTest("ST-ASR-UC02-R08-T02 a trigger other than the allowed ones is refused: other events are problems"):
            for event in ["pull_request_target", "pull_request_review", "pull_request_review_comment", "issue_comment",
                          "create", "workflow_run", "merge_group", "check_suite", "check_run", "status", "deployment"]:
                with self.subTest(event):
                    text = f"name: x\non:\n  {event}:\njobs:\n  test:\n    runs-on: ubuntu-24.04\n"
                    self.assertEqual(problems(text), [
                        f"w.yml: trigger {event} is not allowed (allowed: push, pull_request, workflow_dispatch, schedule, workflow_call)"])

    def test_pull_request_review_reproduction_is_a_problem(self):
        with self.subTest("ST-ASR-UC02-R08-T02 a trigger other than the allowed ones is refused: pull request review reproduction is a problem"):
            text = "name: x\non:\n  pull_request_review:\n    types: [submitted]\njobs:\n  test:\n    runs-on: ubuntu-24.04\n    steps:\n      - run: echo hi\n"
            self.assertEqual(len(problems(text)), 1)

    def test_allowed_events_pass(self):
        with self.subTest("ST-ASR-UC02-R08-T02 a trigger other than the allowed ones is refused: allowed events pass"):
            text = "on:\n  workflow_dispatch:\n  schedule:\n    - cron: '0 3 * * *'\n  workflow_call:\njobs:\n  test:\n    runs-on: ubuntu-24.04\n"
            self.assertEqual(problems(text), [])

    def test_pull_request_types_must_match(self):
        with self.subTest("ST-ASR-UC02-R08-T02 a trigger other than the allowed ones is refused: pull request types must match"):
            text = GOOD.replace(TYPES, "types: [opened, synchronize, reopened]")
            self.assertEqual(problems(text), ["w.yml: pull_request needs types: [opened, synchronize, reopened, ready_for_review]"])


class PushBranches(unittest.TestCase):
    """sec-81 L2: tags do not turn off the branch check of a push trigger."""

    def push(self, block):
        return problems(GOOD.replace("  push:\n    branches: [main]\n", "  push:\n" + block))

    def test_all_branches_with_tags_is_a_problem(self):
        with self.subTest("ST-ASR-UC02-R08-T03 a push trigger runs only for main or for tags: all branches with tags is a problem"):
            self.assertEqual(self.push("    branches: ['**']\n    tags: ['v*']\n"),
                             ["w.yml: push needs branches: [main] (or tags only)"])

    def test_branches_ignore_with_tags_is_a_problem(self):
        with self.subTest("ST-ASR-UC02-R08-T03 a push trigger runs only for main or for tags: branches ignore with tags is a problem"):
            self.assertEqual(self.push("    branches-ignore: [lane]\n    tags: ['v*']\n"),
                             ["w.yml: push branches-ignore is not allowed"])

    def test_main_with_tags_passes(self):
        with self.subTest("ST-ASR-UC02-R08-T03 a push trigger runs only for main or for tags: main with tags passes"):
            self.assertEqual(self.push("    branches: [main]\n    tags: ['v*']\n"), [])

    def test_tags_only_passes(self):
        with self.subTest("ST-ASR-UC02-R08-T03 a push trigger runs only for main or for tags: tags only passes"):
            self.assertEqual(self.push("    tags: ['v*']\n"), [])

    def test_push_without_branches_is_a_problem(self):
        with self.subTest("ST-ASR-UC02-R08-T03 a push trigger runs only for main or for tags: push without branches is a problem"):
            self.assertEqual(self.push("    paths: ['**']\n"), ["w.yml: push needs branches: [main] (or tags only)"])

    def test_push_to_main_without_pull_request_passes(self):
        with self.subTest("ST-ASR-UC02-R08-T03 a push trigger runs only for main or for tags: push to main without pull request passes"):
            text = GOOD.replace("  pull_request:\n    " + TYPES + "\n", "")
            self.assertNotIn("pull_request:", text)
            self.assertEqual(problems(text), [])


class Guard(unittest.TestCase):
    """sec-81 L3 and sec-83 K3, K4, K5: a job of a pull request workflow must skip a draft."""

    def test_guard_joined_to_one_term_passes(self):
        with self.subTest("ST-ASR-UC02-R08-T04 a job of a pull request workflow passes only when its if: skips a draft: guard joined to one term passes"):
            self.assertEqual(problems(with_if("${{ (github.ref == 'refs/heads/main' || inputs.all) && (" + GUARD + ") }}")), [])

    def test_wrapped_guard_passes(self):
        with self.subTest("ST-ASR-UC02-R08-T04 a job of a pull request workflow passes only when its if: skips a draft: wrapped guard passes"):
            self.assertEqual(problems(with_if("${{ " + GUARD + " }}")), [])

    def test_or_outside_the_first_term_is_a_problem(self):
        # L3
        with self.subTest("ST-ASR-UC02-R08-T04 a job of a pull request workflow passes only when its if: skips a draft: or outside the first term is a problem"):
            self.assertEqual(problems(with_if("${{ (true) || (true) && (" + GUARD + ") }}")), [UNGUARDED])

    def test_parentheses_in_string_literals_do_not_count(self):
        # K3
        with self.subTest("ST-ASR-UC02-R08-T04 a job of a pull request workflow passes only when its if: skips a draft: parentheses in string literals do not count"):
            self.assertEqual(problems(with_if("${{ ('(' == '(') || (')' == ')') && (" + GUARD + ") }}")), [UNGUARDED])

    def test_escaped_quote_in_a_literal_does_not_end_it(self):
        with self.subTest("ST-ASR-UC02-R08-T04 a job of a pull request workflow passes only when its if: skips a draft: escaped quote in a literal does not end it"):
            self.assertEqual(problems(with_if("${{ ('it''s (' == 'x') && (" + GUARD + ") }}")), [])

    def test_unterminated_literal_is_a_problem(self):
        with self.subTest("ST-ASR-UC02-R08-T04 a job of a pull request workflow passes only when its if: skips a draft: unterminated literal is a problem"):
            self.assertEqual(problems(with_if("${{ ('x == 'y') && (" + GUARD + ") }}")), [UNGUARDED])

    def test_text_outside_the_expression_is_a_problem(self):
        # K4
        with self.subTest("ST-ASR-UC02-R08-T04 a job of a pull request workflow passes only when its if: skips a draft: text outside the expression is a problem"):
            self.assertEqual(problems(with_if("${{ true }} && github.event_name == 'push' && ${{ true }}")), [UNGUARDED])
            self.assertEqual(problems(with_if("${{ true }} && (" + GUARD + ")")), [UNGUARDED])

    def test_white_space_around_the_expression_is_a_problem(self):
        # K8
        with self.subTest("ST-ASR-UC02-R08-T04 a job of a pull request workflow passes only when its if: skips a draft: white space around the expression is a problem"):
            for value in ["|\n      ${{ github.event_name == 'push' }}",
                          "\" ${{ github.event_name == 'push' }}\"",
                          "\"${{ github.event_name == 'push' }} \"",
                          "${{ github.event_name == 'push' && (true) }}}",
                          "|\n      ${{ " + GUARD + " }}"]:
                with self.subTest(value):
                    self.assertEqual(problems(with_if(value)), [UNGUARDED])

    def test_second_expression_start_is_a_problem(self):
        with self.subTest("ST-ASR-UC02-R08-T04 a job of a pull request workflow passes only when its if: skips a draft: second expression start is a problem"):
            self.assertEqual(problems(with_if("${{ (" + GUARD + ") && ${{ true }}")), [UNGUARDED])

    def test_braces_in_a_string_literal_do_not_end_the_expression(self):
        with self.subTest("ST-ASR-UC02-R08-T04 a job of a pull request workflow passes only when its if: skips a draft: braces in a string literal do not end the expression"):
            self.assertEqual(problems(with_if("${{ contains(github.ref, '}}') && (" + GUARD + ") }}")), [])

    def test_block_expression_without_braces_passes(self):
        with self.subTest("ST-ASR-UC02-R08-T04 a job of a pull request workflow passes only when its if: skips a draft: block expression without braces passes"):
            self.assertEqual(problems(with_if("|\n      (" + GUARD + ")\n      && true")), [])

    def test_push_only_conjunction_passes(self):
        with self.subTest("ST-ASR-UC02-R08-T04 a job of a pull request workflow passes only when its if: skips a draft: push only conjunction passes"):
            self.assertEqual(problems(with_if("${{ github.event_name == 'push' && github.ref == 'refs/heads/main' }}")), [])

    def test_push_term_beside_an_or_is_a_problem(self):
        with self.subTest("ST-ASR-UC02-R08-T04 a job of a pull request workflow passes only when its if: skips a draft: push term beside an or is a problem"):
            self.assertEqual(problems(with_if("github.event_name == 'push' && true || true")), [UNGUARDED])

    def job_after_guarded(self, condition):
        return problems(GOOD + f"  after:\n    needs: test\n    if: {condition}\n    runs-on: ubuntu-24.04\n")

    def test_need_of_a_skipped_job_passes(self):
        with self.subTest("ST-ASR-UC02-R08-T05 a job that needs a skipped job passes only when no status function runs it: need of a skipped job passes"):
            self.assertEqual(problems(GOOD + "  after:\n    needs: [test]\n    runs-on: ubuntu-24.04\n"), [])

    def test_success_or_true_after_a_skipped_need_is_a_problem(self):
        # K5
        with self.subTest("ST-ASR-UC02-R08-T05 a job that needs a skipped job passes only when no status function runs it: success or true after a skipped need is a problem"):
            self.assertEqual(self.job_after_guarded("success() || true"),
                             [f"w.yml: job after runs on a draft pull request: its if: needs {GUARD}"])

    def test_status_function_in_another_case_is_a_problem(self):
        # K9
        with self.subTest("ST-ASR-UC02-R08-T05 a job that needs a skipped job passes only when no status function runs it: status function in another case is a problem"):
            for condition in ["Always()", "${{ SUCCESS() || true }}", "${{ !Cancelled() }}"]:
                with self.subTest(condition):
                    self.assertEqual(self.job_after_guarded(condition),
                                     [f"w.yml: job after runs on a draft pull request: its if: needs {GUARD}"])

    def test_always_after_a_skipped_need_is_a_problem(self):
        with self.subTest("ST-ASR-UC02-R08-T05 a job that needs a skipped job passes only when no status function runs it: always after a skipped need is a problem"):
            self.assertEqual(self.job_after_guarded("${{ always() }}"),
                             [f"w.yml: job after runs on a draft pull request: its if: needs {GUARD}"])

    def test_unguarded_reusable_call_is_a_problem(self):
        with self.subTest("ST-ASR-UC02-R08-T04 a job of a pull request workflow passes only when its if: skips a draft: unguarded reusable call is a problem"):
            text = GOOD.replace(f"    if: {GUARD}\n    runs-on: ubuntu-24.04\n    steps:\n      - run: true\n",
                                "    uses: ./.github/workflows/other.yml\n")
            self.assertEqual(problems(text), [UNGUARDED])


TARGET_TYPES = "types: [opened, synchronize, reopened, ready_for_review, edited]"
DRAFT_STEP = """      - name: A draft has no signed pass
        if: github.event.pull_request.draft
        run: |
          echo "::error::draft"
          exit 1
"""
TARGET = f"""name: gate
on:
  pull_request_target:
    {TARGET_TYPES}
jobs:
  signed-pass:
    runs-on: ubuntu-24.04
    steps:
{DRAFT_STEP}      - run: true
"""


def problems_as(name, text):
    with tempfile.TemporaryDirectory() as folder:
        path = Path(folder) / name
        path.write_text(text)
        return triggers.check(path)


class PullRequestTarget(unittest.TestCase):
    """Security amendment A1 and review sec-109 (M1, L4): only the signed-pass gate may run on pull_request_target,
    reruns when its base changes, and fails a draft instead of skipping it."""

    def test_signed_pass_gate_may_use_pull_request_target(self):
        with self.subTest("ST-ASR-UC02-R08-T07 pull_request_target is allowed only for the signed-pass gate, alone,"
                          " rerun on edited, failing a draft: the gate passes"):
            self.assertEqual(problems_as("sdlc-signed-pass.yml", TARGET), [])

    def test_other_files_and_loose_forms_are_refused(self):
        with self.subTest("ST-ASR-UC02-R08-T07 pull_request_target is allowed only for the signed-pass gate, alone,"
                          " rerun on edited, failing a draft: other files, triggers, types, skips and draft steps are"
                          " refused"):
            self.assertEqual(problems_as("other.yml", TARGET), [
                "other.yml: trigger pull_request_target is not allowed (allowed: push, pull_request, workflow_dispatch,"
                " schedule, workflow_call)"])
            name = "sdlc-signed-pass.yml"
            mixed = TARGET.replace("on:\n", "on:\n  workflow_dispatch:\n")
            self.assertEqual(problems_as(name, mixed), [f"{name}: pull_request_target must be the only trigger"])
            for types in ["types: [opened, synchronize, reopened, ready_for_review]", "types: [opened, synchronize]"]:
                self.assertEqual(problems_as(name, TARGET.replace(TARGET_TYPES, types)), [
                    f"{name}: pull_request_target needs types: [opened, synchronize, reopened, ready_for_review,"
                    " edited]"])
            for condition in ["github.event.pull_request.draft == false", "always()", "true"]:
                text = TARGET.replace("    runs-on:", f"    if: {condition}\n    runs-on:")
                self.assertEqual(problems_as(name, text), [
                    f"{name}: job signed-pass has an if:, and a skipped job counts as a passing check"])
            draft = [f"{name}: job signed-pass must fail a draft: its first step needs if:"
                     " github.event.pull_request.draft and a run that ends with exit 1"]
            for step in [DRAFT_STEP.replace("exit 1", "exit 0"),
                         DRAFT_STEP.replace("if: github.event.pull_request.draft", "if: false"),
                         DRAFT_STEP.replace("        if: github.event.pull_request.draft\n", ""),
                         ""]:
                self.assertEqual(problems_as(name, TARGET.replace(DRAFT_STEP, step)), draft, step)
            moved = TARGET.replace(DRAFT_STEP + "      - run: true\n", "      - run: true\n" + DRAFT_STEP)
            self.assertEqual(problems_as(name, moved), draft)



BATCH = """name: batch-test
on:
  push:
    branches: ['conveyor/batch-*']
jobs:
  batch-test:
    runs-on: ubuntu-24.04
    steps:
      - run: true
"""


class BatchPush(unittest.TestCase):
    """The batch test (work item lifecycle v1): only batch-test.yml may run on a push to Conveyor's batch branches."""

    def test_batch_test_may_run_on_conveyor_batch_branches(self):
        with self.subTest("ST-ASR-UC02-R08-T08 a push to Conveyor's batch branches is allowed only for the batch test,"
                          " alone: the batch test passes"):
            self.assertEqual(problems_as("batch-test.yml", BATCH), [])

    def test_other_files_and_forms_are_refused(self):
        with self.subTest("ST-ASR-UC02-R08-T08 a push to Conveyor's batch branches is allowed only for the batch test,"
                          " alone: other files, triggers, fields and patterns are refused"):
            self.assertEqual(problems_as("other.yml", BATCH), ["other.yml: push needs branches: [main] (or tags only)"])
            name = "batch-test.yml"
            only = f"{name}: a push to conveyor/batch-* must be the only trigger, with branches only"
            self.assertEqual(problems_as(name, BATCH.replace("on:\n", "on:\n  workflow_dispatch:\n")), [only])
            self.assertEqual(problems_as(name, BATCH.replace("    branches: ['conveyor/batch-*']\n",
                                                             "    branches: ['conveyor/batch-*']\n    tags: ['v*']\n")),
                             [only])
            for branches in ["['conveyor/*']", "['conveyor/batch-*', main]", "['**']", "['conveyor-build/batch-*']"]:
                text = BATCH.replace("['conveyor/batch-*']", branches)
                self.assertEqual(problems_as(name, text), [f"{name}: push needs branches: [main] (or tags only)"],
                                 branches)

if __name__ == "__main__":
    unittest.main()
