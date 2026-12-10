#!/usr/bin/env python3
"""Check that STEGO's workflows run no CI on draft pull requests and none on pushes to other branches than main.

Usage: check-workflow-triggers.py [--workflows <folder>]

Review comes first, then CI once: a draft pull request runs no job, and CI runs when the pull request is marked
ready for review. For every workflow file in the folder (.github/workflows by default) the check asks:

- the file is one YAML document with no anchors, aliases, merge keys, duplicate keys or explicit tags other than
  the core tags (str, int, bool, null, float, seq, map), and its top level is a map with an on: and a jobs: map; a
  file that the parser cannot read (also one nested too deep) is a problem of that file, and the check goes on;
- each trigger is one of push, pull_request, workflow_dispatch, schedule and workflow_call: another event (such as
  pull_request_target, pull_request_review, issue_comment, create, merge_group or workflow_run) can run CI on a
  draft or on another branch, so it is a problem;
- a pull_request trigger lists exactly the types opened, synchronize, reopened and ready_for_review, so marking a
  pull request ready starts the workflow and a required check does not stay pending;
- a workflow that a pull request triggers skips each job of a draft's run (a caller of a reusable workflow skips the
  whole call): the job's if: is the guard github.event_name != 'pull_request' || github.event.pull_request.draft ==
  false, or a conjunction with no || outside parentheses and with the guard in parentheses as one of its terms, or a
  conjunction with the term github.event_name == 'push' or github.event_name != 'pull_request'; or the job needs a
  skipped job and its if: has no success(), always(), cancelled() or failure() (in any case) that would run it after
  a skipped need. An if: is an expression, or one ${{ }} that is the whole value, with no white space around it;
  string literals do not count as parentheses, operators or }};
- pull_request_target is allowed only in the files of PULL_REQUEST_TARGET, the signed-pass gate of the work item
  lifecycle (security amendment A1 of Cockpit's attestation contract, 4 Dec 2026: the gate must run a protected
  verifier, never the change's, until an org ruleset runs a shared one), as the file's only trigger, with the four
  types and edited (a change of the pull request's base runs the gate again; security review sec-109, M1). A job of
  that file is never skipped: it has no if:, since GitHub counts a skipped job as a passing check (sec-109, L4), and
  its first step is the draft step, if: exactly github.event.pull_request.draft, whose run ends with exit 1, so a
  draft's run fails;
- a push trigger names branches: [main], or names tags and no branches, so a push to a lane, feature or scratch
  branch starts nothing; branches-ignore is a problem. Only the files of BATCH_PUSH (the batch test) may instead
  name branches: [conveyor/batch-*], Conveyor's batch branches, as the only trigger, with no other push field;
- a workflow with a push trigger to main also has a pull_request trigger, so its checks run on a ready pull request
  before the merge.

The check parses each file with PyYAML (python3-yaml) and keeps every key and value as the text of the file, so the
YAML 1.1 key on stays on and a quoted key reads as the key. It runs no code of the workflows. It prints one line per
problem and exits 1 when there is any, 0 when there is none, and 2 when it was called wrongly.
"""

import argparse
import re
import sys
from pathlib import Path

import yaml

TRIGGERS = ("push", "pull_request", "workflow_dispatch", "schedule", "workflow_call")
TYPES = ["opened", "synchronize", "reopened", "ready_for_review"]
GUARD = "github.event_name != 'pull_request' || github.event.pull_request.draft == false"
# Security amendment A1 (Cockpit's attestation contract, 4 Dec 2026): the files that may run on pull_request_target.
PULL_REQUEST_TARGET = ("sdlc-signed-pass.yml",)
# The batch test (ST-ASR-UC02-R13; Conveyor's work item mode): the files that may run on a push to Conveyor's batch
# branches, and the only branch pattern they may name.
BATCH_PUSH = ("batch-test.yml",)
BATCH_BRANCHES = ["conveyor/batch-*"]
TARGET_TYPES = TYPES + ["edited"]
TARGET_DRAFT = "github.event.pull_request.draft"
NEVER_ON_PULL_REQUESTS = ("github.event_name == 'push'", "github.event_name != 'pull_request'")
STATUS = re.compile(r"\b(success|always|cancelled|failure)\s*\(", re.IGNORECASE)
CORE_TAGS = {"tag:yaml.org,2002:" + name for name in ("str", "int", "bool", "null", "float", "seq", "map")}
NULL = "tag:yaml.org,2002:null"


class Unreadable(Exception):
    """A workflow file that the check does not read, with the reason."""


def plain(node, where):
    """The node as dicts, lists and strings (None for a null), with each scalar as its text in the file."""
    if isinstance(node, yaml.ScalarNode):
        return None if node.tag == NULL else node.value
    if isinstance(node, yaml.SequenceNode):
        return [plain(item, where) for item in node.value]
    found = {}
    for key, value in node.value:
        if not isinstance(key, yaml.ScalarNode) or key.tag == NULL:
            raise Unreadable(f"{where}: a key is not a string")
        if key.value == "<<":
            raise Unreadable(f"{where}: merge key << is not allowed")
        if key.value in found:
            raise Unreadable(f"{where}: duplicate key {key.value}")
        found[key.value] = plain(value, f"{where}.{key.value}")
    return found


def load(text):
    """The workflow as plain data. Raises Unreadable for more than one document, an anchor or alias, an explicit tag
    that is not a core tag, a merge key, a duplicate key, nesting too deep for the parser, or text that is not YAML."""
    try:
        documents = 0
        for event in yaml.parse(text, Loader=yaml.SafeLoader):
            if isinstance(event, yaml.AliasEvent) or getattr(event, "anchor", None) is not None:
                raise Unreadable("anchors and aliases are not allowed")
            if getattr(event, "tag", None) not in (None, "!") and event.tag not in CORE_TAGS:
                raise Unreadable(f"tag {event.tag} is not allowed")
            if isinstance(event, yaml.DocumentStartEvent):
                documents += 1
        if documents != 1:
            raise Unreadable(f"{documents} YAML documents, want 1")
        node = yaml.compose(text, Loader=yaml.SafeLoader)
        if not isinstance(node, yaml.MappingNode):
            raise Unreadable("the top level is not a map")
        return plain(node, "top level")
    except yaml.YAMLError as error:
        raise Unreadable(f"not YAML: {str(error).splitlines()[0]}")
    except RecursionError:
        raise Unreadable("unreadable: nested too deep")


def mask(expression):
    """The expression with each character inside a string literal replaced by x, or None when a literal does not
    end. Literals are in single quotes. A '' inside a literal reads here as the end of one literal and the start of
    the next, which masks the same characters."""
    out = []
    i = 0
    while i < len(expression):
        if expression[i] != "'":
            out.append(expression[i])
            i += 1
            continue
        j = i + 1
        while True:
            if j >= len(expression):
                return None
            if expression[j] == "'":
                break
            j += 1
        out.append("'" + "x" * (j - i - 1) + "'")
        i = j + 1
    return "".join(out)


def terms(expression, operator):
    """The terms of the expression split at operator outside parentheses, brackets and string literals, or None
    when the parentheses or literals do not close in order."""
    masked = mask(expression)
    if masked is None:
        return None
    parts = []
    depth = 0
    start = 0
    i = 0
    while i < len(masked):
        character = masked[i]
        if character in "([":
            depth += 1
        elif character in ")]":
            depth -= 1
            if depth < 0:
                return None
        elif depth == 0 and masked.startswith(operator, i):
            parts.append(expression[start:i].strip())
            i += len(operator)
            start = i
            continue
        i += 1
    if depth != 0:
        return None
    parts.append(expression[start:].strip())
    return parts


def expression(condition):
    """The expression of an if: value: the value, or the text inside one ${{ }} that holds the whole value. None
    when ${{ or }} is in another place, since GitHub then reads the value as a string, which is always true: text or
    white space before ${{, or after the first }} outside a string literal (also a newline of an if: | block)."""
    if "${{" not in condition and "}}" not in condition:
        return condition.strip()
    masked = mask(condition)
    if masked is None or not masked.startswith("${{") or masked.count("${{") != 1:
        return None
    if masked.find("}}", 3) != len(condition) - 2:
        return None
    return condition[3:-2].strip()


def conjunction(condition):
    """The terms of the if: when it is a conjunction with no || outside parentheses, else None."""
    text = expression(condition)
    if text is None or terms(text, "||") != [text]:
        return None
    return terms(text, "&&")


def guarded(condition):
    """Whether the if: is the draft guard, or a conjunction with the guard in parentheses as one term."""
    if expression(condition) == GUARD:
        return True
    parts = conjunction(condition)
    return parts is not None and "(" + GUARD + ")" in parts


def never_on_pull_requests(condition):
    """Whether the if: is a conjunction with a term that no pull_request event meets."""
    parts = conjunction(condition)
    return parts is not None and any(term in parts for term in NEVER_ON_PULL_REQUESTS)


def draft_safe(jobs):
    """The jobs that a draft pull request's run skips: those with the guard, those whose if: no pull request meets,
    and those that need a skipped job and whose if: has no status function that runs it after a skipped need."""
    safe = set()
    changed = True
    while changed:
        changed = False
        for job, body in jobs.items():
            if job in safe or not isinstance(body, dict):
                continue
            condition = body.get("if")
            condition = condition if isinstance(condition, str) else ""
            needed = body.get("needs")
            needed = [needed] if isinstance(needed, str) else needed if isinstance(needed, list) else []
            if (condition and (guarded(condition) or never_on_pull_requests(condition))) or (
                    not STATUS.search(condition) and any(name in safe for name in needed)):
                safe.add(job)
                changed = True
    return safe


def triggers_of(on):
    """The triggers of on: as a map from event to its settings, or None when on: has another form."""
    if isinstance(on, str):
        return {on: None}
    if isinstance(on, list) and all(isinstance(event, str) for event in on):
        return {event: None for event in on}
    if isinstance(on, dict):
        return on
    return None


def target_problems(path, workflow, triggers):
    """The problems of a signed-pass gate on pull_request_target (A1, sec-109 M1 and L4)."""
    problems = []
    if list(triggers) != ["pull_request_target"]:
        problems.append(f"{path.name}: pull_request_target must be the only trigger")
    target = triggers["pull_request_target"]
    if (target.get("types") if isinstance(target, dict) else None) != TARGET_TYPES:
        problems.append(f"{path.name}: pull_request_target needs types: [{', '.join(TARGET_TYPES)}]")
    jobs = workflow.get("jobs")
    if not isinstance(jobs, dict) or not jobs:
        return problems + [f"{path.name}: no jobs: block"]
    for job, body in jobs.items():
        body = body if isinstance(body, dict) else {}
        if "if" in body:
            problems.append(f"{path.name}: job {job} has an if:, and a skipped job counts as a passing check")
        steps = body.get("steps")
        first = steps[0] if isinstance(steps, list) and steps and isinstance(steps[0], dict) else {}
        condition, run = first.get("if"), first.get("run")
        if not (isinstance(condition, str) and expression(condition) == TARGET_DRAFT and isinstance(run, str)
                and run.strip().splitlines()[-1:] == ["exit 1"]):
            problems.append(f"{path.name}: job {job} must fail a draft: its first step needs if: {TARGET_DRAFT}"
                            " and a run that ends with exit 1")
    return problems


def check(path):
    try:
        workflow = load(path.read_text())
    except Unreadable as error:
        return [f"{path.name}: {error}"]
    triggers = triggers_of(workflow.get("on"))
    if not triggers:
        return [f"{path.name}: no on: block"]
    problems = []
    for event in triggers:
        if event == "pull_request_target" and path.name in PULL_REQUEST_TARGET:
            problems.extend(target_problems(path, workflow, triggers))
        elif event not in TRIGGERS:
            problems.append(f"{path.name}: trigger {event} is not allowed (allowed: {', '.join(TRIGGERS)})")
    pull = triggers.get("pull_request", False)
    push = triggers.get("push", False)
    if pull is not False:
        types = pull.get("types") if isinstance(pull, dict) else None
        if types != TYPES:
            problems.append(f"{path.name}: pull_request needs types: [{', '.join(TYPES)}]")
    if push is not False:
        fields = push if isinstance(push, dict) else {}
        batch = path.name in BATCH_PUSH and fields.get("branches") == BATCH_BRANCHES
        if batch and (list(triggers) != ["push"] or set(fields) != {"branches"}):
            problems.append(f"{path.name}: a push to {BATCH_BRANCHES[0]} must be the only trigger, with branches only")
        if "branches-ignore" in fields:
            problems.append(f"{path.name}: push branches-ignore is not allowed")
        if not batch and ("branches" in fields or "tags" not in fields) and fields.get("branches") != ["main"]:
            problems.append(f"{path.name}: push needs branches: [main] (or tags only)")
        if not batch and "branches" in fields and pull is False:
            problems.append(f"{path.name}: push to main without a pull_request trigger: its checks do not run on a ready pull request")
    if pull is not False:
        jobs = workflow.get("jobs")
        if not isinstance(jobs, dict) or not jobs:
            return problems + [f"{path.name}: no jobs: block"]
        safe = draft_safe(jobs)
        for job in jobs:
            if job not in safe:
                problems.append(f"{path.name}: job {job} runs on a draft pull request: its if: needs {GUARD}")
    return problems


def main():
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    parser.add_argument("--workflows", default=".github/workflows")
    args = parser.parse_args()
    folder = Path(args.workflows)
    if not folder.is_dir():
        print(f"no folder {folder}", file=sys.stderr)
        return 2
    files = sorted(list(folder.glob("*.yml")) + list(folder.glob("*.yaml")))
    if not files:
        print(f"no workflows in {folder}", file=sys.stderr)
        return 2
    problems = [problem for path in files for problem in check(path)]
    for problem in problems:
        print(problem)
    print(f"{len(files)} workflows, {len(problems)} problems")
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
