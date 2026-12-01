#!/usr/bin/env python3
"""Check that STEGO's workflows run no CI on draft pull requests and none on pushes to other branches than main.

Usage: check-workflow-triggers.py [--workflows <folder>]

Review comes first, then CI once: a draft pull request runs no job, and CI runs when the pull request is marked
ready for review. For every workflow file in the folder (.github/workflows by default) the check asks:

- a pull_request trigger lists exactly the types opened, synchronize, reopened and ready_for_review, so marking a
  pull request ready starts the workflow and a required check does not stay pending;
- a workflow that a pull request triggers skips each job of a draft's run: the job's if: is
  github.event_name != 'pull_request' || github.event.pull_request.draft == false, alone or joined to the job's own
  condition as ${{ (<own>) && (<guard>) }} (a caller of a reusable workflow skips the whole call), or its if: is a
  plain conjunction with github.event_name == 'push' or github.event_name != 'pull_request', or it needs a skipped
  job and its if: has no always(), cancelled() or failure() that would run it after a skipped need;
- a push trigger names its branches (only main) or its tags, so a push to a lane, feature or scratch branch starts
  nothing: when it names branches, they are [main] also when it names tags, and it has no branches-ignore;
- a workflow with a push trigger to main also has a pull_request trigger, so its checks run on a ready pull request
  before the merge.

The check reads the files as text in the layout the workflows use (two spaces per level), needs no YAML library,
and runs no code of the workflows. It fails closed: an on: or jobs: block in another layout (a list, or keys at an
indentation that is not two spaces) is a problem, so a file that the check cannot read does not pass. It prints one line per problem and exits 1 when there is any, 0 when there is
none, and 2 when it was called wrongly.
"""

import argparse
import re
import sys
from pathlib import Path

TYPES = "[opened, synchronize, reopened, ready_for_review]"
GUARD = "github.event_name != 'pull_request' || github.event.pull_request.draft == false"


def block_end(lines, start, indent):
    """The index after the block that starts at lines[start] and holds the lines indented deeper than indent."""
    i = start + 1
    end = i
    while i < len(lines):
        line = lines[i]
        if line.strip() and not line.lstrip().startswith("#"):
            if len(line) - len(line.lstrip()) <= indent:
                break
            end = i + 1
        i += 1
    return end


def keys(lines, start, end, indent):
    """The keys at one indentation inside lines[start:end], each with its block's lines."""
    found = {}
    pattern = re.compile(r"^" + " " * indent + r"([A-Za-z0-9_-]+):(.*)$")
    i = start
    while i < end:
        match = pattern.match(lines[i])
        if match:
            stop = block_end(lines, i, indent)
            found[match.group(1)] = (match.group(2).strip(), lines[i + 1:stop])
            i = stop
        else:
            i += 1
    return found


def layout(lines, start, end, name):
    """The problem when the block lines[start:end] is not a map with its keys at two spaces, else None."""
    body = [line for line in lines[start:end] if line.strip() and not line.lstrip().startswith("#")]
    if not body:
        return f"{name}: block has no keys"
    top = re.compile(r"^  [A-Za-z0-9_-]+:(\s|$)")
    if len(body[0]) - len(body[0].lstrip()) != 2:
        return f"{name}: block keys are not at two spaces"
    for line in body:
        indent = len(line) - len(line.lstrip())
        if indent < 2 or (indent == 2 and not top.match(line)):
            return f"{name}: block line is not a key at two spaces: {line.strip()}"
    return None


def balanced(expression):
    """Whether the parentheses of expression close in order, so it is one term when it is put in parentheses."""
    depth = 0
    for character in expression:
        if character == "(":
            depth += 1
        elif character == ")":
            depth -= 1
            if depth < 0:
                return False
    return depth == 0


def section(lines, name):
    for i, line in enumerate(lines):
        if line.rstrip() == name + ":":
            return i + 1, block_end(lines, i, 0)
    return None


def guarded(condition):
    """Whether the job's if: carries the draft guard, alone or as the last of two conditions joined with &&."""
    if condition == GUARD:
        return True
    match = re.fullmatch(r"\$\{\{\s*\((.*)\)\s*&&\s*\((.*)\)\s*\}\}", condition)
    return bool(match) and balanced(match.group(1)) and match.group(2) == GUARD


def unwrap(condition):
    match = re.fullmatch(r"\$\{\{\s*(.*?)\s*\}\}", condition)
    return match.group(1) if match else condition


def never_on_pull_requests(condition):
    """Whether the job's if: is a plain conjunction with a term that no pull_request event meets."""
    expression = unwrap(condition)
    if "||" in expression or "(" in expression.replace("cancelled()", ""):
        return False
    terms = [term.strip() for term in expression.split("&&")]
    return "github.event_name == 'push'" in terms or "github.event_name != 'pull_request'" in terms


STATUS = re.compile(r"\b(always|cancelled|failure)\(\)")


def needs_of(value, body):
    if value.startswith("["):
        return [name.strip() for name in value.strip("[]").split(",") if name.strip()]
    if value:
        return [value]
    return [line.strip()[2:].strip() for line in body if line.strip().startswith("- ")]


def draft_safe(jobs):
    """The jobs that a draft pull request's run skips: those with the guard, those whose if: no pull request meets,
    and those that need a skipped job and whose if: has no status function that runs it after a skipped need."""
    safe = set()
    changed = True
    while changed:
        changed = False
        for job, body in jobs.items():
            if job in safe:
                continue
            fields = keys(body, 0, len(body), 4)
            condition = fields.get("if", ("", []))[0]
            need = fields.get("needs")
            needed = needs_of(need[0], need[1]) if need else []
            if (condition and (guarded(condition) or never_on_pull_requests(condition))) or (
                    not STATUS.search(condition) and any(name in safe for name in needed)):
                safe.add(job)
                changed = True
    return safe


def check(path):
    problems = []
    lines = path.read_text().split("\n")
    on = section(lines, "on")
    if on is None:
        return [f"{path.name}: no on: block"]
    shape = layout(lines, on[0], on[1], "on")
    if shape is not None:
        return [f"{path.name}: {shape}"]
    triggers = keys(lines, on[0], on[1], 2)
    pull = triggers.get("pull_request")
    push = triggers.get("push")
    if "pull_request_target" in triggers:
        problems.append(f"{path.name}: pull_request_target is not allowed")
    if pull is not None:
        fields = keys(pull[1], 0, len(pull[1]), 4)
        types = fields.get("types")
        if types is None or types[0] != TYPES:
            problems.append(f"{path.name}: pull_request needs types: {TYPES}")
    if push is not None:
        fields = keys(push[1], 0, len(push[1]), 4)
        if "branches-ignore" in fields:
            problems.append(f"{path.name}: push branches-ignore is not allowed")
        if ("branches" in fields or "tags" not in fields) and fields.get("branches", ("",))[0] != "[main]":
            problems.append(f"{path.name}: push needs branches: [main] (or tags only)")
        if "branches" in fields and pull is None:
            problems.append(f"{path.name}: push to main without a pull_request trigger: its checks do not run on a ready pull request")
    if pull is not None:
        jobs = section(lines, "jobs")
        if jobs is None:
            return problems + [f"{path.name}: no jobs: block"]
        shape = layout(lines, jobs[0], jobs[1], "jobs")
        if shape is not None:
            return problems + [f"{path.name}: {shape}"]
        bodies = {job: body for job, (_, body) in keys(lines, jobs[0], jobs[1], 2).items()}
        safe = draft_safe(bodies)
        for job in bodies:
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
