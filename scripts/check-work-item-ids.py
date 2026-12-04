#!/usr/bin/env python3
"""Check that every commit of a change names its work item (ST-ASR-UC02-R09).

Usage: check-work-item-ids.py --base <rev> [--head <rev>] [--branch <name>] [--repo <folder>]

The work item lifecycle (Cockpit page "Software Development Work Item Lifecycle", version 98, R1) says that every
branch and commit names its work item. Cockpit's commit contract (draft 1, 4 Dec 2026) fixes how, the same in every
repository:

- a work item id is a full UUID in its canonical lowercase hyphenated form, of any version (moved tasks keep their
  old id); a short prefix is no id;
- a commit names its work item with a Work-Item trailer in its trailer block (the last paragraph), one line per
  work item: "Work-Item: <id>". Readers match the key in any case, as git interpret-trailers does;
- a work item's branch is wi/<id>; a batch branch of Conveyor is batch/<batch id>.

The check reads the commits that the head has and the base has not (git rev-list base..head, merge commits too) in
the repository folder (the current folder by default). A commit passes when its trailer block has at least one
Work-Item trailer and each Work-Item trailer's value is one id. With --branch, the branch name must be wi/<id> or
batch/<batch id>.

The check runs no code of the commits and changes nothing. It prints one line per problem and exits 1 when there is
any, 0 when there is none, and 2 when it was called wrongly or cannot read the commits.
"""

import argparse
import re
import subprocess
import sys

TRAILER = "Work-Item"
ID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")
BRANCH = re.compile(r"wi/" + ID.pattern + r"|batch/[A-Za-z0-9][A-Za-z0-9._-]*")


class Unusable(Exception):
    """A call that the check cannot use, with the reason."""


def git(repo, *arguments):
    try:
        result = subprocess.run(["git", "-C", str(repo), *arguments], capture_output=True, text=True, timeout=60)
    except (OSError, subprocess.TimeoutExpired) as error:
        raise Unusable(f"git {' '.join(arguments)} failed: {error}") from None
    if result.returncode != 0:
        raise Unusable(f"git {' '.join(arguments)} failed: {result.stderr.strip()}")
    return result.stdout


def commits(repo, base, head):
    """The commits of base..head, oldest first, each as (commit, subject, values of its Work-Item trailers)."""
    for rev in (base, head):
        if not rev or rev.startswith("-"):
            raise Unusable(f"{rev!r} is not a revision")
        git(repo, "rev-parse", "--verify", "--quiet", "--end-of-options", rev + "^{commit}")
    text = git(repo, "log", "--reverse", "--format=%H%x00%s%x00%(trailers:key=" + TRAILER + ",valueonly,unfold)%x1e",
               "--end-of-options", f"{base}..{head}")
    found = []
    for record in text.split("\x1e"):
        record = record.strip("\n")
        if not record:
            continue
        commit, subject, values = record.split("\x00")
        found.append((commit, subject, [value.strip() for value in values.split("\n") if value.strip()]))
    return found


def check(repo, base, head, branch=None):
    """One problem line for each commit of base..head, and for the branch, that does not name its work item."""
    problems = []
    if branch is not None and not BRANCH.fullmatch(branch):
        problems.append(f"branch {branch} is not wi/<work item id> or batch/<batch id>")
    for commit, subject, values in commits(repo, base, head):
        if not values:
            problems.append(f"commit {commit[:12]} names no work item: add a '{TRAILER}: <work item id>' trailer"
                            f" ({subject})")
        for value in values:
            if not ID.fullmatch(value):
                problems.append(f"commit {commit[:12]} has a {TRAILER} trailer that is not one full work item id:"
                                f" {value} ({subject})")
    return problems


def main(argv):
    parser = argparse.ArgumentParser(description="Check that every commit of a change names its work item.")
    parser.add_argument("--base", required=True, help="the commit the change starts from (not checked)")
    parser.add_argument("--head", default="HEAD", help="the last commit of the change (HEAD by default)")
    parser.add_argument("--branch", help="also check that this branch name is wi/<work item id> or batch/<id>")
    parser.add_argument("--repo", default=".", help="the repository folder (the current folder by default)")
    arguments = parser.parse_args(argv)
    try:
        problems = check(arguments.repo, arguments.base, arguments.head, arguments.branch)
    except Unusable as error:
        print(error, file=sys.stderr)
        return 2
    for problem in problems:
        print(problem)
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
