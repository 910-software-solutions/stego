#!/usr/bin/env python3
"""Check that every commit of a change names its work item (ST-ASR-UC02-R09).

Usage: check-work-item-ids.py --base <rev> [--head <rev>] [--main <rev>] [--subject accept|refuse] [--branch <name>]
                              [--repo <folder>]

The work item lifecycle (Cockpit page "Software Development Work Item Lifecycle", version 98, R1) says that every
branch and commit names its work item. Cockpit's commit contract (draft 1, 4 Dec 2026) fixes how, the same in every
repository:

- a work item id is a full UUID in its canonical lowercase hyphenated form, of any version (moved tasks keep their
  old id); a short prefix is no id;
- a commit names its work item with a Work-Item trailer in its trailer block (the last paragraph), one line per
  work item: "Work-Item: <id>". Readers match the key in any case, as git interpret-trailers does;
- a work item's branch is wi/<id>; Conveyor's batch branches are conveyor-build/batch-<n> and
  conveyor/batch-<n>;
- until Conveyor's squash trailer is live, a commit also passes when its subject holds the full id; after that the
  trailer is required (contract section "Transition and merge commits");
- a merge commit that brings main into a work branch is exempt only when both hold (tightened 7:00 AM ET, 4 Dec):
  the commit has 2+ parents and a non-first parent is reachable from main; and its tree equals git's own clean merge
  of its parents (git merge-tree --write-tree <p1> <p2>, with the attributes of the empty tree, succeeds and prints
  the same tree). A merge that resolved
  conflicts or carries any extra change is not exempt and needs the id like any other commit. git merge-tree takes
  two parents, so a merge of three or more parents is never exempt. The commits that a merge brings in from a branch
  other than main are in base..head and are checked like the others;
- checkers refuse a shallow clone, because reachability and the merge tree cannot be computed;
- where it is enforced: never only by a repository's own check script, because the change under review can edit it.
  The gate is Cockpit, Conveyor or review; this script is a fast local hint.

The check reads the commits that the head has and the base has not (git rev-list base..head) in the repository
folder (the current folder by default). A commit passes when it is such a merge of main, or when its trailer block
has at least one Work-Item trailer and each Work-Item trailer's value is one id, or, with --subject accept, when it
has no Work-Item trailer and its subject holds an id with no letter, digit or - just before or after it. --subject
takes its default from the variable WORK_ITEM_SUBJECT (accept when it is not set): sdlc.yaml sets it in the check's
env, so the subject form is switched off there. --main names main's tip (the base by default: sdlc_check's SDLC_BASE
is main's tip the branch is on). With --branch, the branch name must be wi/<id> or a batch branch.

The check needs the whole history of base..head: in a shallow repository, git log stops at the shallow boundary and
would hide commits, so the check refuses to run there. It runs no code of the commits and changes nothing. It prints
one line per problem, with each control character of a subject, trailer value or branch name written as \\xNN so a
commit message cannot rewrite the terminal, and exits 1 when there is any problem, 0 when there is none, and 2 when
it was called wrongly or cannot read the commits.
"""

import argparse
import os
import re
import subprocess
import sys

TRAILER = "Work-Item"
ID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")
IN_SUBJECT = re.compile(r"(?<![0-9A-Za-z-])" + ID.pattern + r"(?![0-9A-Za-z-])")
SUBJECT_MODES = ("accept", "refuse")
BRANCH = re.compile(r"wi/" + ID.pattern + r"|conveyor-build/batch-[0-9]+|conveyor/batch-[0-9]+")
CONTROL = re.compile(r"[\x00-\x1f\x7f-\x9f]")
FIELDS = 5
EMPTY_TREE = "4b825dc642cb6eb9a060e54bf8d69288fbee4904"


class Unusable(Exception):
    """A call that the check cannot use, with the reason."""


def shown(text):
    """The text with each control character, ANSI escapes included, written as \\xNN."""
    return CONTROL.sub(lambda match: f"\\x{ord(match.group()):02x}", text)


def run(repo, arguments, codes=(0,), env=None):
    """The result of git with the arguments, when its exit code is one of codes."""
    try:
        result = subprocess.run(["git", "-C", str(repo), *arguments], capture_output=True, text=True,
                                encoding="utf-8", errors="replace", timeout=60,
                                env=None if env is None else {**os.environ, **env})
    except (OSError, subprocess.TimeoutExpired) as error:
        raise Unusable(f"git {' '.join(arguments)} failed: {error}") from None
    if result.returncode not in codes:
        raise Unusable(f"git {' '.join(arguments)} failed: {shown(result.stderr.strip())}")
    return result


def git(repo, *arguments):
    return run(repo, arguments).stdout


def revision(repo, rev):
    """The full commit ID that rev names."""
    if not rev or rev.startswith("-"):
        raise Unusable(f"{rev!r} is not a revision")
    return git(repo, "rev-parse", "--verify", "--quiet", "--end-of-options", rev + "^{commit}").strip()


def reachable(repo, commit, main):
    """Tells if commit is reachable from main."""
    return run(repo, ["merge-base", "--is-ancestor", commit, main], (0, 1)).returncode == 0


def clean_merge(repo, tree, parents):
    """Tells if tree is exactly git's own merge of the two parents, with no conflict. git reads the attributes from
    the empty tree, so the branch's own .gitattributes (merge=union, for one) cannot make a conflicting merge look
    clean (commit contract, 7:25 AM ET, 4 Dec)."""
    result = run(repo, ["--attr-source=" + EMPTY_TREE, "merge-tree", "--write-tree", "--no-messages", parents[0],
                        parents[1]], (0, 1), {"GIT_ATTR_SOURCE": EMPTY_TREE})
    return result.returncode == 0 and result.stdout.split("\n", 1)[0].strip() == tree


def merge_of_main(repo, tree, parents, main):
    """Tells if the commit is a merge of main into the branch that adds nothing of its own."""
    if len(parents) < 2 or not any(reachable(repo, parent, main) for parent in parents[1:]):
        return False
    return len(parents) == 2 and clean_merge(repo, tree, parents)


def commits(repo, base, head):
    """The commits of base..head, oldest first, each as (commit, tree, parents, subject, values of its Work-Item
    trailers). A commit message cannot hold NUL, so NUL alone separates the fields and the records (git log -z)."""
    for rev in (base, head):
        revision(repo, rev)
    if git(repo, "rev-parse", "--is-shallow-repository").strip() != "false":
        raise Unusable("the repository is shallow: the check needs the whole history of base..head (fetch with"
                       " --unshallow)")
    form = "%H%x00%T%x00%P%x00%s%x00%(trailers:key=" + TRAILER + ",valueonly,unfold)"
    text = git(repo, "log", "-z", "--reverse", "--format=" + form, "--end-of-options", f"{base}..{head}")
    # git log -z ends each record, the last one too, with NUL.
    if text and not text.endswith("\x00"):
        raise Unusable("git log gave a record that does not end with NUL")
    fields = text[:-1].split("\x00") if text else []
    if len(fields) % FIELDS:
        raise Unusable(f"git log gave {len(fields)} fields, not a multiple of {FIELDS}")
    found = []
    for at in range(0, len(fields), FIELDS):
        commit, tree, parents, subject, values = fields[at:at + FIELDS]
        found.append((commit, tree, parents.split(), subject,
                      [value.strip() for value in values.split("\n") if value.strip()]))
    return found


def check(repo, base, head, branch=None, main=None, subject_mode="accept"):
    """One problem line for each commit of base..head, and for the branch, that does not name its work item."""
    if subject_mode not in SUBJECT_MODES:
        raise Unusable(f"the subject mode {subject_mode!r} is not accept or refuse")
    main = revision(repo, base if main is None else main)
    problems = []
    if branch is not None and not BRANCH.fullmatch(branch):
        problems.append(f"branch {shown(branch)} is not wi/<work item id> or a Conveyor batch branch")
    for commit, tree, parents, subject, values in commits(repo, base, head):
        if merge_of_main(repo, tree, parents, main):
            continue
        if not values and subject_mode == "accept" and IN_SUBJECT.search(subject):
            continue
        if not values:
            problems.append(f"commit {commit[:12]} names no work item: add a '{TRAILER}: <work item id>' trailer"
                            f" ({shown(subject)})")
        for value in values:
            if not ID.fullmatch(value):
                problems.append(f"commit {commit[:12]} has a {TRAILER} trailer that is not one full work item id:"
                                f" {shown(value)} ({shown(subject)})")
    return problems


def main(argv):
    parser = argparse.ArgumentParser(description="Check that every commit of a change names its work item.")
    parser.add_argument("--base", required=True, help="the commit the change starts from (not checked)")
    parser.add_argument("--head", default="HEAD", help="the last commit of the change (HEAD by default)")
    parser.add_argument("--main", help="main's tip, for merges of main into the branch (the base by default)")
    parser.add_argument("--subject", choices=SUBJECT_MODES, default=os.environ.get("WORK_ITEM_SUBJECT") or "accept",
                        help="accept or refuse the id in the subject (WORK_ITEM_SUBJECT, else accept)")
    parser.add_argument("--branch",
                        help="also check that this branch name is wi/<work item id> or a Conveyor batch branch")
    parser.add_argument("--repo", default=".", help="the repository folder (the current folder by default)")
    arguments = parser.parse_args(argv)
    try:
        problems = check(arguments.repo, arguments.base, arguments.head, arguments.branch, arguments.main,
                         arguments.subject)
    except Unusable as error:
        print(error, file=sys.stderr)
        return 2
    for problem in problems:
        print(problem)
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
