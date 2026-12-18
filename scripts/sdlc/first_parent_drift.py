#!/usr/bin/env python3
"""Nightly: does every first-parent commit on main have a valid signed pass?

The compensating control of amendment A1 for repos the org ruleset can't
cover (jared4robertson/lathe), and a gap alarm for every repo: it checks
each first-parent commit of the checked-out main (fetch-depth 0) above
SDLC_SINCE_SHA, the previous nightly's main sha, along the first-parent chain
(unset: the last 7 days of that chain by committer date; see window()), with the
same rules as the signed-pass check (verify_signed_pass.py: pinned keys only,
revoked refused, A3 by scope, every check covered).

A commit is covered when
- its own tree has a valid item-scope pass, or
- a valid batch-scope pass lists it in `commits` (attestation.md, "Batch fields",
  4:20 AM ET 4 Dec), that pass's `base` is the first parent of the first listed
  commit, each listed commit's first parent is the one listed before it, and the
  last listed commit's tree equals the pass's `tree`. Conveyor fast-forwards
  main over a batch's commits (or its per-item squash chain), and only the
  batch head's tree was checked; base and commits are signed, so the batch
  can't be stretched over a commit it never contained.
Work-item ids in commit messages never count.
A commit whose tree has no sdlc.yaml predates the lifecycle and is skipped,
unless its first parent has one: a commit that removes sdlc.yaml is a gap
unless a valid batch pass lists it.
Every other commit is a gap: listed, and the job fails. It fails closed:
an unreachable Cockpit or GitHub is a failure, never "no gaps".

Parked (Dale, 9:20 PM ET 5 Dec): while the pinned file pins no keys at all
(`"keys": {}`), signing is parked under v1 and nothing can be signed, so the
check says "signing parked under v1" and passes, before any request. It
enforces again by itself as soon as one key is pinned. A pinned file that is
missing, unreadable or malformed still fails closed.
"""
import json
import os
import re
import subprocess
import sys
import time
import urllib.parse  # every request goes through v.fetch: https only, no redirects, 8 MiB cap

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import verify_signed_pass as v  # noqa: E402


def git(*args):
    return subprocess.run(["git", *args], check=True, capture_output=True).stdout


def first_parent_walk(ref):
    """Every first-parent commit of ref back to the root, newest first:
    (sha, tree, first parent or None, committer time in epoch seconds, message)."""
    out = git("log", "--first-parent", "--format=%H %T %ct %P%x00%B%x01", ref, "--").decode()
    rows = []
    for chunk in out.split("\x01"):
        chunk = chunk.lstrip("\n")
        if not chunk:
            continue
        head, message = chunk.split("\x00", 1)
        sha, tree, when, *parents = head.split()
        rows.append((sha, tree, parents[0] if parents else None, int(when), message))
    return rows


def window(walk, since_sha=None, days=7, now=None):
    """The part of a first-parent walk (newest first) to check, newest first.

    With since_sha (the previous nightly's main): every commit above it on the
    first-parent chain. It must be on that chain, or this is refused.
    Without: the last `days` days by committer date, along the walk, never by
    date order. The walk stops at the first commit older than the cutoff that
    has no newer commit behind it, so a backdated commit can't hide itself or
    the newer commits behind it: it is checked, and so are they. HEAD is
    always checked."""
    if since_sha:
        for i, row in enumerate(walk):
            if row[0] == since_sha:
                return walk[:i]
        raise v.Refused(f"SDLC_SINCE_SHA {since_sha[:12]} is not a first-parent ancestor of the checked ref")
    cutoff = (time.time() if now is None else now) - days * 86400
    keep = 0
    for i, row in enumerate(walk):
        if row[3] >= cutoff:
            keep = i + 1
    # HEAD is always checked, even when every commit on the walk is older
    # than the cutoff (a backdated HEAD on a quiet main).
    return walk[:max(keep, 1)]


def commits(ref, since_sha=None, days=7, now=None):
    """First-parent commits on ref in the window, oldest first: (sha, tree, first parent or None, message)."""
    return [(sha, tree, parent, message)
            for sha, tree, parent, _when, message in reversed(window(first_parent_walk(ref), since_sha, days, now))]


def commit_info(sha):
    """(tree, first parent or None) of any commit in the clone, or None if it isn't there."""
    if not v.SHA.match(sha):
        return None
    try:
        tree, *parents = git("log", "-1", "--format=%T %P", sha, "--").decode().split()
    except (subprocess.CalledProcessError, ValueError):
        return None
    return tree, (parents[0] if parents else None)


def settings_at(sha):
    try:
        return git("show", f"{sha}:sdlc.yaml")
    except subprocess.CalledProcessError:
        return None


def batch_problem(st, info):
    """Why this verified batch pass covers nothing, or None. info(sha) -> (tree, first parent) or None."""
    listed = st["commits"]
    first = info(listed[0])
    if first is None:
        return f"its first listed commit {listed[0][:12]} is not in this repository"
    if first[1] != st["base"]:
        return f"its base {st['base'][:12]} is not the first parent of its first listed commit {listed[0][:12]}"
    for before, sha in zip(listed, listed[1:]):
        got = info(sha)
        if got is None or got[1] != before:
            return f"its listed commit {sha[:12]} does not follow {before[:12]}"
    if info(listed[-1])[0] != st["tree"]:
        return f"its last listed commit {listed[-1][:12]} does not have the pass's tree {st['tree'][:12]}"
    return None


def assess(repo, rows, pinned_doc, signers, attestations_for, info=commit_info, base_settings=None):
    """(gaps, lines). rows: (sha, tree, first parent, message, settings bytes or None), oldest first.
    base_settings: the settings file at the first row's first parent (None if it has none)."""
    known = {sha: (tree, parent) for sha, tree, parent, _m, _s in rows}

    def lookup(sha):
        return known.get(sha) or info(sha)

    own, why_not, covered, refused, seen = {}, {}, {}, {}, set()
    for sha, tree, _parent, _message, settings in rows:
        if settings is None:
            continue
        good, why = v.verified_statements(repo, tree, settings, pinned_doc, signers, attestations_for(tree))
        why_not[sha] = why
        for _line, st in good:
            if st["scope"] == "item":  # scope is item or batch (local is refused)
                own[sha] = True
                continue
            key = (st["tree"], st["base"], tuple(st["commits"]))
            if key in seen:
                continue
            seen.add(key)
            problem = batch_problem(st, lookup)
            for c in st["commits"]:
                if problem:
                    refused.setdefault(c, f"batch {st.get('batch')} lists it, but {problem}")
                else:
                    covered.setdefault(c, st)
    gaps, lines = [], []
    before = base_settings
    for sha, _tree, _parent, message, settings in rows:
        removes, before = settings is None and before is not None, settings
        if settings is None and not removes:
            continue
        if sha in own:
            lines.append(f"{sha[:12]} signed (item)")
            continue
        if sha in covered:
            st = covered[sha]
            lines.append(f"{sha[:12]} in batch {st.get('batch')}, signed at tree {st['tree'][:12]}")
            continue
        subject = message.split("\n", 1)[0][:80]
        why = why_not.get(sha) or []
        if removes:
            reason = refused.get(sha) or "removes sdlc.yaml without a signed pass"
        else:
            reason = refused.get(sha) or (why[0] if why else "no attestation for this tree, and no batch pass lists it")
        gaps.append(sha)
        lines.append(f"::error::Gap: {sha} ({subject}) has no valid signed pass: {reason}")
    return gaps, lines


PARKED = "signing parked under v1"


def parked(pinned_doc):
    """Whether the pinned file pins no keys: exactly `"keys": {}`. Anything else (a key, or a
    missing or malformed list) is checked, and load_pinned refuses what it can't read."""
    return isinstance(pinned_doc, dict) and isinstance(pinned_doc.get("keys"), dict) and not pinned_doc["keys"]


def main():
    v.env_guard()  # first: git is found on PATH, and git reads GIT_* config
    cockpit = v.cockpit_url()
    repo = os.environ["SDLC_REPO"]
    ref = os.environ.get("SDLC_REF", "HEAD")
    since_sha = os.environ.get("SDLC_SINCE_SHA", "")
    if not re.fullmatch(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+", repo) or (since_sha and not v.SHA.match(since_sha)):
        raise v.Refused("bad repository or SDLC_SINCE_SHA")
    span = f"{ref} above {since_sha[:12]}" if since_sha else f"{ref} in the last 7 days"
    with open(os.environ["SDLC_PINNED_SIGNERS_FILE"]) as f:
        pinned_doc = v.read_pinned(f.read())
    if parked(pinned_doc):
        print(f"::notice::Skipped: {PARKED} (no signer keys are pinned in {os.environ['SDLC_PINNED_SIGNERS_FILE']}), "
              f"so no first-parent commit on {span} can have a signed pass. This check enforces again once a key is pinned.")
        return 0
    rows = [(sha, tree, parent, msg, settings_at(sha)) for sha, tree, parent, msg in commits(ref, since_sha or None)]
    base_settings = settings_at(rows[0][2]) if rows and rows[0][2] else None
    if base_settings is None and all(r[4] is None for r in rows):
        print(f"No first-parent commit on {span} has or removes an sdlc.yaml: nothing to check.")
        return 0
    v.load_pinned(pinned_doc)  # empty or malformed pins end here, before any request
    oidc = json.loads(v.fetch(os.environ["ACTIONS_ID_TOKEN_REQUEST_URL"] + "&audience=cockpit-sdlc",
                              {"Authorization": "bearer " + os.environ["ACTIONS_ID_TOKEN_REQUEST_TOKEN"]}))["value"]
    signers = json.loads(v.fetch(f"{cockpit}/v1/sdlc/signers"))

    def attestations_for(tree):
        query = urllib.parse.urlencode({"repo": repo, "tree": tree, "outcome": "pass"})
        return json.loads(v.fetch(f"{cockpit}/v1/sdlc/attestations?{query}", {"Authorization": "Bearer " + oidc}))

    gaps, lines = assess(repo, rows, pinned_doc, signers, attestations_for, base_settings=base_settings)
    for line in lines:
        print(line)
    checked = len(lines)  # one line per checked commit
    if gaps:
        print(f"::error::{len(gaps)} of {checked} first-parent commits on {span} have no valid signed pass.")
        return 1
    print(f"No gaps: {checked} first-parent commits on {span} each have a valid signed pass.")
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except v.Refused as e:
        print(f"::error::First-parent check failed: {e}.")
    except Exception as e:  # fail closed, without a traceback that could echo a token
        print(f"::error::First-parent check failed: could not verify ({type(e).__name__}).")
    sys.exit(1)
