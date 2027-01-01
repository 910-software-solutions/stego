#!/usr/bin/env python3
"""Plan STEGO's semantic-version releases of a commit on main, and write their release notes.

Usage: release-plan.py --commit <sha> --output <folder> [--landed-by <login>] [--signed-pass <file>]
                       [--require-signed-pass] [--apidiff <file>] [--gate <file>] [--queue <file>] [--prs <file>]
       release-plan.py --commit <sha> --compiler-version

With --compiler-version it writes no plan: it prints the version of the compiler release of the commit, or dev when
nothing landed on the compiler's paths since the last vX.Y.Z tag. compiler-artifact.yml builds the program with that
version (ST-DIS-UC11-R07). It reads no evidence and releases nothing.

Run it from the root of a full checkout of main (fetch-depth: 0, with the tags). It reads git and the files it is
given; it runs no code of the repository and reaches no network. It writes, in the output folder:

- plan.json: {"commit", "evidence", "releases": [one entry per artifact to release]}; an entry is {"artifact",
  "tag", "version", "previous", "bump", "reason", "notes", "latest"}, and an empty list releases nothing;
- one notes file per entry (compiler.md, runtime.md), the body of its GitHub release.

Two artifacts are released (ST-DIS-UC11):

- the compiler with the common registry, tagged vX.Y.Z (the root module github.com/910-software-solutions/stego).
  Its paths are cmd/, internal/, go.mod, go.sum and registry/ but registry/runtime/; a change only to a test
  (*_test.go or a testdata folder) is not a change of the compiler. The first version is v0.1.0. The bump comes
  from the Conventional Commits subjects of the commits on main's first-parent line since the last vX.Y.Z tag that
  touch those paths: a breaking change (type! or a BREAKING CHANGE footer) is major, minor while the major version
  is 0; a feat is minor; anything else is patch. A Release: major|minor|patch trailer may raise the level, never
  lower it; an unknown value is ignored and named in the notes. With no such commit, no compiler release is cut.
- the runtime library, tagged registry/runtime/vX.Y.Z, at the version every archetype pins (the pin moves in the
  change itself, since the pin's go.sum hash names the version: scripts/runtime-bump.sh computes it). It is cut
  when no tag of that version exists, and only then. Its notes hold the commits since the last runtime tag that
  touch registry/runtime/ and the apidiff summary (--apidiff, the output of runtime-apidiff.sh --report).

The notes of each release list every change with its work item and the pull request of that work item when one is
known (a Conveyor squash commit names no pull request: release.yml maps each work item to the pull request of its
branch wi/<id> and gives the map with --prs), grouped
Breaking, Features, Fixes and Other, then the reason for the version, then the evidence that let main release:
Conveyor's sdlc/signed-pass status, or until that is required which bot landed the commit and the queue setting
(see evidence), and the release gate's result, which is information only (D1,
2026-12-18). The notes of a first release name only the last NOTES_LIMIT changes.

Exit codes: 0 with a plan (which may release nothing), 1 when main's evidence does not hold (nothing may be released
from this commit), 2 when it was called wrongly or git fails.
"""

import argparse
import json
from pathlib import Path
import re
import subprocess
import sys

COMPILER_PATHS = ["cmd", "internal", "go.mod", "go.sum", "registry"]
COMPILER_EXCLUDE = [":(exclude)registry/runtime", ":(glob,exclude)**/*_test.go", ":(glob,exclude)**/testdata/**"]
RUNTIME_PATHS = ["registry/runtime"]
ARCHETYPES = "registry/archetypes"
RUNTIME_MODULE = "github.com/910-software-solutions/stego/registry/runtime"
LANDING_BOT = "910conveyor[bot]"
FIRST_COMPILER = (0, 1, 0)
NOTES_LIMIT = 200
LEVELS = ["patch", "minor", "major"]
SEMVER = re.compile(r"^v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$")
SUBJECT = re.compile(r"^(?P<type>[a-z]+)(?:\([^)]*\))?(?P<bang>!)?: ")
BREAKING_FOOTER = re.compile(r"(?m)^BREAKING[ -]CHANGE: \S")
WORK_ITEM = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")
GROUPS = [("breaking", "Breaking"), ("feature", "Features"), ("fix", "Fixes"), ("other", "Other")]


class Refused(Exception):
    """Main's evidence does not hold: nothing is released from this commit."""


def git(*args, check=True):
    done = subprocess.run(["git", *args], capture_output=True, timeout=120)
    if check and done.returncode != 0:
        raise OSError("git " + " ".join(args[:2]) + " failed: " + done.stderr.decode(errors="replace").strip()[:300])
    return done.stdout.decode()


def parse(tag, prefix=""):
    """The (major, minor, patch) of a release tag prefix + vX.Y.Z, or None."""
    if not tag.startswith(prefix):
        return None
    m = SEMVER.match(tag[len(prefix):])
    return tuple(int(x) for x in m.groups()) if m else None


def name(version, prefix=""):
    return prefix + "v%d.%d.%d" % version


def last_tag(commit, prefix):
    """The highest release tag prefix + vX.Y.Z that is an ancestor of the commit, or None."""
    best = None
    for tag in git("tag", "--list", prefix + "v*", "--merged", commit).split():
        version = parse(tag, prefix)
        if version is not None and (best is None or version > best[1]):
            best = (tag, version)
    return best


def covers(old, new, level):
    """True when the step from the old version to the new one is at least the level: within v0 a minor step covers a
    breaking change (D3)."""
    if new[0] > old[0]:
        return True
    if new[1] > old[1]:
        return level != "major" or old[0] == 0
    return level == "patch"


def bump(version, level):
    major, minor, patch = version
    if level == "major":
        return (major + 1, 0, 0) if major > 0 else (0, minor + 1, 0)
    if level == "minor":
        return (major, minor + 1, 0)
    return (major, minor, patch + 1)


def commits(base, commit, paths):
    """The first-parent commits of base..commit (all, when base is None) that touch the paths, newest first."""
    span = commit if base is None else base + ".." + commit
    out = git("log", "--first-parent", "--no-merges", "--format=%H%x1f%s%x1f%(trailers:unfold,separator=%x1e)%x1f%b%x1d",
              span, "--", *paths)
    found = []
    for record in out.split("\x1d"):
        record = record.strip("\n")
        if not record:
            continue
        sha, subject, trailers, body = record.split("\x1f", 3)
        pairs = [line.split(":", 1) for line in trailers.split("\x1e") if ":" in line]
        found.append({"sha": sha, "subject": subject,
                      "trailers": [(k.strip().lower(), v.strip()) for k, v in pairs],
                      # Conventional Commits' BREAKING CHANGE footer has a space, which git does not read as a trailer.
                      "breaking_footer": bool(BREAKING_FOOTER.search(body))})
    return found


def kind(change):
    """(group, level) of one change from its subject and trailers."""
    m = SUBJECT.match(change["subject"])
    breaking = (bool(m and m.group("bang")) or change.get("breaking_footer", False)
                or any(k == "breaking-change" for k, _ in change["trailers"]))
    if breaking:
        group, level = "breaking", "major"
    elif m and m.group("type") == "feat":
        group, level = "feature", "minor"
    elif m and m.group("type") in ("fix", "perf"):
        group, level = "fix", "patch"
    else:
        group, level = "other", "patch"
    asked = [v.strip().lower() for k, v in change["trailers"] if k == "release"]
    known = [value for value in asked if value in LEVELS]
    for value in known:
        if LEVELS.index(value) > LEVELS.index(level):
            level = value
    # An unknown value is ignored and named in the notes: a landed commit cannot be changed, and failing on it would
    # stop every later release of the artifact.
    change["ignored_release"] = [value for value in asked if value not in LEVELS]
    return group, level, bool(known)


def level_of(changes, apidiff=None):
    """The bump level of a set of changes and the reason, in words."""
    counts = {g: 0 for g, _ in GROUPS}
    level, trailer = "patch", False
    for change in changes:
        group, one, asked = kind(change)
        counts[group] += 1
        trailer = trailer or asked
        if LEVELS.index(one) > LEVELS.index(level):
            level = one
    words = [str(counts[g]) + " " + title.lower() for g, title in GROUPS if counts[g]]
    reason = ", ".join(words) if words else "no change"
    if apidiff is not None:
        if apidiff["incompatible"]:
            level, reason = "major", reason + "; apidiff: incompatible API changes"
        elif apidiff["compatible"] and LEVELS.index(level) < LEVELS.index("minor"):
            level, reason = "minor", reason + "; apidiff: compatible API additions"
    if trailer:
        reason += "; a Release trailer was given"
    ignored = [change["sha"][:12] + " (Release: " + value + ")" for change in changes
               for value in change.get("ignored_release", [])]
    if ignored:
        reason += "; ignored an unknown Release trailer of " + ", ".join(ignored)
    return level, reason


def work_items(change):
    return [v for k, v in change["trailers"] if k == "work-item" and WORK_ITEM.match(v)]


def notes(title, changes, prs, version_line, evidence, apidiff=None, limited=False):
    lines = ["## " + title, ""]
    grouped = {g: [] for g, _ in GROUPS}
    for change in changes:
        grouped[kind(change)[0]].append(change)
    for group, heading in GROUPS:
        if not grouped[group]:
            continue
        lines += ["### " + heading, ""]
        for change in grouped[group]:
            items = work_items(change)
            refs = []
            for item in items:
                pr = prs.get(item)
                refs.append("work item " + item + (" (#" + str(pr) + ")" if pr else ""))
            refs.append(change["sha"][:12])
            lines.append("- " + change["subject"] + " — " + ", ".join(refs))
        lines.append("")
    if limited:
        lines += ["This first release lists only the last %d changes." % NOTES_LIMIT, ""]
    lines += ["### Why this version", "", version_line, ""]
    if apidiff is not None:
        lines += ["### API (apidiff against " + (apidiff["base"] or "no earlier tag") + ")", ""]
        if not apidiff["base"]:
            lines.append("No earlier runtime tag of this major version: there is nothing to compare with.")
        else:
            lines.append("Incompatible changes: %d. Compatible changes: %d." % (
                len(apidiff["incompatible"]), len(apidiff["compatible"])))
            for label, key in (("Incompatible", "incompatible"), ("Compatible", "compatible")):
                for entry in apidiff[key][:100]:
                    lines.append("- " + label + ": " + entry)
        lines.append("")
    lines += ["### Evidence", ""] + ["- " + line for line in evidence] + [""]
    return "\n".join(lines)


def read_apidiff(path):
    if path is None:
        return {"base": None, "incompatible": [], "compatible": []}
    data = json.loads(Path(path).read_text())
    if (not isinstance(data, dict) or set(data) != {"base", "incompatible", "compatible"}
            or not all(isinstance(data[k], list) and all(isinstance(x, str) for x in data[k])
                       for k in ("incompatible", "compatible"))):
        raise OSError("the apidiff report is not {base, incompatible, compatible}")
    return data


def evidence(commit, landed_by, queue_text, gate, signed_pass, require_status):
    """Main's evidence that the commit passed the runner hub's signed batch pass (D1, 2026-12-18).

    A: Conveyor's commit status sdlc/signed-pass on the commit, posted by the 910conveyor App (signed_pass holds its
    description; the workflow takes only the newest status of that context whose creator is 910conveyor[bot], and
    only when its state is success). C, until A is required (require_status): the push to main came from
    910conveyor[bot], the commit is its squash with Work-Item trailers, and .github/queue.yml lands only on the hub's
    signed pass (work_items.trust: signed_pass, hub_pass_only: true)."""
    trailers = git("log", "-1", "--format=%(trailers:key=Work-Item,valueonly)", commit).split()
    if not trailers or not all(WORK_ITEM.match(t) for t in trailers):
        raise Refused("commit " + commit + " has no Work-Item trailer naming a work item")
    if signed_pass:
        lines = ["Conveyor's commit status sdlc/signed-pass (by " + LANDING_BOT + ") says: " + signed_pass
                 + " Work item " + ", ".join(trailers) + "."]
    elif require_status:
        raise Refused("commit " + commit + " has no successful sdlc/signed-pass status from " + LANDING_BOT)
    else:
        if landed_by != LANDING_BOT:
            raise Refused("the push to main that brought " + commit + " was made by " + (landed_by or "nobody known")
                          + ", not " + LANDING_BOT + ", and it has no sdlc/signed-pass status: only a commit that"
                          " Conveyor landed on the hub's signed pass is released")
        author = git("log", "-1", "--format=%an", commit).strip()
        if author != LANDING_BOT:
            raise Refused("commit " + commit + " was written by " + author + ", not " + LANDING_BOT)
        if not hub_pass_only(queue_text):
            raise Refused(".github/queue.yml at " + commit + " does not have work_items.trust: signed_pass and"
                          " hub_pass_only: true, so the landing does not prove a signed hub pass")
        lines = [LANDING_BOT + " landed this commit for work item " + ", ".join(trailers)
                 + " under .github/queue.yml work_items.trust: signed_pass and hub_pass_only: true: Conveyor lands"
                 " a batch only on the runner hub's signed batch pass."]
    lines.append("The proof run's suites passed and the compiler artifact was built and signed at this commit.")
    if gate:
        lines.append("The release gate (information only, D1): " + gate)
    return lines


def hub_pass_only(queue_text):
    """True when .github/queue.yml lands work items only on the hub's signed pass: work_items.trust is signed_pass and
    work_items.hub_pass_only is true."""
    import yaml  # a missing PyYAML is an error of the runner (exit 2), not missing evidence
    try:
        queue = yaml.safe_load(queue_text)
    except yaml.YAMLError:  # an unreadable queue file is no evidence
        return False
    items = queue.get("work_items") if isinstance(queue, dict) else None
    return isinstance(items, dict) and items.get("trust") == "signed_pass" and items.get("hub_pass_only") is True


def runtime_pin(commit):
    """The one runtime version that every archetype pins at the commit."""
    versions = set()
    for line in git("ls-tree", "--name-only", commit + ":" + ARCHETYPES).split():
        text = git("show", commit + ":" + ARCHETYPES + "/" + line + "/archetype.yaml", check=False)
        m = re.search(r"(?m)^runtime:\n  module: (\S+)\n  version: (\S+)\n  sum: (\S+)\n", text)
        if not m:
            continue
        if m.group(1) != RUNTIME_MODULE or not SEMVER.match(m.group(2)):
            raise OSError("the archetype " + line + " pins " + m.group(1) + " " + m.group(2))
        versions.add(m.group(2))
    if len(versions) != 1:
        raise OSError("the archetypes do not pin one runtime version: " + ", ".join(sorted(versions)))
    return versions.pop()


def compiler_release(commit):
    """(version, last tag, changes, level, reason) of the compiler release of the commit, or None when nothing landed
    on the compiler's paths since its last tag."""
    last = last_tag(commit, "")
    changes = commits(last[0] if last else None, commit, COMPILER_PATHS + COMPILER_EXCLUDE)
    if not changes:
        return None
    level, reason = level_of(changes)
    return FIRST_COMPILER if last is None else bump(last[1], level), last, changes, level, reason


def plan(commit, landed_by, queue_text, gate, apidiff_path, prs, signed_pass="", require_status=False):
    lines = evidence(commit, landed_by, queue_text, gate, signed_pass, require_status)
    releases = []

    # The compiler and the common registry.
    compiler = compiler_release(commit)
    if compiler is not None:
        version, last, changes, level, reason = compiler
        why = ("The first release of the compiler: " + name(version) + "." if last is None else
               name(version) + " is a " + level + " release after " + last[0] + ": " + reason + "."
               + (" While the major version is 0, a breaking change is a minor release." if
                  version[0] == 0 and last[1][0] == 0 and level == "major" else ""))
        shown = changes[:NOTES_LIMIT]
        releases.append({"artifact": "compiler", "tag": name(version), "version": name(version),
                         "previous": last[0] if last else None, "bump": level, "reason": why, "latest": True,
                         "notes": "compiler.md",
                         "body": notes("STEGO " + name(version), shown, prs, why, lines,
                                       limited=last is None and len(changes) > NOTES_LIMIT)})

    # The runtime library: the version the archetypes pin, when it has no tag yet.
    pinned = runtime_pin(commit)
    tag = "registry/runtime/" + pinned
    if not git("tag", "--list", tag).strip():
        last = last_tag(commit, "registry/runtime/")
        changes = commits(last[0] if last else None, commit, RUNTIME_PATHS)
        if changes:
            apidiff = read_apidiff(apidiff_path)
            level, reason = level_of(changes, apidiff)
            expected = parse(pinned)
            why = (pinned + " is the version every archetype pins"
                   + ("" if last is None else ", after " + last[0]) + ": " + reason + ".")
            if last is not None and expected <= last[1]:
                raise OSError("the archetypes pin " + pinned + ", which is not after " + last[0])
            # The pinned version ships as it is (its go.sum hash is committed); a pin lower than the computed level is
            # named in the notes, never refused, since refusing would stop every later runtime release.
            if last is not None and not covers(last[1], expected, level):
                why += (" The pin's step from " + last[0] + " is lower than the " + level + " level this release"
                        " computes.")
            releases.append({"artifact": "runtime", "tag": tag, "version": pinned,
                             "previous": last[0] if last else None, "bump": level, "reason": why, "latest": False,
                             "notes": "runtime.md",
                             "body": notes("Runtime library " + pinned, changes[:NOTES_LIMIT], prs, why, lines,
                                           apidiff=apidiff, limited=len(changes) > NOTES_LIMIT)})
    return {"commit": commit, "evidence": lines, "releases": releases}


def main(argv):
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--commit", required=True)
    result_of = parser.add_mutually_exclusive_group(required=True)
    result_of.add_argument("--output", type=Path)
    result_of.add_argument("--compiler-version", action="store_true",
                           help="print the version of the compiler release of the commit, or dev when it has none")
    parser.add_argument("--landed-by", default="")
    parser.add_argument("--queue", type=Path, help="the .github/queue.yml of the commit")
    parser.add_argument("--gate", type=Path, help="a file with the release gate's one-line result")
    parser.add_argument("--apidiff", type=Path, help="runtime-apidiff.sh's JSON report")
    parser.add_argument("--prs", type=Path, help="JSON {work item id: pull request number}")
    parser.add_argument("--signed-pass", type=Path, help="a file with the description of Conveyor's sdlc/signed-pass"
                        " status on the commit; empty or absent when it has none")
    parser.add_argument("--require-signed-pass", action="store_true",
                        help="refuse a commit with no sdlc/signed-pass status (evidence A only)")
    try:
        args = parser.parse_args(argv)
    except SystemExit:
        return 2
    if not re.fullmatch(r"[0-9a-f]{40}", args.commit):
        print("release-plan: --commit must be a full commit", file=sys.stderr)
        return 2
    if args.compiler_version:
        try:
            compiler = compiler_release(args.commit)
        except (OSError, ValueError, subprocess.TimeoutExpired) as error:
            print("release-plan: " + str(error), file=sys.stderr)
            return 2
        print("dev" if compiler is None else name(compiler[0]))
        return 0
    try:
        queue_text = args.queue.read_text() if args.queue else git("show", args.commit + ":.github/queue.yml")
        gate = args.gate.read_text().strip().splitlines()[0][:500] if args.gate and args.gate.read_text().strip() else ""
        prs = json.loads(args.prs.read_text()) if args.prs else {}
        signed = args.signed_pass.read_text().strip()[:500] if args.signed_pass and args.signed_pass.exists() else ""
        result = plan(args.commit, args.landed_by, queue_text, gate, args.apidiff, prs, signed, args.require_signed_pass)
    except Refused as why:
        print("::error::Nothing is released from this commit: " + str(why) + ".")
        return 1
    except (OSError, ValueError, ImportError, subprocess.TimeoutExpired) as error:
        print("release-plan: " + str(error), file=sys.stderr)
        return 2
    args.output.mkdir(parents=True, exist_ok=True)
    for release in result["releases"]:
        (args.output / release["notes"]).write_text(release.pop("body"))
    (args.output / "plan.json").write_text(json.dumps(result, indent=2) + "\n")
    if not result["releases"]:
        print("Nothing landed on a released artifact since its last tag: no release is cut.")
    for release in result["releases"]:
        print("Release " + release["tag"] + " (" + release["bump"] + "): " + release["reason"])
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
