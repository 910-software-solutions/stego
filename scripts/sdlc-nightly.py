#!/usr/bin/env python3
"""Run STEGO's local checks in full and compare them with the signed pass of the same tree (ST-ASR-UC02-R11).

Usage:
  sdlc-nightly.py checks --settings <sdlc.yaml> [--exclude <id>]... [--lane '<id> <id>...']... [--github-output <file>]
  sdlc-nightly.py run --settings <sdlc.yaml> --check <id> (--output <file> | --results <folder>) [--setup]
  sdlc-nightly.py run --settings <sdlc.yaml> --check <id> --check <id>... --results <folder> [--setup]
  sdlc-nightly.py compare --settings <sdlc.yaml> --results <folder> --signed <report> --commit <commit>
                          [--summary <file>]

A signed local pass lets CI skip every check but end-to-end (decision 9). The nightly full run is what keeps that
honest: once a night it runs every local check of the settings file again on main, trusting nothing, and compares
with the signed pass of main's tree. Its workflow fails on drift, and Conveyor, which sees the failed run in its
GitHub feed, tells John (decision 11). No secret is used and nothing is posted.

checks prints the ids of the settings' checks as one JSON list (and writes checks=<list> to the GitHub output file),
so the workflow runs each check as a job of its own. --exclude leaves out a check of a change (the work item ids of
its commits and branch), which main's commit has no change for; compare takes the same --exclude.

--lane groups checks for one job (the batch test, ST-ASR-UC02-R13): each --lane names checks, by id and separated by
spaces, that run one after the other in one job, so small checks share one runner's start, checkout and setup. Every
check that no lane names gets a lane of its own, so a new check always runs. A lane that names an unknown or excluded
check, names a check twice, or is empty, makes the plan exit 2, and the batch test fails. checks then also prints the
lanes as one JSON list of space-separated ids (and writes lanes=<list> to the GitHub output file): the named lanes
first, then one lane for each other check in the settings' order.

run runs the settings' setup first when asked, then the one check, as Cockpit's settings format says: its run with
bash -euo pipefail -c from the repository root (or its cwd), its env on top of the job's, and its timeout (15m by
default) as a fail. A check that needs postgres needs DATABASE_URL set by the job. It writes the result as JSON
({"id", "result": "pass"|"fail", "exit_code", "timed_out", "duration_ms", "detail"}) and exits 0 on a pass and 1 on a
fail. A setup that fails is a fail of the check, and the check does not run. With --check given more than once (a
lane), the setup runs once, then each check in the order given, also after one fails, each with its result in
<folder>/<id>.json; it exits 1 when any check failed. --results <folder> writes <folder>/<id>.json for one check too.

compare reads every result in the folder and the verdict of sdlc-signed-pass.py verdict --report for main's tree.
The full run passes when every check of the settings has a result pass. It exits 1, with the reason as an error line
and in the summary, on drift (the full run failed although the tree has a signed pass). A tree with no signed pass
is a warning line, as in Cockpit's nightly (contract update 4): the nightly's first-parent check (sdlc-signed-pass.py
drift) fails for every commit in its window that merged without one. compare exits 0 when there is no drift, and 2
when it was called wrongly or cannot read its files.
"""

import argparse
import json
import os
from pathlib import Path
import re
import signal
import subprocess
import sys
import time

import yaml

DURATION = re.compile(r"([0-9]+)(s|m|h)")
SECONDS = {"s": 1, "m": 60, "h": 3600}
DEFAULT_TIMEOUT = "15m"


class Unusable(Exception):
    """A call or an input that the run cannot use, with the reason."""


def settings_of(path):
    try:
        settings = yaml.safe_load(Path(path).read_text(encoding="utf-8"))
    except (OSError, yaml.YAMLError) as error:
        raise Unusable(f"settings {path} cannot be read: {error}") from None
    checks = settings.get("checks") if isinstance(settings, dict) else None
    if not isinstance(checks, list) or not checks or not all(isinstance(c, dict) and c.get("id") and
                                                             isinstance(c.get("run"), str) for c in checks):
        raise Unusable(f"settings {path} have no checks with an id and a run")
    ids = [str(c["id"]) for c in checks]
    if len(ids) != len(set(ids)):
        raise Unusable(f"settings {path} name a check twice")
    return settings


def seconds(text):
    match = DURATION.fullmatch(str(text))
    if not match:
        raise Unusable(f"{text} is not a duration such as 10m")
    return int(match.group(1)) * SECONDS[match.group(2)]


def shell(command, cwd, env, limit):
    """Run a command with bash -euo pipefail -c: its exit code, whether it timed out, and its seconds."""
    start = time.monotonic()
    process = subprocess.Popen(["bash", "-euo", "pipefail", "-c", command], cwd=cwd, env=env,
                               start_new_session=True)
    try:
        code = process.wait(timeout=limit)
        timed_out = False
    except subprocess.TimeoutExpired:
        os.killpg(process.pid, signal.SIGKILL)
        code = process.wait()
        timed_out = True
    return code, timed_out, time.monotonic() - start


def lanes_of(settings_file, named, excluded=()):
    """The lanes of the batch test: each named lane, then one lane for each check that no lane names."""
    ids = [str(c["id"]) for c in settings_of(settings_file)["checks"] if str(c["id"]) not in excluded]
    lanes, placed = [], set()
    for lane in named:
        members = str(lane).split()
        if not members:
            raise Unusable("a lane names no check")
        for check_id in members:
            if check_id not in ids:
                raise Unusable(f"lane '{lane}' names {check_id}, which is not a check of {settings_file}"
                               + (" (it is excluded)" if check_id in excluded else ""))
            if check_id in placed:
                raise Unusable(f"lane '{lane}' names {check_id}, which another lane or this one names already")
            placed.add(check_id)
        lanes.append(" ".join(members))
    lanes.extend(check_id for check_id in ids if check_id not in placed)
    if any(len(check_id.split()) != 1 for check_id in ids):
        raise Unusable(f"settings {settings_file} have a check id with white space, which no lane can name")
    return lanes


def run(settings_file, check_ids, output, results, setup, environ):
    settings = settings_of(settings_file)
    root = Path(settings_file).resolve().parent
    checks = []
    for check_id in check_ids:
        check = next((c for c in settings["checks"] if str(c["id"]) == check_id), None)
        if check is None:
            raise Unusable(f"settings {settings_file} have no check {check_id}")
        checks.append(check)
    if len(set(check_ids)) != len(check_ids):
        raise Unusable("a check is named twice")
    if (output is None) == (results is None) or (output is not None and len(check_ids) != 1):
        raise Unusable("give --output for one check, or --results for one check or more")
    setup_detail = ""
    if setup and settings.get("setup"):
        print(f"::group::setup", flush=True)
        code, timed_out, _ = shell(settings["setup"], root, dict(environ), 3600)
        print("::endgroup::", flush=True)
        if code != 0:
            setup_detail = f"the setup failed with exit code {code}" + (" (timed out)" if timed_out else "")
    failed = False
    for check in checks:
        path = Path(output) if output is not None else Path(results) / f"{check['id']}.json"
        if run_one(check, root, setup_detail, path, environ) != 0:
            failed = True
    return 1 if failed else 0


def run_one(check, root, setup_detail, output, environ):
    check_id = str(check["id"])
    limit = seconds(check.get("timeout", DEFAULT_TIMEOUT))
    cwd = root / check["cwd"] if check.get("cwd") else root
    if not cwd.resolve().is_relative_to(root):
        raise Unusable(f"check {check_id} has a cwd outside the repository")
    env = dict(environ)
    env.update({str(key): str(value) for key, value in (check.get("env") or {}).items()})
    result = {"id": check_id, "result": "fail", "exit_code": None, "timed_out": False, "duration_ms": 0,
              "detail": ""}
    if "postgres" in (check.get("needs") or []) and not env.get("DATABASE_URL"):
        result["detail"] = "it needs postgres, and DATABASE_URL is not set"
    elif setup_detail:
        result["detail"] = setup_detail
    if not result["detail"]:
        code, timed_out, elapsed = shell(check["run"], cwd, env, limit)
        result.update(exit_code=code, timed_out=timed_out, duration_ms=int(elapsed * 1000),
                      result="pass" if code == 0 and not timed_out else "fail")
        if timed_out:
            result["detail"] = f"it timed out after {check.get('timeout', DEFAULT_TIMEOUT)}"
        elif code != 0:
            result["detail"] = f"it exited with code {code}"
    Path(output).parent.mkdir(parents=True, exist_ok=True)
    Path(output).write_text(json.dumps(result) + "\n", encoding="utf-8")
    print(f"{check_id}: {result['result']}" + (f" ({result['detail']})" if result["detail"] else ""))
    return 0 if result["result"] == "pass" else 1


def compare(settings_file, results, signed_file, commit, excluded=()):
    """The full run's results by check, the signed pass verdict, the problems and the summary lines."""
    ids = [str(c["id"]) for c in settings_of(settings_file)["checks"] if str(c["id"]) not in excluded]
    found = {}
    for path in sorted(Path(results).rglob("*.json")):
        try:
            result = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError) as error:
            raise Unusable(f"result {path} cannot be read: {error}") from None
        if isinstance(result, dict) and result.get("id") in ids:
            found[result["id"]] = result
    try:
        signed = json.loads(Path(signed_file).read_text(encoding="utf-8"))
    except (OSError, ValueError) as error:
        raise Unusable(f"signed pass verdict {signed_file} cannot be read: {error}") from None
    if not isinstance(signed, dict) or not isinstance(signed.get("signed_pass"), bool) or not signed.get("tree"):
        raise Unusable(f"signed pass verdict {signed_file} has no tree and no signed_pass")
    rows, failed = [], []
    for check_id in ids:
        result = found.get(check_id)
        state = result["result"] if result else "no result"
        detail = (result or {}).get("detail") or ("the check's job wrote no result" if not result else "")
        if state != "pass":
            failed.append(check_id)
        rows.append(f"| {check_id} | {state} | {detail} |")
    tree = signed["tree"]
    full = "passed" if not failed else f"failed ({', '.join(failed)})"
    problems, warnings = [], []
    if signed["signed_pass"] and failed:
        a = signed.get("attestation") or {}
        problems.append(f"Drift on main: the full run of tree {tree} (commit {commit}) {full}, but attestation"
                        f" {a.get('id')} signed by {a.get('signer')} for {a.get('agent')} says it passed")
    if not signed["signed_pass"]:
        warnings.append(f"Main's tree {tree} (commit {commit}) has no signed pass; the full run {full}. The"
                        " first-parent check fails for each commit that merged without one")
    if signed["signed_pass"]:
        a = signed.get("attestation") or {}
        pass_line = (f"attestation {a.get('id')}, {a.get('scope')} signed by {a.get('signer')} for {a.get('agent')},"
                     f" work items {', '.join(a.get('work_items') or [])}")
    else:
        pass_line = "none: " + "; ".join(signed.get("problems") or ["no reason given"])
    summary = [f"## sdlc nightly full run of main", "",
               f"- Commit `{commit}`, tree `{tree}`",
               f"- Full run: {full}",
               f"- Signed pass: {pass_line}",
               f"- Verdict: {'**' + problems[0] + '**' if problems else 'no drift'}",
               *[f"- Warning: {warning}" for warning in warnings], "",
               "| Check | Full run | Detail |", "|---|---|---|", *rows]
    return problems, warnings, summary


def main(argv, environ=None):
    environ = os.environ if environ is None else environ
    parser = argparse.ArgumentParser(description="Run the local checks in full and compare with the signed pass.")
    commands = parser.add_subparsers(dest="command", required=True)
    listing = commands.add_parser("checks")
    listing.add_argument("--github-output")
    listing.add_argument("--exclude", action="append", default=[],
                         help="a check of a change, such as its work item ids, that main has no change for")
    listing.add_argument("--lane", action="append", default=[],
                         help="checks, by id and separated by spaces, that run one after the other in one job")
    running = commands.add_parser("run")
    running.add_argument("--check", action="append", required=True)
    running.add_argument("--output")
    running.add_argument("--results")
    running.add_argument("--setup", action="store_true")
    comparing = commands.add_parser("compare")
    comparing.add_argument("--results", required=True)
    comparing.add_argument("--signed", required=True)
    comparing.add_argument("--commit", required=True)
    comparing.add_argument("--summary")
    comparing.add_argument("--exclude", action="append", default=[])
    for command in (listing, running, comparing):
        command.add_argument("--settings", required=True)
    arguments = parser.parse_args(argv)
    try:
        if arguments.command == "checks":
            ids = json.dumps([str(c["id"]) for c in settings_of(arguments.settings)["checks"]
                              if str(c["id"]) not in arguments.exclude])
            lanes = json.dumps(lanes_of(arguments.settings, arguments.lane, arguments.exclude)) if arguments.lane else None
            print(ids)
            if lanes:
                print(lanes)
            if arguments.github_output:
                with open(arguments.github_output, "a", encoding="utf-8") as output:
                    output.write(f"checks={ids}\n" + (f"lanes={lanes}\n" if lanes else ""))
            return 0
        if arguments.command == "run":
            return run(arguments.settings, arguments.check, arguments.output, arguments.results, arguments.setup,
                       environ)
        problems, warnings, summary = compare(arguments.settings, arguments.results, arguments.signed, arguments.commit,
                                              arguments.exclude)
    except Unusable as error:
        print(f"::error::{error}", file=sys.stderr)
        return 2
    print("\n".join(summary))
    if arguments.summary:
        with open(arguments.summary, "a", encoding="utf-8") as output:
            output.write("\n".join(summary) + "\n")
    for warning in warnings:
        print(f"::warning::{warning}")
    for problem in problems:
        print(f"::error::{problem}")
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
