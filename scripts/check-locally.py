#!/usr/bin/env python3
"""Check a change locally before review or merge: every check of sdlc.yaml, on the committed tree (ST-ASR-UC02-R12).

Usage: python3 -B scripts/check-locally.py [--base <rev>] [--main <ref>] [--branch <name>] [--exclude <id>]...
                                           [--postgres-dsn <url>] [--setup] [--allow-dirty] [--output <file>]

Under the work item lifecycle v1 (Jared, 5 Dec 2026) CI runs no test on a pull request or a push to main: the agent
that made the change runs the checks here, before review and before merge, and pastes the summary line into the work
item as its "checked locally" evidence. The nightly run (.github/workflows/sdlc-nightly.yml and the nightly test
workflows) runs every check again on main, trusting nothing.

The command runs every check of sdlc.yaml at the repository root, in file order, as Cockpit's settings format says:
each check's run with bash -euo pipefail -c from the root (or its cwd), its env on top of this environment, and its
timeout (15m by default) as a fail. It goes on after a failed check, so the summary names every one that failed. The
repository's rules for local runs hold:
- the tree is the committed tree: a working tree with changes (untracked files too) is refused, because the summary
  names the tree id, unless --allow-dirty, and then the summary says so;
- go test and go build run one package at a time (GOFLAGS gets -p=1);
- a check that needs postgres gets DATABASE_URL: --postgres-dsn, else DATABASE_URL from the environment, else a
  throwaway server that it starts with initdb (UTF8 encoding, trust only on 127.0.0.1, a socket folder of its own)
  and pg_ctl from PATH, on a free port, and stops and removes when the checks end;
- each check gets SDLC_REPO, SDLC_TREE, SDLC_BASE (the merge base of HEAD and --main, by default the first of
  origin/main, sol/main and main that exists; or --base), SDLC_BRANCH (the current branch, or --branch) and, on a
  wi/<id> branch, SDLC_WORK_ITEM;
- --setup runs sdlc.yaml's setup first (it clones Lathe beside the checkout and downloads the pinned Go SDK).

It prints one line per check, then the summary line, for example:
  checked locally: PASS 22/22 checks of sdlc.yaml sha256:3f0a... at tree 4b825dc6... (commit 9f2c1e0a, branch
  wi/01a23f60-...) in 41m12s
and exits 0 when every check passed, 1 when one failed, and 2 when it was called wrongly or cannot run (a dirty tree,
no PostgreSQL). --output writes the results and the summary as JSON.
"""

import argparse
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import shutil
import socket
import subprocess
import sys
import tempfile
import time

spec = importlib.util.spec_from_file_location("nightly", Path(__file__).with_name("sdlc-nightly.py"))
nightly = importlib.util.module_from_spec(spec)
spec.loader.exec_module(nightly)

WORK_ITEM = re.compile(r"wi/([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})")
MAIN_REFS = ("origin/main", "sol/main", "main")


class Unusable(Exception):
    """A call or a state the local check cannot use, with the reason."""


def git(root, *arguments):
    result = subprocess.run(["git", "-C", str(root), *arguments], capture_output=True, text=True, timeout=60)
    if result.returncode != 0:
        raise Unusable(f"git {' '.join(arguments)} failed: {result.stderr.strip()}")
    return result.stdout.strip()


def main_ref(root, given):
    for ref in ([given] if given else MAIN_REFS):
        if subprocess.run(["git", "-C", str(root), "rev-parse", "--verify", "--quiet", ref + "^{commit}"],
                          capture_output=True, timeout=60).returncode == 0:
            return ref
    raise Unusable(f"no main branch to take the base from ({', '.join([given] if given else MAIN_REFS)}); give --base")


def free_port():
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        return probe.getsockname()[1]


class Postgres:
    """A throwaway PostgreSQL server made with initdb, for the checks that need: [postgres]."""

    def __init__(self, folder, environ):
        self.folder, self.environ = Path(folder), environ
        self.data = self.folder / "data"
        self.started = False

    def tool(self, name):
        found = shutil.which(name, path=self.environ.get("PATH"))
        if not found:
            raise Unusable(f"a check needs postgres, and {name} is not on PATH: install PostgreSQL or give"
                           " --postgres-dsn")
        return found

    def start(self):
        initdb, pg_ctl = self.tool("initdb"), self.tool("pg_ctl")
        sockets = self.folder / "sockets"
        sockets.mkdir(parents=True)
        port = free_port()
        subprocess.run([initdb, "-D", str(self.data), "-U", "postgres", "-E", "UTF8", "--no-locale",
                        "--auth-local=trust", "--auth-host=trust"], check=True, capture_output=True,
                       env=self.environ, timeout=120)
        options = f"-c listen_addresses=127.0.0.1 -c port={port} -c unix_socket_directories={sockets} -c fsync=off"
        subprocess.run([pg_ctl, "-D", str(self.data), "-o", options, "-l", str(self.folder / "server.log"), "-w",
                        "start"], check=True, capture_output=True, env=self.environ, timeout=120)
        self.started, self.pg_ctl = True, pg_ctl
        return f"postgres://postgres@127.0.0.1:{port}/postgres?sslmode=disable"

    def stop(self):
        if self.started:
            subprocess.run([self.pg_ctl, "-D", str(self.data), "-m", "fast", "-w", "stop"], capture_output=True,
                           env=self.environ, timeout=120)
            self.started = False


def elapsed(seconds):
    minutes, rest = divmod(int(seconds), 60)
    return f"{minutes}m{rest:02d}s" if minutes else f"{rest}s"


def check_locally(arguments, environ):
    root = Path(git(Path.cwd(), "rev-parse", "--show-toplevel"))
    settings_file = root / "sdlc.yaml"
    settings = nightly.settings_of(settings_file)
    dirty = git(root, "status", "--porcelain", "--untracked-files=normal")
    if dirty and not arguments.allow_dirty:
        raise Unusable("the working tree has changes; commit them first, so the summary names the tree that ran"
                       " (or give --allow-dirty)")
    tree, commit = git(root, "rev-parse", "HEAD^{tree}"), git(root, "rev-parse", "HEAD")
    branch = arguments.branch or git(root, "rev-parse", "--abbrev-ref", "HEAD")
    base = arguments.base or git(root, "merge-base", "HEAD", main_ref(root, arguments.main))
    digest = "sha256:" + hashlib.sha256(settings_file.read_bytes()).hexdigest()
    env = dict(environ)
    env.update({"SDLC_REPO": str(settings.get("repo", "")), "SDLC_TREE": tree, "SDLC_BASE": base,
                "SDLC_BRANCH": branch, "GOFLAGS": (env.get("GOFLAGS", "") + " -p=1").strip()})
    match = WORK_ITEM.fullmatch(branch)
    if match:
        env["SDLC_WORK_ITEM"] = match.group(1)
    checks = [c for c in settings["checks"] if str(c["id"]) not in arguments.exclude]
    results, start = [], time.monotonic()
    with tempfile.TemporaryDirectory(prefix="check-locally-") as folder:
        postgres = Postgres(folder, environ)
        try:
            if any("postgres" in (c.get("needs") or []) for c in checks):
                env["DATABASE_URL"] = arguments.postgres_dsn or environ.get("DATABASE_URL") or postgres.start()
            if arguments.setup and settings.get("setup"):
                code, timed_out, _ = nightly.shell(settings["setup"], root, env, 3600)
                if code != 0:
                    raise Unusable(f"the setup failed with exit code {code}" + (" (timed out)" if timed_out else ""))
            for check in checks:
                check_env = dict(env)
                check_env.update({str(k): str(v) for k, v in (check.get("env") or {}).items()})
                cwd = root / check["cwd"] if check.get("cwd") else root
                limit = nightly.seconds(check.get("timeout", nightly.DEFAULT_TIMEOUT))
                code, timed_out, took = nightly.shell(check["run"], cwd, check_env, limit)
                result = "pass" if code == 0 and not timed_out else "fail"
                detail = "timed out" if timed_out else ("" if code == 0 else f"exit code {code}")
                results.append({"id": str(check["id"]), "result": result, "exit_code": code,
                                "duration_ms": int(took * 1000), "detail": detail})
                print(f"{check['id']}: {result} in {elapsed(took)}" + (f" ({detail})" if detail else ""), flush=True)
        finally:
            postgres.stop()
    failed = [r["id"] for r in results if r["result"] != "pass"]
    passed = len(results) - len(failed)
    verdict = "PASS" if not failed else "FAIL"
    summary = (f"checked locally: {verdict} {passed}/{len(results)} checks of sdlc.yaml {digest} at tree {tree}"
               f" (commit {commit[:8]}, branch {branch}" + (", working tree with changes" if dirty else "") + ")"
               + (f", excluded {', '.join(arguments.exclude)}" if arguments.exclude else "")
               + (f", failed {', '.join(failed)}" if failed else "")
               + f" in {elapsed(time.monotonic() - start)}")
    return {"summary": summary, "tree": tree, "commit": commit, "branch": branch, "base": base,
            "settings_digest": digest, "dirty": bool(dirty), "results": results, "passed": not failed}


def main(argv, environ=None):
    environ = dict(os.environ if environ is None else environ)
    parser = argparse.ArgumentParser(description="Check a change locally: every check of sdlc.yaml.")
    parser.add_argument("--base", help="the commit the change starts from (default: the merge base with main)")
    parser.add_argument("--main", help="the main branch ref (default: origin/main, sol/main or main)")
    parser.add_argument("--branch", help="the branch name the checks get (default: the current branch)")
    parser.add_argument("--exclude", action="append", default=[], help="leave out the check with this id")
    parser.add_argument("--postgres-dsn", help="a PostgreSQL server for the checks that need one")
    parser.add_argument("--setup", action="store_true", help="run sdlc.yaml's setup first")
    parser.add_argument("--allow-dirty", action="store_true", help="run on a working tree with changes")
    parser.add_argument("--output", help="write the results and the summary to this file as JSON")
    arguments = parser.parse_args(argv)
    try:
        report = check_locally(arguments, environ)
    except (Unusable, nightly.Unusable, subprocess.CalledProcessError) as error:
        print(f"check-locally: {error}", file=sys.stderr)
        return 2
    if arguments.output:
        Path(arguments.output).write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(report["summary"])
    return 0 if report["passed"] else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
