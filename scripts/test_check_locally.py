#!/usr/bin/env python3
"""Check that check-locally.py runs every check of sdlc.yaml on the committed tree with the repository's local rules
and prints the summary line an agent pastes into the work item (ST-ASR-UC02-R12)."""

import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

SCRIPT = Path(__file__).with_name("check-locally.py")
ITEM = "01a23f60-1111-7aaa-8bbb-0123456789ab"
GIT_ENV = {"GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@example.invalid", "GIT_COMMITTER_NAME": "t",
           "GIT_COMMITTER_EMAIL": "t@example.invalid", "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": os.devnull}
SETTINGS = """schema: sdlc.settings/1
repo: 910-software-solutions/stego
checks_run_in: cluster
checks:
  - id: env
    run: |
      printf '%s\\n' "$GOFLAGS" "$SDLC_REPO" "$SDLC_TREE" "$SDLC_BASE" "$SDLC_BRANCH" "${SDLC_WORK_ITEM:-}" "$GREETING" > "$OUT/env.txt"
    env: {GREETING: hello}
  - id: fails
    run: exit 3
  - id: slow
    run: sleep 30
    timeout: 1s
  - id: after
    run: touch "$OUT/after.txt"
"""
POSTGRES_SETTINGS = """schema: sdlc.settings/1
repo: 910-software-solutions/stego
checks_run_in: cluster
checks:
  - id: database
    run: printf '%s' "$DATABASE_URL" > "$OUT/dsn.txt"
    needs: [postgres]
"""
FAKE_INITDB = """#!/bin/sh
printf '%s\\n' "$@" > "$OUT/initdb.txt"
"""
FAKE_PG_CTL = """#!/bin/sh
printf '%s\\n' "$*" >> "$OUT/pg_ctl.txt"
"""


class Repository:
    def __init__(self, folder, settings=SETTINGS):
        self.folder = Path(folder) / "repo"
        self.out = Path(folder) / "out"
        self.bin = Path(folder) / "bin"
        for path in (self.folder, self.out, self.bin):
            path.mkdir()
        self.git("init", "-q", "-b", "main")
        (self.folder / "sdlc.yaml").write_text(settings)
        self.git("add", "-A")
        self.git("commit", "-q", "-m", "base")
        self.base = self.git("rev-parse", "HEAD")
        self.git("checkout", "-q", "-b", f"wi/{ITEM}")
        (self.folder / "change.txt").write_text("change")
        self.git("add", "-A")
        self.git("commit", "-q", "-m", f"change\n\nWork-Item: {ITEM}")

    def git(self, *arguments):
        return subprocess.run(["git", "-C", str(self.folder), *arguments], check=True, capture_output=True, text=True,
                              env={**os.environ, **GIT_ENV}, timeout=30).stdout.strip()

    def run(self, *arguments, extra=None):
        env = {"PATH": f"{self.bin}:/usr/bin:/bin", "OUT": str(self.out), "HOME": str(self.out),
               "GOFLAGS": "-mod=readonly", **GIT_ENV, **(extra or {})}
        result = subprocess.run([sys.executable, "-B", str(SCRIPT), *arguments], cwd=self.folder, env=env,
                                capture_output=True, text=True, timeout=120)
        return result.returncode, result.stdout, result.stderr


class RunsEveryCheck(unittest.TestCase):
    def test_every_check_runs_with_the_local_rules_and_a_summary(self):
        with self.subTest("ST-ASR-UC02-R12-T01 one command runs every check of sdlc.yaml on the committed tree with"
                          " the local rules, and prints the summary line"):
            with tempfile.TemporaryDirectory() as folder:
                repository = Repository(folder)
                code, out, err = repository.run("--output", str(repository.out / "report.json"))
                self.assertEqual(code, 1, out + err)
                tree = repository.git("rev-parse", "HEAD^{tree}")
                commit = repository.git("rev-parse", "HEAD")
                goflags, repo, sdlc_tree, base, branch, item, greeting = (
                    (repository.out / "env.txt").read_text().splitlines())
                self.assertEqual(goflags, "-mod=readonly -p=1")
                self.assertEqual((repo, sdlc_tree, base, branch, item, greeting),
                                 ("910-software-solutions/stego", tree, repository.base, f"wi/{ITEM}", ITEM, "hello"))
                self.assertTrue((repository.out / "after.txt").exists(), "a failed check does not stop the others")
                summary = out.strip().splitlines()[-1]
                self.assertRegex(summary, r"^checked locally: FAIL 2/4 checks of sdlc\.yaml sha256:[0-9a-f]{64} at tree "
                                 + tree + r" \(commit " + commit[:8] + r", branch wi/" + ITEM
                                 + r"\), failed fails, slow in [0-9]+(m[0-9]{2})?s$")
                self.assertIn("fails: fail in", out)
                self.assertIn("(exit code 3)", out)
                self.assertIn("slow: fail in", out)
                self.assertIn("(timed out)", out)
                report = json.loads((repository.out / "report.json").read_text())
                self.assertEqual([(r["id"], r["result"]) for r in report["results"]],
                                 [("env", "pass"), ("fails", "fail"), ("slow", "fail"), ("after", "pass")])
                self.assertEqual(report["summary"], summary)

    def test_all_passing_checks_exit_zero(self):
        with self.subTest("ST-ASR-UC02-R12-T01 one command runs every check of sdlc.yaml on the committed tree with"
                          " the local rules, and prints the summary line: all pass, and --exclude"):
            with tempfile.TemporaryDirectory() as folder:
                repository = Repository(folder)
                code, out, err = repository.run("--exclude", "fails", "--exclude", "slow")
                self.assertEqual(code, 0, out + err)
                self.assertRegex(out.strip().splitlines()[-1],
                                 r"^checked locally: PASS 2/2 checks .*, excluded fails, slow in [0-9]+s$")


class CommittedTree(unittest.TestCase):
    def test_a_working_tree_with_changes_is_refused(self):
        with self.subTest("ST-ASR-UC02-R12-T02 a working tree with changes is refused unless allowed, and then said"):
            with tempfile.TemporaryDirectory() as folder:
                repository = Repository(folder)
                (repository.folder / "untracked.txt").write_text("not committed")
                code, out, err = repository.run()
                self.assertEqual((code, out), (2, ""))
                self.assertIn("the working tree has changes", err)
                self.assertFalse((repository.out / "env.txt").exists())
                code, out, _ = repository.run("--allow-dirty", "--exclude", "fails", "--exclude", "slow")
                self.assertEqual(code, 0)
                self.assertIn(", working tree with changes)", out)


class Postgres(unittest.TestCase):
    def test_postgres_is_started_with_initdb_utf8_and_stopped(self):
        with self.subTest("ST-ASR-UC02-R12-T03 a check that needs postgres gets a throwaway UTF8 server, or the one"
                          " given, and none means exit 2"):
            with tempfile.TemporaryDirectory() as folder:
                repository = Repository(folder, POSTGRES_SETTINGS)
                code, out, err = repository.run()
                self.assertEqual(code, 2)
                self.assertIn("initdb is not on PATH", err)
                for name, text in [("initdb", FAKE_INITDB), ("pg_ctl", FAKE_PG_CTL)]:
                    (repository.bin / name).write_text(text)
                    (repository.bin / name).chmod(0o755)
                code, out, err = repository.run()
                self.assertEqual(code, 0, out + err)
                initdb = (repository.out / "initdb.txt").read_text().splitlines()
                self.assertIn("UTF8", initdb[initdb.index("-E") + 1:initdb.index("-E") + 2])
                self.assertIn("--no-locale", initdb)
                pg_ctl = (repository.out / "pg_ctl.txt").read_text().splitlines()
                self.assertEqual(len(pg_ctl), 2)
                self.assertTrue(pg_ctl[0].endswith(" -w start"), pg_ctl[0])
                self.assertIn("listen_addresses=127.0.0.1", pg_ctl[0])
                self.assertTrue(pg_ctl[1].endswith("-m fast -w stop"), pg_ctl[1])
                dsn = (repository.out / "dsn.txt").read_text()
                self.assertRegex(dsn, r"^postgres://postgres@127\.0\.0\.1:[0-9]+/postgres\?sslmode=disable$")
                (repository.out / "pg_ctl.txt").unlink()
                code, out, err = repository.run("--postgres-dsn", "postgres://given@127.0.0.1:5999/x")
                self.assertEqual(code, 0, out + err)
                self.assertEqual((repository.out / "dsn.txt").read_text(), "postgres://given@127.0.0.1:5999/x")
                self.assertFalse((repository.out / "pg_ctl.txt").exists(), "a given server is not started")


class Documented(unittest.TestCase):
    def test_the_command_is_documented(self):
        with self.subTest("ST-ASR-UC02-R12-T04 the readme names the local command and the nightly run"):
            readme = (SCRIPT.parent.parent / "README.md").read_text(encoding="utf-8")
            self.assertIn("python3 -B scripts/check-locally.py", readme)
            self.assertIn("checked locally:", readme)
            self.assertIn("sdlc-nightly.yml", readme)


if __name__ == "__main__":
    unittest.main()
