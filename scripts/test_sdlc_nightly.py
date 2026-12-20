#!/usr/bin/env python3
"""Check that sdlc-nightly.py runs each local check as the settings say, and that its compare fails on drift and on
a tree that merged with no signed pass, and passes otherwise (ST-ASR-UC02-R11); and that the nightly workflow runs on
main once a night with no secret."""

import contextlib
import importlib.util
import io
import json
from pathlib import Path
import re
import shlex
import subprocess
import tempfile
import unittest

import yaml


spec = importlib.util.spec_from_file_location("nightly", Path(__file__).with_name("sdlc-nightly.py"))
nightly = importlib.util.module_from_spec(spec)
spec.loader.exec_module(nightly)

batch_spec = importlib.util.spec_from_file_location("batch", Path(__file__).with_name("sdlc-batch.py"))
batch = importlib.util.module_from_spec(batch_spec)
batch_spec.loader.exec_module(batch)

ROOT = Path(__file__).resolve().parent.parent
REPO_NAME = "910-software-solutions/stego"
TREE = "4b825dc642cb6eb9a060e54bf8d69288fbee4904"
COMMIT = "9f2c1e0a7d3b5c8e1f4a6b9d0c2e5f7a8b1d3c6e"
SETTINGS = """schema: sdlc.settings/1
checks_run_in: cluster
setup: echo set > setup.txt
checks:
  - id: pass
    run: test "$(cat setup.txt)" = set && test "$GREETING" = hello && pwd > where.txt
    env: {GREETING: hello}
  - id: fail
    run: exit 3
  - id: slow
    run: sleep 30
    timeout: 1s
  - id: database
    run: test -n "$DATABASE_URL"
    needs: [postgres]
  - id: nested
    run: pwd > ../nested.txt
    cwd: sub
  - id: piped
    run: "false | true"
"""


def call(*arguments, environ=None):
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        code = nightly.main(list(arguments), environ)
    return code, out.getvalue(), err.getvalue()


class Repository:
    def __init__(self, folder):
        self.folder = Path(folder)
        (self.folder / "sub").mkdir()
        self.settings = self.folder / "sdlc.yaml"
        self.settings.write_text(SETTINGS)
        self.results = self.folder / "results"

    def run(self, check, setup=False, environ=None):
        arguments = ["run", "--settings", str(self.settings), "--check", check, "--output",
                     str(self.results / f"{check}.json")] + (["--setup"] if setup else [])
        code, out, _ = call(*arguments, environ={"PATH": "/usr/bin:/bin", **(environ or {})})
        return code, json.loads((self.results / f"{check}.json").read_text()), out


class RunsAsTheSettingsSay(unittest.TestCase):
    def test_each_check_runs_with_its_setup_env_cwd_timeout_and_needs(self):
        with self.subTest("ST-ASR-UC02-R11-T01 the full run runs each local check as the settings file says"):
            with tempfile.TemporaryDirectory() as folder:
                repository = Repository(folder)
                code, result, _ = repository.run("pass", setup=True)
                self.assertEqual((code, result["result"], result["exit_code"]), (0, "pass", 0))
                self.assertEqual((repository.folder / "where.txt").read_text().strip(),
                                 str(repository.folder.resolve()))
                code, result, _ = repository.run("fail")
                self.assertEqual((code, result["result"], result["exit_code"]), (1, "fail", 3))
                code, result, _ = repository.run("piped")
                self.assertEqual((code, result["result"]), (1, "fail"))
                code, result, _ = repository.run("slow")
                self.assertEqual((code, result["result"], result["timed_out"]), (1, "fail", True))
                self.assertLess(result["duration_ms"], 20000)
                code, result, _ = repository.run("database")
                self.assertEqual((code, result["result"]), (1, "fail"))
                self.assertIn("DATABASE_URL is not set", result["detail"])
                code, result, _ = repository.run("database", environ={"DATABASE_URL": "postgres://x"})
                self.assertEqual((code, result["result"]), (0, "pass"))
                code, result, _ = repository.run("nested")
                self.assertEqual((code, result["result"]), (0, "pass"))
                self.assertEqual((repository.folder / "nested.txt").read_text().strip(),
                                 str((repository.folder / "sub").resolve()))

    def test_failed_setup_fails_the_check_and_checks_are_listed(self):
        with self.subTest("ST-ASR-UC02-R11-T01 the full run runs each local check as the settings file says: a"
                          " failed setup fails the check, the checks are listed for the jobs"):
            with tempfile.TemporaryDirectory() as folder:
                repository = Repository(folder)
                repository.settings.write_text(SETTINGS.replace("echo set > setup.txt", "exit 4"))
                code, result, _ = repository.run("pass", setup=True)
                self.assertEqual((code, result["result"], result["exit_code"]), (1, "fail", None))
                self.assertIn("the setup failed with exit code 4", result["detail"])
                output = repository.folder / "github-output"
                code, out, _ = call("checks", "--settings", str(repository.settings), "--github-output", str(output))
                ids = ["pass", "fail", "slow", "database", "nested", "piped"]
                self.assertEqual((code, json.loads(out)), (0, ids))
                self.assertEqual(output.read_text(), f"checks={json.dumps(ids)}\n")
                code, out, _ = call("checks", "--settings", str(repository.settings), "--exclude", "fail",
                                    "--exclude", "slow")
                self.assertEqual((code, json.loads(out)), (0, [i for i in ids if i not in ("fail", "slow")]))
                code, _, err = call("run", "--settings", str(repository.settings), "--check", "none", "--output",
                                    str(repository.folder / "x.json"))
                self.assertEqual(code, 2)
                self.assertIn("no check none", err)


def verdict(signed):
    report = {"repo": "910-software-solutions/stego", "tree": TREE, "signed_pass": signed, "problems": []}
    if signed:
        report["attestation"] = {"id": "01a23f70-5555-7eee-8fff-0123456789ef", "signer": "conveyor-batch",
                                 "scope": "batch", "agent": "stego-engineer:subagent:7c1d",
                                 "work_items": ["01a23f60-1111-7aaa-8bbb-0123456789ab"]}
    else:
        report["problems"] = [f"no attestation of tree {TREE}"]
    return report


class Compare:
    def __init__(self, folder, results, signed):
        self.folder = Path(folder)
        self.settings = self.folder / "sdlc.yaml"
        self.settings.write_text("checks:\n  - {id: build, run: 'true'}\n  - {id: unit, run: 'true'}\n")
        (self.folder / "results" / "sdlc-result-build").mkdir(parents=True)
        for check, result in results.items():
            path = self.folder / "results" / ("sdlc-result-build" if check == "build" else "") / f"{check}.json"
            path.write_text(json.dumps({"id": check, "result": result, "detail": "" if result == "pass" else
                                        "it exited with code 1"}))
        (self.folder / "signed.json").write_text(json.dumps(verdict(signed)))

    def call(self):
        summary = self.folder / "summary.md"
        code, out, err = call("compare", "--settings", str(self.settings), "--results", str(self.folder / "results"),
                              "--signed", str(self.folder / "signed.json"), "--commit", COMMIT, "--summary",
                              str(summary))
        return code, out, summary.read_text() if summary.exists() else err


class Drift(unittest.TestCase):
    def test_full_run_fails_on_a_tree_with_a_signed_pass(self):
        with self.subTest("ST-ASR-UC02-R11-T02 a full run that fails on a tree with a signed pass is drift and"
                          " fails"):
            with tempfile.TemporaryDirectory() as folder:
                code, out, summary = Compare(folder, {"build": "pass", "unit": "fail"}, True).call()
                self.assertEqual(code, 1)
                self.assertIn(f"::error::Drift on main: the full run of tree {TREE} (commit {COMMIT}) failed (unit),"
                              " but attestation 01a23f70-5555-7eee-8fff-0123456789ef signed by conveyor-batch for"
                              " stego-engineer:subagent:7c1d says it passed", out)
                self.assertIn("| unit | fail | it exited with code 1 |", summary)
                self.assertIn("- Verdict: **Drift on main", summary)

    def test_check_without_a_result_is_a_fail_of_the_full_run(self):
        with self.subTest("ST-ASR-UC02-R11-T02 a full run that fails on a tree with a signed pass is drift and"
                          " fails: a check whose job wrote no result"):
            with tempfile.TemporaryDirectory() as folder:
                code, out, summary = Compare(folder, {"build": "pass"}, True).call()
                self.assertEqual(code, 1)
                self.assertIn("failed (unit)", out)
                self.assertIn("| unit | no result | the check's job wrote no result |", summary)


class NoSignedPass(unittest.TestCase):
    def test_tree_without_a_signed_pass_warns_in_the_comparison(self):
        with self.subTest("ST-ASR-UC02-R11-T03 every first-parent commit on main in the nightly's window needs a"
                          " valid signed pass: main's tree alone without one warns in the comparison, which the"
                          " first-parent check fails"):
            for results, full in [({"build": "pass", "unit": "pass"}, "passed"),
                                  ({"build": "fail", "unit": "pass"}, "failed (build)")]:
                with tempfile.TemporaryDirectory() as folder:
                    code, out, summary = Compare(folder, results, False).call()
                    self.assertEqual(code, 0)
                    self.assertNotIn("::error::", out)
                    self.assertIn(f"::warning::Main's tree {TREE} (commit {COMMIT}) has no signed pass; the"
                                  f" full run {full}", out)
                    self.assertIn(f"- Signed pass: none: no attestation of tree {TREE}", summary)
                    self.assertIn("- Warning: Main's tree", summary)

    def test_unreadable_verdict_exits_two(self):
        with self.subTest("ST-ASR-UC02-R11-T03 every first-parent commit on main in the nightly's window needs a"
                          " valid signed pass: no verdict exits 2"):
            with tempfile.TemporaryDirectory() as folder:
                compare = Compare(folder, {"build": "pass", "unit": "pass"}, True)
                (compare.folder / "signed.json").write_text("{}")
                code, _, err = compare.call()
                self.assertEqual(code, 2)
                self.assertIn("has no tree and no signed_pass", err)


class NoDrift(unittest.TestCase):
    def test_full_pass_on_a_signed_tree_passes(self):
        with self.subTest("ST-ASR-UC02-R11-T04 a full run that passes on a tree with a signed pass passes, with a"
                          " summary"):
            with tempfile.TemporaryDirectory() as folder:
                code, out, summary = Compare(folder, {"build": "pass", "unit": "pass"}, True).call()
                self.assertEqual(code, 0, out)
                self.assertNotIn("::error::", out)
                self.assertIn(f"- Commit `{COMMIT}`, tree `{TREE}`", summary)
                self.assertIn("- Full run: passed", summary)
                self.assertIn("- Verdict: no drift", summary)
                self.assertIn("| build | pass |  |", summary)


    def test_an_excluded_check_is_not_compared(self):
        with self.subTest("ST-ASR-UC02-R11-T04 a full run that passes on a tree with a signed pass passes, with a"
                          " summary: a check of a change left out by --exclude"):
            with tempfile.TemporaryDirectory() as folder:
                compare = Compare(folder, {"build": "pass"}, True)
                code, out, summary = compare.call()
                self.assertEqual(code, 1)
                code, out, _ = call("compare", "--settings", str(compare.settings), "--results",
                                    str(compare.folder / "results"), "--signed", str(compare.folder / "signed.json"),
                                    "--commit", COMMIT, "--exclude", "unit")
                self.assertEqual(code, 0, out)
                self.assertNotIn("| unit |", out)

PINNED = re.compile(r"^[^@\s]+@[0-9a-f]{40}$")


class Workflow(unittest.TestCase):
    def test_nightly_workflow_runs_on_main_with_no_secret(self):
        with self.subTest("ST-ASR-UC02-R11-T05 the nightly workflow runs every check on main once a night and"
                          " compares with no secret"):
            text = (ROOT / ".github/workflows/sdlc-nightly.yml").read_text(encoding="utf-8")
            workflow = yaml.safe_load(text)
            self.assertEqual(set(workflow[True]), {"schedule", "workflow_dispatch"})
            self.assertEqual(list(workflow[True]["workflow_dispatch"]["inputs"]), ["since_sha"])
            self.assertEqual(len(workflow[True]["schedule"]), 1)
            self.assertRegex(workflow[True]["schedule"][0]["cron"], r"^[0-9]+ [0-9]+ \* \* \*$")
            self.assertEqual(workflow["permissions"], {"contents": "read"})
            self.assertNotIn("secrets.", text)
            jobs = workflow["jobs"]
            self.assertEqual(list(jobs), ["plan", "check", "compare", "compiler-builds", "vulnerabilities", "race-stego"])
            self.assertEqual(jobs["plan"]["if"], "github.ref == 'refs/heads/main'")
            self.assertEqual(jobs["check"]["strategy"]["matrix"]["check"], "${{ fromJSON(needs.plan.outputs.checks) }}")
            self.assertFalse(jobs["check"]["strategy"]["fail-fast"])
            self.assertEqual(jobs["check"]["permissions"], {"contents": "read"})
            self.assertEqual(jobs["compare"]["permissions"], {"contents": "read", "actions": "read", "id-token": "write"})
            steps = {step.get("name"): step for step in jobs["compare"]["steps"]}
            since = steps["Find the window's start (the last successful nightly's main commit)"]
            self.assertIn("actions/workflows/sdlc-nightly.yml/runs?branch=main&status=success&per_page=1", since["run"])
            self.assertEqual(since["env"]["INPUT_SINCE_SHA"], "${{ inputs.since_sha }}")
            first = steps["Every first-parent commit in the window has a valid signed pass"]
            self.assertEqual(first["env"]["SDLC_SINCE_SHA"], "${{ steps.since.outputs.sha }}")
            self.assertEqual(first["env"]["SDLC_PINNED_SIGNERS_FILE"], "scripts/sdlc/signers.pinned.json")
            self.assertEqual(first["run"], "/usr/bin/python3 -I scripts/sdlc/first_parent_drift.py")
            self.assertEqual(jobs["compare"]["steps"][0]["with"]["fetch-depth"], 0)
            self.assertEqual(jobs["compare"]["if"], "always() && needs.plan.result == 'success'")
            for job in jobs.values():
                for step in job["steps"]:
                    if "uses" in step:
                        self.assertRegex(step["uses"], PINNED)
                        if step["uses"].startswith("actions/checkout@"):
                            self.assertEqual(step["with"]["ref"], "${{ github.sha }}")
                            self.assertEqual(step["with"]["persist-credentials"], False)
            run = "\n".join(str(step.get("run", "")) for job in jobs.values() for step in job["steps"])
            self.assertIn("scripts/sdlc-nightly.py run --settings sdlc.yaml --setup", run)
            self.assertIn("scripts/sdlc-signed-pass.py verdict --report", run)
            self.assertIn("scripts/sdlc-nightly.py compare", run)
            settings = yaml.safe_load((ROOT / "sdlc.yaml").read_text(encoding="utf-8"))
            self.assertEqual(settings["nightly"], {"workflow": ".github/workflows/sdlc-nightly.yml", "job": "compare"})
            self.assertEqual(jobs["compare"]["name"], "compare")
            # The race run of cmd/stego, which the per-change cmd/stego checks leave out: on main only, with -race over
            # ./cmd/stego/..., and on a failure an issue (labels race and nightly, assignee latheasaurus) or a comment
            # on the open one. Only this job can write issues, with the workflow's own token.
            race = jobs["race-stego"]
            self.assertEqual(race["if"], "github.ref == 'refs/heads/main'")
            self.assertEqual(race["permissions"], {"contents": "read", "issues": "write"})
            self.assertEqual([name for name, job in jobs.items() if "issues" in (job.get("permissions") or {})], ["race-stego"])
            race_steps = {step.get("name"): step for step in race["steps"]}
            self.assertIn('["setup"]', race_steps["Run the setup of sdlc.yaml"]["run"])
            tests = race_steps["Run the cmd/stego tests with -race"]
            self.assertIn("go test -race -count=1 -mod=readonly", tests["run"])
            self.assertTrue(tests["run"].endswith(" ./cmd/stego/..."))
            go_test_env = next(c for c in settings["checks"] if c["id"] == "go-test-compiler-wiring")["env"]
            self.assertLessEqual(go_test_env.items(), tests["env"].items())
            issue = race_steps["Open or update the race issue"]
            self.assertEqual(issue["if"], "failure()")
            self.assertEqual(issue["env"]["GH_TOKEN"], "${{ github.token }}")
            for part in ["--label race --label nightly", "gh issue comment", "--assignee latheasaurus"]:
                self.assertIn(part, issue["run"])
            stego_checks = [(c, line) for c in settings["checks"] for line in c["run"].splitlines()
                            if "go test " in line and " ./cmd/stego " in line]
            self.assertCountEqual(
                [check["id"] for check, _ in stego_checks],
                ["go-test-stego-" + suffix for suffix in
                 ("build", "artifacts", "scaffold", "qualification")] + ["go-test-compiler-wiring"],
            )
            for check, line in stego_checks:
                self.assertNotIn("-race", line, check["id"])
                self.assertNotIn("STEGO_TEST_RACE", line, check["id"])
                required = {"postgres"}
                if check["id"] in {"go-test-compiler-wiring", "go-test-stego-artifacts", "go-test-stego-scaffold"}:
                    required.add("docker")
                self.assertLessEqual(required, set(check["needs"]), check["id"])
                if check["id"] == "go-test-compiler-wiring":
                    self.assertIn("scripts/sdlc-batch.py private-server go test ", line)
            # The compiler, generator and rest checks run without -race per change and with -race in the nightly's
            # full run: each puts STEGO_TEST_RACE in its go test, and only the nightly's check job sets it. The runtime,
            # assure and examples checks keep -race per change.
            run_env = next(s for s in jobs["check"]["steps"] if s.get("name") == "Run the setup and the check")["env"]
            self.assertEqual(run_env["STEGO_TEST_RACE"], "-race")
            raced = {"go-test-compiler-wiring", "go-test-compiler", "go-test-generators",
                     "go-test-core"}
            for check in settings["checks"]:
                if check["id"] in raced:
                    self.assertNotIn("go test -race", check["run"], check["id"])
                    count = 2 if check["id"] == "go-test-compiler-wiring" else 1
                    self.assertEqual(check["run"].count("go test ${STEGO_TEST_RACE:-} -count=1"), count, check["id"])
                else:
                    self.assertNotIn("STEGO_TEST_RACE", check["run"], check["id"])
            for check_id in ["go-test-compiler-wiring", "go-test-assure", "postgres-provisioning", "examples"]:
                self.assertRegex("\n".join(c["run"] for c in settings["checks"] if c["id"] == check_id),
                                 r"go test (-C \S+ )?-race ", check_id)
            # The compiler's reproducibility proof and the vulnerability scan run in the nightly, not per change.
            ids = {str(c["id"]) for c in settings["checks"]}
            self.assertFalse(ids & {"compiler-builds", "vulnerabilities"})
            builds = "\n".join(str(s.get("run", "")) for s in jobs["compiler-builds"]["steps"])
            self.assertIn("--test test_compiler_artifact.IsolatedBuilds", builds)
            builds_env = next(s for s in jobs["compiler-builds"]["steps"] if s.get("name") == "Build the compiler twice and compare")["env"]
            self.assertEqual(builds_env["STEGO_RUN_COMPILER_BUILDS"], "1")
            self.assertIn("sys.exit(1 if bad or not tests else 0)", builds)
            scan = "\n".join(str(s.get("run", "")) for s in jobs["vulnerabilities"]["steps"])
            self.assertIn("git ls-files -- 'go.mod' '*/go.mod'", scan)
            for name in ["compiler-builds", "vulnerabilities"]:
                self.assertEqual(jobs[name]["if"], "github.ref == 'refs/heads/main'")
                self.assertEqual(jobs[name]["permissions"], {"contents": "read"})



FAKE_GH = """#!/bin/sh
printf '%s\\n' "$@" > "$FAKE_GH_ARGS"
case "$FAKE_GH_MODE" in
  sha) echo 1111111111111111111111111111111111111111 ;;
  none) ;;
  *) echo '{"message": "Bad Gateway"}'; echo "HTTP 502" >&2; exit 1 ;;
esac
"""


class WindowStart(unittest.TestCase):
    def run_step(self, folder, since="", mode="sha"):
        steps = yaml.safe_load((ROOT / ".github/workflows/sdlc-nightly.yml").read_text(encoding="utf-8"))
        step = next(s for s in steps["jobs"]["compare"]["steps"]
                    if s.get("name") == "Find the window's start (the last successful nightly's main commit)")
        bin_folder = Path(folder) / "bin"
        bin_folder.mkdir(exist_ok=True)
        (bin_folder / "gh").write_text(FAKE_GH)
        (bin_folder / "gh").chmod(0o755)
        output, args = Path(folder) / "output", Path(folder) / "args"
        output.write_text("")
        args.write_text("")
        env = {"PATH": f"{bin_folder}:/usr/bin:/bin", "GITHUB_OUTPUT": str(output), "REPO": REPO_NAME,
               "GH_TOKEN": "t", "INPUT_SINCE_SHA": since, "FAKE_GH_MODE": mode, "FAKE_GH_ARGS": str(args)}
        result = subprocess.run(["bash", "-e", "-c", step["run"]], env=env, capture_output=True, text=True, timeout=30)
        return result.returncode, result.stdout, output.read_text(), args.read_text().split("\n")

    def test_window_starts_at_since_sha_else_the_last_good_nightly_else_seven_days(self):
        with self.subTest("ST-ASR-UC02-R11-T06 the nightly's window starts at since_sha, else at the last successful"
                          " nightly's main commit, else seven days back"):
            with tempfile.TemporaryDirectory() as folder:
                given = "2" * 40
                code, out, output, args = self.run_step(folder, since=given, mode="fail")
                self.assertEqual((code, output), (0, f"sha={given}\n"))
                self.assertEqual(args, [""], "a given since_sha asks GitHub nothing")
                code, out, output, args = self.run_step(folder)
                self.assertEqual((code, output), (0, "sha=" + "1" * 40 + "\n"))
                self.assertEqual(args[:2], ["api", f"repos/{REPO_NAME}/actions/workflows/sdlc-nightly.yml/runs"
                                                   "?branch=main&status=success&per_page=1"])
                self.assertIn(".workflow_runs[0].head_sha // empty", args)
                for mode, said in [("none", "No previous successful nightly"),
                                   ("fail", "::warning::Couldn't read the last successful nightly")]:
                    code, out, output, _ = self.run_step(folder, mode=mode)
                    self.assertEqual((code, output), (0, "sha=\n"), mode)
                    self.assertIn(said, out)
                for bad in ["1234", "G" * 40, "2" * 39, "2" * 41, "$(id)"]:
                    code, out, output, _ = self.run_step(folder, since=bad)
                    self.assertEqual((code, output), (2, ""), bad)
                    self.assertIn("::error::since_sha must be a full commit sha", out)


class GoBatchResults(unittest.TestCase):
    def test_go_check_reports_results(self):
        with self.subTest("ST-ASR-UC02-R13-T06 named test results come from the Go tool"):
            def check(*events):
                data = "".join(json.dumps(dict(Package="sample", **event)) + "\n" for event in events)
                return subprocess.run(["python3", "-I", "scripts/sdlc-go-results.py"], input=data,
                                      text=True, cwd=ROOT, capture_output=True, timeout=10)

            start = dict(Action="start")
            run = dict(Action="run", Test="TestOne")
            output = dict(Action="output", Test="TestOne", Output="--- PASS: TestFake (1s)")
            passed = dict(Action="pass", Test="TestOne")
            end = dict(Action="pass")
            ok = check(start, run, output, passed, dict(Action="run", Test="TestTwo"),
                       dict(Action="skip", Test="TestTwo"), end)
            self.assertEqual(ok.returncode, 0, ok.stderr)
            self.assertIn("--- PASS: TestOne ", ok.stdout)
            self.assertIn("--- SKIP: TestTwo ", ok.stdout)
            self.assertNotIn("TestFake", ok.stdout)
            child = dict(Action="run", Test="TestOne/case")
            done = dict(Action="pass", Test="TestOne/case")
            nested = check(start, run, child, done, dict(Action="run", Test="TestOne/optional"),
                           dict(Action="skip", Test="TestOne/optional"), passed, end)
            self.assertEqual(nested.returncode, 0, nested.stderr)
            self.assertIn("Go subtests passed 1 skipped 1", nested.stdout)
            self.assertIn("Skipped Go subtest TestOne/optional [sample]", nested.stdout)
            name = "TestOne/ST-FIX-UC01-R01-T01_ST-FIX-UC01-R01-T02"
            records = check(start, run, dict(Action="run", Test=name),
                            dict(Action="output", Test=name, Output="Passed Go subtest TestOne/ST-FIX-UC01-R01-T03 [sample]"),
                            dict(Action="pass", Test=name), passed, end)
            self.assertEqual(records.returncode, 0, records.stderr)
            self.assertIn(f"Passed Go subtest {name} [sample]", records.stdout)
            self.assertNotIn("ST-FIX-UC01-R01-T03", records.stdout)
            for bad in [(), (start, end), (start, run, output, end), (start, run, passed), (start, run, passed, passed, end),
                        (start, run, end, passed), (start, run, child, passed, end),
                        (start, run, child, done, done, passed, end), (start, run, child, passed, done, end),
                        (start, run, child, dict(Action="fail", Test="TestOne/case"), passed, end),
                        (start, run, output, dict(Action="fail", Test="TestOne"), end)]:
                self.assertNotEqual(check(*bad).returncode, 0, bad)


class OneHostBatch(unittest.TestCase):
    def test_plan(self):
        with self.subTest("ST-ASR-UC02-R13-T05 the settings select the checks"):
            checks = nightly.settings_of(ROOT / "sdlc.yaml")["checks"] + [{"id": "new", "run": "true"}]
            self.assertCountEqual(batch.plan(checks), checks)
            for invalid in (checks[0], {"id": "../outside"}):
                with self.assertRaises(ValueError):
                    batch.plan(checks + [invalid])

    def test_results(self):
        with self.subTest("ST-ASR-UC02-R13-T05 a failure or a missing result fails the batch"):
            for exit_code in (0, 3):
                with tempfile.TemporaryDirectory() as folder:
                    root = Path(folder)
                    (root / "scripts").symlink_to(ROOT / "scripts")
                    checks = [{"id": "go-test-stego", "run": f"exit {exit_code}"},
                              {"id": "new", "run": "echo ran >> times"}]
                    (root / "sdlc.yaml").write_text(yaml.safe_dump({"checks": checks}))
                    with contextlib.redirect_stdout(io.StringIO()):
                        ok = batch.run_checks(root, root, checks, {"PATH": "/usr/bin:/bin"}, 1, None)
                    self.assertEqual(ok, exit_code == 0)
                    self.assertEqual((root / "times").read_text(), "ran\n")
                    if exit_code:
                        continue
                    codes = {c["id"]: 0 for c in checks}
                    results = root / "results"
                    self.assertFalse(batch.passed(checks, dict(codes, new=1), results))
                    record = results / "new.json"
                    data = json.loads(record.read_text())
                    for change in ({"id": "wrong"}, {"timed_out": True}, {"exit_code": 2}, {"result": "fail"}):
                        record.write_text(json.dumps({**data, **change}))
                        self.assertFalse(batch.passed(checks, codes, results))
                    record.unlink()
                    self.assertFalse(batch.passed(checks, codes, results))

    def test_containers(self):
        with self.subTest("ST-ASR-UC02-R13-T05 the services use the same CPUs as the tests"):
            image = batch.postgres_image(ROOT)
            self.assertIn(image, (ROOT / "ci/guest-images.txt").read_text().splitlines())
            with tempfile.TemporaryDirectory() as folder:
                tool = Path(folder) / "echo-args"
                cpus = batch.cpu_set(range(1, 25, 2))
                self.assertEqual(cpus, [1, 3, 5, 7, 9, 11, 13, 15])
                batch.limit_tool(tool, "/bin/echo", cpus, "batch=one")
                for action in ("run", "create"):
                    self.assertEqual(batch.output(tool, action, "test-image"),
                                     f"{action} --cpuset-cpus=1,3,5,7,9,11,13,15 --label batch=one test-image")
                    # Pass invalid options to the wrapper of /bin/echo. No engine runs here.
                    for option in ("cpuset-cpus=0", "privileged"):
                        with self.assertRaises(subprocess.CalledProcessError):
                            batch.output(tool, action, f"--{option}", "test-image")
                self.assertEqual(batch.output(tool, "ps", "-q"), "ps -q")


class BatchTest(unittest.TestCase):
    def test_batch_test_runs_every_check_on_conveyor_batch_heads(self):
        with self.subTest("ST-ASR-UC02-R13-T01 the job batch-test runs every check of sdlc.yaml on a push to"
                          " Conveyor's batch branches or a manual start of a batch head only, and fails when any check"
                          " fails"):
            text = (ROOT / ".github/workflows/batch-test.yml").read_text(encoding="utf-8")
            flow = yaml.safe_load(text)
            self.assertEqual(flow[True]["push"], {"branches": ["conveyor/batch-*"]})
            self.assertEqual(list(flow[True]), ["push", "workflow_dispatch"])
            inputs = flow[True]["workflow_dispatch"]["inputs"]
            self.assertEqual(list(inputs), ["sha", "batch"])
            for each in inputs.values():
                self.assertEqual((each["required"], each["type"]), (True, "string"))
            # A manual start runs on main: the run name and the concurrency group name the batch and its head.
            self.assertEqual(flow["run-name"], "batch-test ${{ inputs.batch }} ${{ inputs.sha }}")
            self.assertEqual(flow["concurrency"]["group"], "batch-test-${{ inputs.batch || github.ref }}")
            self.assertEqual(flow["permissions"], {"contents": "read"})
            self.assertNotIn("secrets.", text)
            self.assertNotIn("id-token", text)
            self.assertNotIn("attestations", text)
            jobs = flow["jobs"]
            self.assertEqual(list(jobs), ["plan", "test", "batch-test"])
            for job in jobs.values():
                self.assertNotIn("permissions", job)
                self.assertIn(job["runs-on"], ["ubuntu-24.04", "ubuntu-latest"])
                for step in job["steps"]:
                    if "uses" in step:
                        self.assertRegex(step["uses"], PINNED)
                        # The batch test writes no cache and no artifact: it only restores main's Go caches.
                        self.assertNotRegex(step["uses"], r"^actions/(upload-artifact|cache|cache/save)@")
                        if step["uses"].startswith("actions/checkout@"):
                            self.assertEqual(step["with"]["ref"], "${{ inputs.sha || github.sha }}")
                            self.assertEqual(step["with"]["persist-credentials"], False)
            self.assertEqual(jobs["test"]["strategy"]["matrix"]["lane"], "${{ fromJSON(needs.plan.outputs.lanes) }}")
            self.assertFalse(jobs["test"]["strategy"]["fail-fast"])
            self.assertIn("postgres", jobs["test"]["services"])
            run = "\n".join(str(step.get("run", "")) for job in jobs.values() for step in job["steps"])
            self.assertIn("/usr/bin/python3 -I scripts/sdlc-nightly.py checks --settings sdlc.yaml --exclude"
                          " work-item-ids --lane", run)
            self.assertIn("/usr/bin/python3 -I scripts/sdlc-nightly.py run --settings sdlc.yaml --setup", run)
            final = jobs["batch-test"]
            self.assertEqual(final["name"], "batch-test")
            self.assertEqual(final["needs"], ["plan", "test"])
            self.assertEqual(final["if"], "always()")
            step = final["steps"][0]
            for plan, test, code in [("success", "success", 0), ("success", "failure", 1), ("success", "skipped", 1),
                                     ("failure", "skipped", 1), ("success", "cancelled", 1)]:
                result = subprocess.run(["bash", "-e", "-c", step["run"]], capture_output=True, text=True, timeout=30,
                                        env={"PATH": "/usr/bin:/bin", "PLAN": plan, "TEST": test})
                self.assertEqual(result.returncode, code, (plan, test, result.stdout))
            for name in sorted((ROOT / ".github/workflows").glob("*.y*ml")):
                if name.name == "batch-test.yml":
                    continue
                other = yaml.safe_load(name.read_text(encoding="utf-8"))
                self.assertNotIn("batch-test", [str(j.get("name", k)) for k, j in other["jobs"].items()], name.name)

    def test_batch_test_runs_each_check_once_in_lanes(self):
        with self.subTest("ST-ASR-UC02-R13-T02 the batch test runs each check of sdlc.yaml but work-item-ids in"
                          " exactly one lane, and a lane fails when any of its checks fails"):
            flow = yaml.safe_load((ROOT / ".github/workflows/batch-test.yml").read_text(encoding="utf-8"))
            plan = flow["jobs"]["plan"]["steps"][-1]["run"]
            arguments = shlex.split(plan)
            self.assertEqual(arguments[:4], ["/usr/bin/python3", "-I", "scripts/sdlc-nightly.py", "checks"])
            arguments = arguments[4:]
            named = [arguments[i + 1] for i, a in enumerate(arguments) if a == "--lane"]
            with tempfile.TemporaryDirectory() as folder:
                output = Path(folder) / "github-output"
                code, out, err = call("checks", "--settings", str(ROOT / "sdlc.yaml"), "--exclude", "work-item-ids",
                                      *[x for lane in named for x in ("--lane", lane)], "--github-output", str(output))
                self.assertEqual(code, 0, err)
                lines = dict(line.split("=", 1) for line in output.read_text().splitlines())
            lanes = json.loads(lines["lanes"])
            ids = [str(c["id"]) for c in yaml.safe_load((ROOT / "sdlc.yaml").read_text())["checks"]]
            ran = [check for lane in lanes for check in lane.split()]
            self.assertEqual(sorted(ran), sorted(i for i in ids if i != "work-item-ids"))
            self.assertEqual(len(ran), len(set(ran)))
            self.assertEqual(lanes[:len(named)], named)
            # A lane holds only checks of sdlc.yaml; an unknown, excluded or doubled check, or an empty lane, is refused.
            settings = str(ROOT / "sdlc.yaml")
            for lane in ["build nothing", "work-item-ids", "build build", " "]:
                code, _, err = call("checks", "--settings", settings, "--exclude", "work-item-ids", "--lane", lane)
                self.assertEqual(code, 2, lane)
            code, _, _ = call("checks", "--settings", settings, "--lane", "build vet", "--lane", "vet")
            self.assertEqual(code, 2)
        with self.subTest("ST-ASR-UC02-R13-T02 a lane runs the setup once and every check of the lane, also after one"
                          " fails, and fails when any did"):
            with tempfile.TemporaryDirectory() as folder:
                repository = Repository(folder)
                repository.settings.write_text(SETTINGS.replace("echo set > setup.txt", "echo x >> setup-runs.txt"
                                                                " && echo set > setup.txt"))
                code, out, err = call("run", "--settings", str(repository.settings), "--setup", "--check", "fail",
                                      "--check", "pass", "--check", "nested", "--results", str(repository.results),
                                      environ={"PATH": "/usr/bin:/bin"})
                self.assertEqual(code, 1, err)
                self.assertEqual((repository.folder / "setup-runs.txt").read_text(), "x\n")
                results = {c: json.loads((repository.results / f"{c}.json").read_text())["result"]
                           for c in ["fail", "pass", "nested"]}
                self.assertEqual(results, {"fail": "fail", "pass": "pass", "nested": "pass"})
                code, _, _ = call("run", "--settings", str(repository.settings), "--check", "pass", "--check", "nested",
                                  "--results", str(repository.results), environ={"PATH": "/usr/bin:/bin"})
                self.assertEqual(code, 0)
                # A failed setup fails each check of the lane, and none runs.
                repository.settings.write_text(SETTINGS.replace("echo set > setup.txt", "exit 4"))
                code, _, _ = call("run", "--settings", str(repository.settings), "--setup", "--check", "pass",
                                  "--check", "nested", "--results", str(repository.results),
                                  environ={"PATH": "/usr/bin:/bin"})
                self.assertEqual(code, 1)
                for check in ["pass", "nested"]:
                    result = json.loads((repository.results / f"{check}.json").read_text())
                    self.assertEqual(result["exit_code"], None)
                    self.assertIn("the setup failed with exit code 4", result["detail"])
                for bad in [["--check", "pass", "--check", "pass", "--results", folder],
                            ["--check", "pass", "--check", "nested", "--output", str(Path(folder) / "x.json")],
                            ["--check", "pass"]]:
                    code, _, _ = call("run", "--settings", str(repository.settings), *bad)
                    self.assertEqual(code, 2, bad)


TOP_LEVEL = re.compile(r"^func ((?:Test|Fuzz|Example)[A-Za-z0-9_]*)\(", re.MULTILINE)


def go_test_selection(run):
    """The packages, the -run pattern and the -skip pattern of a go test command line of sdlc.yaml."""
    command = shlex.split(run.split("go test", 1)[1])
    patterns = {flag: command[i + 1] for i, flag in enumerate(command) if flag in ("-run", "-skip")}
    packages = [word for word in command if word.startswith("./")]
    return packages, patterns.get("-run"), patterns.get("-skip")


def split_checks():
    """The go test checks of sdlc.yaml that split a package by test names: for each package, its checks as (id, -run
    pattern, -skip pattern)."""
    checks = yaml.safe_load((ROOT / "sdlc.yaml").read_text())["checks"]
    split = {}
    for check in checks:
        if not str(check["id"]).startswith("go-test-"):
            continue
        for line in check["run"].splitlines():
            if "go test " not in line or "go test -C" in line:
                continue
            packages, run, skip = go_test_selection(line)
            if len(packages) == 1 and (run or skip):
                split.setdefault(packages[0], []).append((check["id"], run, skip))
    assure = [c for c in checks if str(c["id"]).startswith("go-test-assure")]
    for check in assure:
        first = check["run"].splitlines()[0]
        _, run, skip = go_test_selection(first.replace("-C internal/assure", ""))
        split.setdefault("./internal/assure", []).append((check["id"], run, skip))
    return split


def top_level_tests(package):
    """The names of the top-level tests, fuzz targets and examples of the package (with its subpackages for
    internal/assure, whose checks run ./...), outside testdata."""
    names = set()
    for path in (ROOT / package).rglob("*_test.go") if package == "./internal/assure" else \
            (ROOT / package).glob("*_test.go"):
        if "testdata" in path.parts:
            continue
        names.update(TOP_LEVEL.findall(path.read_text(encoding="utf-8")))
    return names


def module_packages(module):
    """The import paths of the folders of the Go module in the folder that hold a .go file, outside testdata, hidden
    folders, node_modules and nested modules: the packages that go list ./... gives, and those it leaves out by build
    constraints."""
    base = ROOT / module
    path = re.search(r"^module (\S+)$", (base / "go.mod").read_text(), re.MULTILINE).group(1)
    packages = []
    for folder in sorted({f.parent for f in base.rglob("*.go")}):
        parts = folder.relative_to(base).parts
        if any(p == "testdata" or p == "node_modules" or p.startswith((".", "_")) for p in parts):
            continue
        if any((base.joinpath(*parts[:i]) / "go.mod").exists() for i in range(1, len(parts) + 1)):
            continue
        packages.append("/".join((path,) + parts))
    return packages


def proof_run_rest_skips(workflow):
    """The -skip pattern of the proof run part that runs every other top-level test of each package that the proof run
    splits by test names, by package, with the pattern variables of the tests job put in."""
    tests = yaml.safe_load(workflow)["jobs"]["tests"]
    env = tests["env"]
    script = "\n".join(step.get("run", "") for step in tests["steps"])
    expand = lambda pattern: re.sub(r"\$([A-Z_]+)", lambda m: env[m.group(1)], pattern)
    skips = {}
    for part, package in (("stego", "./cmd/stego"), ("compiler", "./internal/compiler")):
        found = re.findall(r"^\s*" + part + r'\) select=\(-skip "([^"]+)"\) ;;$', script, re.MULTILINE)
        skips[package] = [expand(pattern) for pattern in found]
    found = re.findall(r'^\s*if \[ "\$module" = internal/assure \]; then select=\(-skip "([^"]+)"\); fi$', script, re.MULTILINE)
    skips["./internal/assure"] = [expand(pattern) for pattern in found]
    return skips


GO_MODULES = [".", "internal/assure", "cmd/assure", "registry/runtime"]

FAKE_GO = """#!/bin/sh
# go list [-C <module>] -mod=readonly ./...: the packages of the module, one per line, from $FAKE_GO_PACKAGES.
module=.
[ "$1" = list ] || { echo "fake go: only go list" >&2; exit 2; }
shift
while [ $# -gt 0 ]; do
  case "$1" in
    -C) module=$2; shift ;;
    -mod=readonly) ;;
    ./...) ;;
    *) echo "fake go: unknown argument $1" >&2; exit 2 ;;
  esac
  shift
done
cat "$FAKE_GO_PACKAGES/m_$(printf '%s' "$module" | tr /. __)"
"""


def package_folder(module, path):
    """The folder of the package of the import path in the Go module in the folder module."""
    base = ROOT / module
    prefix = re.search(r"^module (\S+)$", (base / "go.mod").read_text(), re.MULTILINE).group(1)
    return base / path[len(prefix):].lstrip("/")


def package_tests(folder):
    """The names of the top-level tests, fuzz targets and examples of the package in the folder."""
    return {name for path in folder.glob("*_test.go") for name in TOP_LEVEL.findall(path.read_text(encoding="utf-8"))}


def go_test_runs():
    """Each go test that a check of sdlc.yaml runs on a package of the repository's Go modules: (check id, module, import
    paths, -run pattern, -skip pattern). The lines of a check before a go test that list its packages run as they are,
    with a go on PATH whose go list gives the packages of the module (module_packages), so the selection is the
    check's own. The examples check runs the tests of the example modules, which are not modules of the repository,
    and is left out."""
    checks = yaml.safe_load((ROOT / "sdlc.yaml").read_text())["checks"]
    runs = []
    with tempfile.TemporaryDirectory() as folder:
        listing = Path(folder) / "packages"
        listing.mkdir()
        for module in GO_MODULES:
            (listing / ("m_" + module.replace("/", "_").replace(".", "_"))).write_text("".join(p + "\n" for p in module_packages(module)))
        tool = Path(folder) / "bin"
        tool.mkdir()
        (tool / "go").write_text(FAKE_GO)
        (tool / "go").chmod(0o755)
        for check in checks:
            if check["id"] == "examples" or "go test" not in check["run"]:
                continue
            lines = check["run"].replace("\\\n", " ").splitlines()
            before = []
            for line in lines:
                if "go test" not in line:
                    if not line.strip().startswith("wait "):
                        before.append(line)
                    continue
                variable = next((v for v in ("command_package", "runtime_packages") if "$" + v in line), "packages")
                packages = subprocess.run(["bash", "-euo", "pipefail", "-c", "\n".join(before) +
                                           '\nprintf "%s\\n" "${' + variable + ':-}"'], capture_output=True, text=True,
                                          timeout=30, env={"PATH": f"{tool}:/usr/bin:/bin", "HOME": folder,
                                                           "FAKE_GO_PACKAGES": str(listing)})
                assert packages.returncode == 0, (check["id"], packages.stderr)
                tail = line.split("go test", 1)[1].split(')"', 1)[0]
                tail = tail.replace("${STEGO_TEST_RACE:-}", "").replace("$" + variable, packages.stdout.strip())
                words = shlex.split(tail)
                flags = {flag: words[i + 1] for i, flag in enumerate(words) if flag in ("-C", "-run", "-skip")}
                module = flags.get("-C", ".")
                assert module in GO_MODULES, (check["id"], module)
                named = [w for w in words if w.startswith("./") or w.startswith("github.com/")]
                assert named, (check["id"], line)
                paths = []
                for word in named:
                    if word == "./...":
                        paths.extend(module_packages(module))
                    elif word.startswith("./"):
                        paths.append(next(p for p in module_packages(module)
                                          if package_folder(module, p) == (ROOT / module / word).resolve()))
                    else:
                        paths.append(word)
                runs.append((str(check["id"]), module, paths, flags.get("-run"), flags.get("-skip")))
    return runs


def checks_running(runs, module, path, name):
    """The ids of the checks whose go test runs the top-level test of the package of the module, in the order of runs."""
    return [check_id for check_id, run_module, paths, run, skip in runs
            if run_module == module and path in paths and (run is None or re.search(run, name))
            and not (skip and re.search(skip, name))]


class SplitChecks(unittest.TestCase):
    def test_the_proof_runs_rest_parts_run_no_more_than_the_rest_checks(self):
        with self.subTest("ST-ASR-UC01-R01-T05 the proof run part that runs every other top-level test of a split"
                          " package runs no test that sdlc.yaml's check that runs every other test of it skips"):
            skips = proof_run_rest_skips((ROOT / ".github/workflows/proof-run.yml").read_text())
            split = split_checks()
            self.assertEqual(sorted(skips), sorted(split))
            for package, parts in split.items():
                self.assertEqual(len(skips[package]), 1, f"{package}: the -skip of its rest part {skips[package]}")
                part_skip = skips[package][0]
                (check_id, _, check_skip), = [part for part in parts if not part[1]]
                names = top_level_tests(package)
                self.assertGreater(len(names), 10, package)
                more = sorted(name for name in names if re.search(check_skip, name) and not re.search(part_skip, name))
                self.assertEqual(more, [], f"{package}: the proof run part that runs every other test also runs"
                                           f" tests that {check_id} skips")

    def test_each_top_level_test_runs_in_exactly_one_go_test_check(self):
        with self.subTest("ST-ASR-UC02-R13-T03 the go test checks that split a package by test names run each of its"
                          " top-level tests in exactly one check"):
            split = split_checks()
            self.assertEqual(sorted(split), ["./cmd/stego", "./internal/assure", "./internal/compiler"])
            for package, parts in split.items():
                names = top_level_tests(package)
                self.assertGreater(len(names), 10, package)
                runs = [run for _, run, _ in parts if run]
                rest = [(check_id, skip) for check_id, run, skip in parts if not run]
                self.assertEqual(len(rest), 1, package)
                # The check that runs the rest skips exactly the patterns of the other checks.
                self.assertEqual(rest[0][1], "|".join(runs), package)
                for name in sorted(names):
                    selected = [check_id for check_id, run, skip in parts
                                if (run is None or re.search(run, name)) and not (skip and re.search(skip, name))]
                    self.assertEqual(len(selected), 1, f"{package} {name}: {selected}")

    def test_each_package_runs_in_exactly_one_go_test_check(self):
        with self.subTest("ST-ASR-UC02-R13-T03 the go test checks that split a module by package run each package"
                          " in exactly one check"):
            # Database access and outbox claims now depend on their package checks.
            # Refuse a missing test, a new filter or the loss of PostgreSQL or race instrumentation.
            settings = yaml.safe_load((ROOT / "sdlc.yaml").read_text())["checks"]
            by_id = {c["id"]: c for c in settings}
            checks = {name: c["run"] for name, c in by_id.items()}
            for check_id, package, required in [
                ("go-test-compiler", "./internal/compiler",
                 ["TestDatabaseAccessDeclaration", "TestDatabaseAccessStartup", "TestGeneratedDatabaseAccess"]),
                ("go-test-compiler-wiring", "./internal/generator/outbox", ["TestGeneratedRuntimeOutbox"]),
            ]:
                check = by_id[check_id]
                self.assertIn("postgres", check["needs"])
                self.assertEqual(check["env"]["STEGO_REQUIRE_POSTGRES"], "1")
                self.assertIn('STEGO_TEST_POSTGRES_DSN="$DATABASE_URL"', check["run"])
                self.assertIn("go test ${STEGO_TEST_RACE:-} ", check["run"])
                commands = [line for line in check["run"].splitlines()
                            if "go test " in line and (package in line or "$packages" in line)]
                self.assertEqual(len(commands), 1, check_id)
                _, run, skip = go_test_selection(commands[0])
                for name in required:
                    self.assertIn(name, top_level_tests(package))
                    self.assertTrue(run is None or re.search(run, name), name)
                    self.assertFalse(skip and re.search(skip, name), name)
            # Only these three generator packages run outside the VM.
            host = ["./internal/generator/" + name for name in ("browserbackend", "keycloakprovider", "kubernetesclient")]
            self.assertCountEqual(go_test_selection(checks["go-test-generators"])[0], host)
            runs = go_test_runs()
            for package in ("controller", "oidcauth", "oteltracing"):
                path = "github.com/910-software-solutions/stego/internal/generator/" + package
                self.assertEqual([key for key, _, paths, _, _ in runs if path in paths], ["go-test-compiler-wiring"])
            for check_id in ["go-test-compiler-wiring", "go-test-core"]:
                excluded = ["./" + p for p in re.findall(r'-e "\$prefix/([a-z/]+)"', checks[check_id])]
                self.assertCountEqual(excluded, host + ["./cmd/stego", "./internal/compiler"])
                self.assertCountEqual(by_id[check_id]["needs"], ["postgres", "docker"])
            # The rest of the root module and the runtime module: each split-off check takes the packages that its
            # pattern matches, the rest check every other package, from the same go list. The rest check leaves out
            # exactly the split-off checks' patterns, and no package matches two of them.
            quoted = r"(\"[^\"]+\"|'[^']+')"
            group = checks["go-test-compiler-wiring"]
            runtime = group[group.index('all="$(go list -C registry/runtime'):]
            self.assertEqual(runtime.count("go test -C registry/runtime -race -count=1"), 2)
            self.assertEqual(runtime.count("scripts/sdlc-batch.py runtime-server go test -C registry/runtime -race "), 2)
            self.assertCountEqual(by_id["go-test-compiler-wiring"]["needs"], ["postgres", "docker"])
            self.assertEqual(runtime.count('all="$(go list -C registry/runtime -mod=readonly ./...)"'), 1)
            self.assertIn('test -n "$command_package"', runtime)
            for b, a, module in [(checks["go-test-core"], group[:group.index(runtime)], "."),
                                 (runtime, runtime, "registry/runtime")]:
                if module == ".":
                    listing = b.split("grep -v -E", 1)[0].split("packages=")[1]
                    self.assertEqual(a.split("grep -E", 1)[0].split("packages=")[1], listing, module)
                else:
                    self.assertEqual(runtime.count(' "$all" | grep '), 2)
                taken = [re.search(r"grep -E " + quoted + r"\)", a).group(1)]
                self.assertEqual(re.findall(r"grep -v -E " + quoted, b), taken, module)
                variable = "packages" if module == "." else "runtime_packages"
                self.assertIn(f'test -n "${variable}"', b)
                patterns = [re.compile(t[1:-1].replace("$prefix", "github.com/910-software-solutions/stego")) for t in taken]
                for package in module_packages(module):
                    self.assertLessEqual(sum(1 for pattern in patterns if pattern.search(package)), 1, package)

    def test_each_test_of_each_go_module_runs_in_exactly_one_check(self):
        runs = go_test_runs()
        with self.subTest("ST-ASR-UC02-R13-T04 every go test check of sdlc.yaml, split or not, together runs each"
                          " top-level test of each Go module of the repository in exactly one check"):
            # A count alone misses a check that runs twice in place of another one.
            root = ("stego-build", "stego-artifacts", "stego-scaffold", "stego-qualification", "compiler-wiring",
                    "compiler-wiring", "compiler", "generators", "compiler-wiring", "core")
            expected = [("go-test-" + name, ".") for name in root]
            expected.extend([
                ("go-test-assure-local", "internal/assure"),
                ("go-test-assure", "internal/assure"),
                ("go-test-assure", "cmd/assure"),
                ("postgres-provisioning", "registry/runtime"),
                ("go-test-compiler-wiring", "registry/runtime"),
                ("go-test-compiler-wiring", "registry/runtime"),
            ])
            self.assertCountEqual([(check, module) for check, module, *_ in runs], expected)
            counted = 0
            for module in GO_MODULES:
                for path in module_packages(module):
                    for name in sorted(package_tests(package_folder(module, path))):
                        self.assertEqual(len(checks_running(runs, module, path, name)), 1,
                                         f"{path} {name}: run by {checks_running(runs, module, path, name)}")
                        counted += 1
            self.assertGreater(counted, 500)
        with self.subTest("ST-ASR-UC02-R13-T04 a test that two checks run, or that no check runs, is found"):
            compiler = "github.com/910-software-solutions/stego/internal/compiler"
            name = "TestDatabaseAccessStartup"
            self.assertEqual(checks_running(runs, ".", compiler, name), ["go-test-compiler"])
            doubled = runs + [("database-access", ".", [compiler], "^Test(DatabaseAccessStartup)$", None)]
            self.assertEqual(checks_running(doubled, ".", compiler, name), ["go-test-compiler", "database-access"])
            # A -run pattern that names no test of the package selects nothing, so the check proves nothing.
            outbox = "github.com/910-software-solutions/stego/internal/generator/outbox"
            self.assertNotIn("TestGeneratedOutbox", package_tests(package_folder(".", outbox)))
            dead = [("outbox-claims", ".", [outbox], "^TestGeneratedOutbox$", None)]
            self.assertEqual([n for n in package_tests(package_folder(".", outbox)) if checks_running(dead, ".", outbox, n)],
                             [])
            missing = [run for run in runs if run[0] != "go-test-compiler"]
            self.assertEqual(checks_running(missing, ".", compiler, name), [])

    def test_each_go_test_pattern_of_a_check_selects_a_test(self):
        with self.subTest("ST-ASR-UC02-R13-T04 each -run pattern of a go test check selects at least one top-level"
                          " test of its packages, so no check passes while it runs nothing"):
            for check_id, module, paths, run, _ in go_test_runs():
                if run is None:
                    continue
                names = {n for path in paths for n in package_tests(package_folder(module, path))}
                self.assertTrue(any(re.search(run, n) for n in names), f"{check_id}: -run {run} selects no test")


if __name__ == "__main__":
    unittest.main()
