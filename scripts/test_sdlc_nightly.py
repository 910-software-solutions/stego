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
            self.assertEqual(jobs["compare"]["if"], "always() && needs.plan.result == 'success'"
                                                    " && github.repository == '910-software-solutions/stego'")
            self.assertEqual(jobs["compare"]["runs-on"], {"group": "910-public-nightly", "labels": ["self-hosted", "910-public-nightly"]})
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
            # The race run of cmd/stego, which the cmd/stego check of a batch leaves out: on main only, with -race over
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
            go_test_env = next(c for c in settings["checks"] if c["id"] == "go-test-stego-qualification")["env"]
            self.assertLessEqual(go_test_env.items(), tests["env"].items())
            issue = race_steps["Open or update the race issue"]
            self.assertEqual(issue["if"], "failure()")
            self.assertEqual(issue["env"]["GH_TOKEN"], "${{ github.token }}")
            for part in ["--label race --label nightly", "gh issue comment", "--assignee latheasaurus"]:
                self.assertIn(part, issue["run"])
            # The nightly runs the checks of a batch and no other, with the same commands: it sets nothing that
            # changes one. The cmd/stego check runs without -race; the assure and examples checks keep it.
            run_env = next(s for s in jobs["check"]["steps"] if s.get("name") == "Run the setup and the check")["env"]
            self.assertEqual(sorted(run_env), ["CHECK", "DATABASE_URL"])
            self.assertCountEqual([str(c["id"]) for c in settings["checks"]],
                                  ["work-item-ids", "build", "vet", "gofmt", "runtime-h1", "modules", "lathe-check",
                                   "workflow-triggers", "python-tests", "go-test-stego-qualification", "go-test-core",
                                   "go-test-assure-local", "go-test-assure", "examples"])
            by_id = {str(c["id"]): c["run"] for c in settings["checks"]}
            self.assertNotIn("-race", by_id["go-test-stego-qualification"])
            for check_id in ["go-test-assure", "examples"]:
                self.assertRegex(by_id[check_id], r"go test (-C \S+ )?-race ", check_id)
            # The compiler's reproducibility proof and the vulnerability scan run in the nightly, not in a batch.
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


GO_MODULES = [".", "internal/assure", "cmd/assure", "registry/runtime"]

FAKE_GO = """#!/bin/sh
# go list [-C <module>] -mod=readonly ./...|<./folder>...: the packages of the module, one per line, from
# $FAKE_GO_PACKAGES. go test writes its arguments, one per line and a line --- at the end, to $FAKE_GO_CALLS.
if [ "$1" = test ] && [ -n "${FAKE_GO_CALLS:-}" ]; then
  { shift; printf '%s\\n' "$@" ---; } >> "$FAKE_GO_CALLS"
  exit 0
fi
module=.
[ "$1" = list ] || { echo "fake go: only go list" >&2; exit 2; }
shift
named=
while [ $# -gt 0 ]; do
  case "$1" in
    -C) module=$2; shift ;;
    -mod=readonly) ;;
    ./...) named="$named ..." ;;
    ./*) named="$named ${1#.}" ;;
    *) echo "fake go: unknown argument $1" >&2; exit 2 ;;
  esac
  shift
done
packages="$FAKE_GO_PACKAGES/m_$(printf '%s' "$module" | tr /. __)"
base=github.com/910-software-solutions/stego
[ "$module" = . ] || base="$base/$module"
for name in $named; do
  if [ "$name" = ... ]; then cat "$packages"; else grep -x -F "$base$name" "$packages" || exit 1; fi
done
"""


def fake_go(folder):
    """Puts a go of FAKE_GO and its package lists in the folder, and gives the environment that runs it."""
    listing = Path(folder) / "packages"
    listing.mkdir()
    for module in GO_MODULES:
        (listing / ("m_" + module.replace("/", "_").replace(".", "_"))).write_text("".join(p + "\n" for p in module_packages(module)))
    tool = Path(folder) / "bin"
    tool.mkdir()
    (tool / "go").write_text(FAKE_GO)
    (tool / "go").chmod(0o755)
    return {"PATH": f"{tool}:/usr/bin:/bin", "HOME": str(folder), "FAKE_GO_PACKAGES": str(listing)}


def named_packages(module, words):
    """The import paths of the packages that the words of a go test command name."""
    paths = []
    for word in words:
        if word == "./...":
            paths.extend(module_packages(module))
        elif word.startswith("./"):
            paths.append(next(p for p in module_packages(module)
                              if package_folder(module, p) == (ROOT / module / word).resolve()))
        elif word.startswith("github.com/"):
            paths.append(word)
    return paths


def proof_run_runs():
    """Each go test that a part of proof-run.yml's tests job runs: (part, module, import paths, -run pattern, -skip
    pattern, whether it has -race). The step that runs the Go suites runs as it is, once for each part of the matrix
    that it does not leave out, with the environment of the job and the go of fake_go."""
    job = yaml.safe_load((ROOT / ".github/workflows/proof-run.yml").read_text())["jobs"]["tests"]
    step = next(s for s in job["steps"] if s.get("name") == "Run the Go suites of the part")
    assert step["if"] == "matrix.part != 'compiler-builds'", step["if"]
    runs = []
    for part in job["strategy"]["matrix"]["part"]:
        if part == "compiler-builds":
            continue
        with tempfile.TemporaryDirectory() as folder:
            calls = Path(folder) / "calls"
            env = {**{k: str(v) for k, v in job["env"].items()}, **fake_go(folder), "PART": part, "RUNNER_TEMP": folder,
                   "FAKE_GO_CALLS": str(calls)}
            done = subprocess.run(["bash", "-e", "-c", step["run"]], capture_output=True, text=True, timeout=30, env=env)
            assert done.returncode == 0, (part, done.stdout, done.stderr)
            for call in calls.read_text().split("---\n")[:-1]:
                words = call.splitlines()
                if "-list" in words:
                    continue
                flags = {flag: words[i + 1] for i, flag in enumerate(words) if flag in ("-C", "-run", "-skip")}
                module = flags.get("-C", ".")
                paths = named_packages(module, words)
                assert module in GO_MODULES and paths, (part, words)
                runs.append((part, module, paths, flags.get("-run"), flags.get("-skip"), "-race" in words))
    return runs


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
        env = fake_go(folder)
        for check in checks:
            if check["id"] == "examples" or "go test" not in check["run"]:
                continue
            lines = check["run"].replace("\\\n", " ").splitlines()
            before = []
            for line in lines:
                if "go test" not in line:
                    before.append(line)
                    continue
                packages = subprocess.run(["bash", "-euo", "pipefail", "-c", "\n".join(before) +
                                           '\nprintf "%s\\n" "${packages:-}"'], capture_output=True, text=True,
                                          timeout=30, env=env)
                assert packages.returncode == 0, (check["id"], packages.stderr)
                tail = line.split("go test", 1)[1].split(')"', 1)[0]
                tail = tail.replace("$packages", packages.stdout.strip())
                words = shlex.split(tail)
                flags = {flag: words[i + 1] for i, flag in enumerate(words) if flag in ("-C", "-run", "-skip")}
                module = flags.get("-C", ".")
                assert module in GO_MODULES, (check["id"], module)
                paths = named_packages(module, words)
                assert paths, (check["id"], line)
                runs.append((str(check["id"]), module, paths, flags.get("-run"), flags.get("-skip")))
    return runs


def checks_running(runs, module, path, name):
    """The ids of the checks, or the parts, whose go test runs the top-level test of the package of the module, in the
    order of runs."""
    return [check_id for check_id, run_module, paths, run, skip, *_ in runs
            if run_module == module and path in paths and (run is None or re.search(run, name))
            and not (skip and re.search(skip, name))]


# The one test that no part of proof-run.yml proves: it skips on every server but a dedicated one, which checks.yml gives.
LIFECYCLE = ("registry/runtime", "github.com/910-software-solutions/stego/registry/runtime/pgconn/pgclient",
             "TestDatabaseProvisioningLifecycle")


class AfterTheMerge(unittest.TestCase):
    """The long suites run in no batch. These tests keep each test in a run on main that a release waits for."""

    def test_the_proof_runs_rest_parts_skip_what_the_other_parts_run(self):
        with self.subTest("ST-ASR-UC01-R01-T05 the proof run part that runs every other top-level test of a split"
                          " package skips exactly the patterns that the other parts of the package run"):
            split = {}
            for part, module, paths, run, skip, _ in proof_run_runs():
                if run or skip:
                    split.setdefault((module, *paths), []).append((part, run, skip))
            stego = "github.com/910-software-solutions/stego/"
            self.assertCountEqual(split, [(".", stego + "cmd/stego"), (".", stego + "internal/compiler"),
                                          ("internal/assure", *module_packages("internal/assure"))])
            for package, parts in split.items():
                rest = [(part, skip) for part, run, skip in parts if skip]
                self.assertEqual(len(rest), 1, package)
                self.assertEqual(rest[0][1], "|".join(run for _, run, _ in parts if run), package)

    def test_a_push_to_main_runs_the_long_suites_and_a_release_waits_for_them(self):
        with self.subTest("ST-ASR-UC02-R13-T03 each push to main runs the proof run and the checks, and a release"
                          " needs both to pass"):
            flows = {name: yaml.safe_load((ROOT / f".github/workflows/{name}.yml").read_text(encoding="utf-8"))
                     for name in ("proof-run", "checks", "release")}
            for name, flow in flows.items():
                self.assertEqual(flow[True]["push"], {"branches": ["main"]}, name)
            # No fault of a test is left out of the result: no job of the two may fail and leave the run green.
            for name in ("proof-run", "checks"):
                for job_id, job in flows[name]["jobs"].items():
                    self.assertNotIn("continue-on-error", job, (name, job_id))
            self.assertEqual(flows["proof-run"]["jobs"]["suites"]["needs"], "tests")
            for job in flows["checks"]["jobs"].values():
                self.assertNotIn("if", job)
                for step in job["steps"]:
                    self.assertNotIn("continue-on-error", step)
            evidence = flows["release"]["jobs"]["evidence"]
            wait = next(s["run"] for s in evidence["steps"] if s.get("id") == "runs")
            for run in ("proof-run", "checks", "compiler-artifact"):
                self.assertIn(f"pick .github/workflows/{run}.yml", wait)
            self.assertIn('if [ "$checks_conclusion" != success ]; then', wait)
            self.assertIn('if [ "$artifact_conclusion" != success ]; then', wait)
            self.assertIn("""[.jobs[] | select(.name == "suites")] | length == 1 and .[0].conclusion == "success\"""", wait)
            self.assertEqual(flows["release"]["jobs"]["plan"]["needs"], "evidence")
            self.assertEqual(flows["release"]["jobs"]["publish"]["needs"], ["evidence", "plan"])
        with self.subTest("ST-ASR-UC02-R13-T03 the provisioning lifecycle and the examples run in the checks of a push"
                          " to main"):
            jobs = flows["checks"]["jobs"]
            step = next(s for s in jobs["postgres-provisioning"]["steps"]
                        if s.get("name") == "Check generated SQL provisioning on a dedicated server")
            self.assertEqual(step["env"]["STEGO_REQUIRE_PROVISIONING_POSTGRES"], "1")
            self.assertEqual(step["env"]["STEGO_REQUIRE_POSTGRES"], "1")
            self.assertIn(LIFECYCLE[2], package_tests(package_folder(*LIFECYCLE[:2])))
            with tempfile.TemporaryDirectory() as folder:
                go = Path(folder) / "go"
                for line, code, expected in [("        --- PASS: TestDatabaseProvisioningLifecycle (5.91s)", 0, 0),
                                             ("        --- SKIP: TestDatabaseProvisioningLifecycle (0.00s)", 0, 1),
                                             ("ok", 0, 1),
                                             ("        --- PASS: TestDatabaseProvisioningLifecycle (5.91s)", 1, 1)]:
                    go.write_text(f"#!/bin/sh\necho '{line}'\nexit {code}\n")
                    go.chmod(0o755)
                    result = subprocess.run(["bash", "-e", "-c", step["run"]], capture_output=True, text=True, timeout=30,
                                            env={"PATH": f"{folder}:/usr/bin:/bin", "RUNNER_TEMP": folder})
                    self.assertEqual(result.returncode, expected, (line, code, result.stdout, result.stderr))
            projects = sorted(p.parent.name for p in (ROOT / "examples").glob("*/service.yaml"))
            self.assertEqual(sorted(jobs["examples"]["strategy"]["matrix"]["project"]), projects)
            tests = "\n".join(str(s.get("run", "")) for s in jobs["examples"]["steps"])
            self.assertIn("go test -race -count=1 -mod=readonly -timeout=3m ./...", tests)

    def test_each_test_of_each_go_module_runs_in_exactly_one_part_after_the_merge(self):
        runs = proof_run_runs()
        batch_runs = go_test_runs()
        with self.subTest("ST-ASR-UC02-R13-T04 the parts of the proof run together run each top-level test of each Go"
                          " module of the repository in exactly one part, and no two checks of a batch run one"):
            counted, before = 0, 0
            for module in GO_MODULES:
                for path in module_packages(module):
                    for name in sorted(package_tests(package_folder(module, path))):
                        parts = checks_running(runs, module, path, name)
                        self.assertEqual(len(parts), 1, f"{path} {name}: run by {parts}")
                        checks = checks_running(batch_runs, module, path, name)
                        self.assertLessEqual(len(checks), 1, f"{path} {name}: run by {checks}")
                        counted += 1
                        before += len(checks)
            self.assertGreater(counted, 500)
            self.assertGreater(before, 100)
            self.assertLess(before, counted)
            self.assertEqual(checks_running(runs, *LIFECYCLE), ["runtime"])
        with self.subTest("ST-ASR-UC02-R13-T04 the parts run every package with -race but cmd/stego and internal/assure,"
                          " and with the servers and tools that a test must not skip for"):
            slow = {"github.com/910-software-solutions/stego/cmd/stego", *module_packages("internal/assure")}
            for part, _, paths, _, _, race in runs:
                self.assertEqual(race, not slow & set(paths), part)
            job = yaml.safe_load((ROOT / ".github/workflows/proof-run.yml").read_text())["jobs"]["tests"]
            step = next(s for s in job["steps"] if s.get("name") == "Run the Go suites of the part")
            env = {**job["env"], **step["env"]}
            for name in ("STEGO_REQUIRE_POSTGRES", "STEGO_REQUIRE_NODE", "STEGO_REQUIRE_LATHE", "STEGO_REQUIRE_PINNED_GO"):
                self.assertEqual(env[name], "1", name)
            self.assertIn("STEGO_TEST_POSTGRES_DSN", env)
            self.assertIn("postgres", job["services"])
            for package, names in [("compiler", ["TestDatabaseAccessDeclaration", "TestDatabaseAccessStartup",
                                                 "TestGeneratedDatabaseAccess"]),
                                   ("generator/outbox", ["TestGeneratedRuntimeOutbox"])]:
                path = "github.com/910-software-solutions/stego/internal/" + package
                self.assertLessEqual(set(names), package_tests(package_folder(".", path)))
        with self.subTest("ST-ASR-UC02-R13-T04 a test that two parts run, or that no part runs, is found"):
            compiler = "github.com/910-software-solutions/stego/internal/compiler"
            name = "TestDatabaseAccessStartup"
            self.assertEqual(checks_running(runs, ".", compiler, name), ["compiler"])
            doubled = runs + [("database-access", ".", [compiler], "^Test(DatabaseAccessStartup)$", None, True)]
            self.assertEqual(checks_running(doubled, ".", compiler, name), ["compiler", "database-access"])
            missing = [run for run in runs if run[0] != "compiler"]
            self.assertEqual(checks_running(missing, ".", compiler, name), [])

    def test_each_go_test_pattern_selects_a_test(self):
        with self.subTest("ST-ASR-UC02-R13-T04 each -run pattern of a part of the proof run and of a check of a batch"
                          " selects at least one top-level test of its packages, so none passes while it runs nothing"):
            for run_id, module, paths, run, *_ in proof_run_runs() + go_test_runs():
                if run is None:
                    continue
                names = {n for path in paths for n in package_tests(package_folder(module, path))}
                self.assertTrue(any(re.search(run, n) for n in names), f"{run_id}: -run {run} selects no test")

    def test_one_quick_check_of_a_batch_needs_docker(self):
        with self.subTest("ST-ASR-UC02-R13-T02 only go-test-core needs docker, which the hub wants of a run with a CPU"
                          " limit, so no long docker check comes back into a batch unseen"):
            settings = yaml.safe_load((ROOT / "sdlc.yaml").read_text())
            queue = yaml.safe_load((ROOT / ".github/queue.yml").read_text())
            limited = "hub_max_host_vcpus" in queue["work_items"]
            needs = [c["id"] for c in settings["checks"] if "docker" in c.get("needs", [])]
            self.assertEqual(needs, ["go-test-core"] if limited else [])
            # Conveyor refuses a guest image that no check needs, and a docker check with none.
            self.assertEqual("guest_image" in settings["batch"], limited)


if __name__ == "__main__":
    unittest.main()
