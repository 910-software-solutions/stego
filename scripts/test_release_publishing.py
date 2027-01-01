#!/usr/bin/env python3
"""Check that release.yml publishes STEGO's releases from main's evidence, and that qualification reads them.

The evidence, publish and qualify jobs of release.yml run here as GitHub Actions runs them: each step's
script runs with bash -e, in order, with the job's environment. GitHub stands behind a fake gh on the PATH, which
answers from fixed records: the release decision and the compiler signatures, the runs and their artifacts, the
tags and the releases. jq, unzip and coreutils are the real tools. No test reaches GitHub.
"""

import base64
import hashlib
import importlib.util
import io
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import time
import unittest
import zipfile

import yaml


ROOT = Path(__file__).resolve().parent.parent
WORKFLOWS = ROOT / ".github" / "workflows"
REPOSITORY = "910-software-solutions/stego"
DECISION_PREDICATE = "https://github.com/jsell-rh/stego/assure/release-decision/v1"
COMPILER_PREDICATE = "https://slsa.dev/provenance/v1"
ARTIFACT_RUN = 202
CHECKS_RUN = 101
ASSETS = ["stego-linux-amd64", "build.json", "SHA256SUMS", "provenance.jsonl"]
RUNTIME_MODULE = "github.com/910-software-solutions/stego/registry/runtime"
RUNTIME_VERSION = "v0.239.0"
RUNTIME_SUM = "h1:" + "A" * 43 + "="
RUNTIME_PIN = "runtime:\n  module: " + RUNTIME_MODULE + "\n  version: " + RUNTIME_VERSION + "\n  sum: " + RUNTIME_SUM + "\n"

spec = importlib.util.spec_from_file_location(
    "qualification", Path(__file__).with_name("qualify-compiler-release.py"))
qualification = importlib.util.module_from_spec(spec)
spec.loader.exec_module(qualification)

plan_spec = importlib.util.spec_from_file_location("release_plan_tests", Path(__file__).with_name("test_release_plan.py"))
release_plan_tests = importlib.util.module_from_spec(plan_spec)
plan_spec.loader.exec_module(release_plan_tests)

# The fake GitHub CLI. It reads its records from state.json beside it and appends each call to calls.jsonl, so it
# works also under the fixed environment that the Python scripts give GitHub CLI. It writes nothing to standard
# error on success, since the scripts read standard output and standard error together.
FAKE_GH = r'''#!PYTHON
import hashlib, json, sys
from pathlib import Path

here = Path(__file__).resolve().parent
state = json.loads((here / "state.json").read_text())
args = sys.argv[1:]
with (here / "calls.jsonl").open("a") as log:
    log.write(json.dumps(args) + "\n")


def save():
    (here / "state.json").write_text(json.dumps(state))


def fail(message):
    sys.stderr.write(message + "\n")
    sys.exit(1)


def value(name):
    return args[args.index(name) + 1] if name in args else None


def options(start, takes_value):
    found, positional, index = {}, [], start
    while index < len(args):
        if args[index] in takes_value:
            found.setdefault(args[index], []).append(args[index + 1])
            index += 2
        else:
            if args[index].startswith("-"):
                found.setdefault(args[index], []).append(None)
            else:
                positional.append(args[index])
            index += 1
    return found, positional


def sha256(data):
    return hashlib.sha256(data).hexdigest()


if args[:2] == ["attestation", "verify"]:
    path = Path(args[2])
    predicate = value("--predicate-type")
    workflow = state["signers"].get(predicate)
    if workflow is None:
        fail("no attestation of predicate type " + str(predicate))
    commit = state["commit"]
    wanted = {"--hostname": "github.com", "--repo": "910-software-solutions/stego", "--signer-digest": commit,
              "--source-digest": commit, "--source-ref": "refs/heads/main",
              "--cert-identity": "https://github.com/910-software-solutions/stego/" + workflow + "@refs/heads/main",
              "--cert-oidc-issuer": "https://token.actions.githubusercontent.com",
              "--digest-alg": "sha256", "--format": "json"}
    for name, expected in wanted.items():
        if value(name) != expected:
            fail("the signer policy does not hold " + name + " " + expected)
    if "--deny-self-hosted-runners" not in args:
        fail("the signer policy allows self-hosted runners")
    bundle = value("--bundle")
    if bundle is not None and sha256(Path(bundle).read_bytes()) != state["bundle"]:
        fail("the bundle does not verify")
    if state.get("watch") is not None:
        # A test that watches a folder learns whether it existed when each signature was checked.
        with (here / "watch.jsonl").open("a") as watch:
            watch.write(json.dumps({"subject": path.name, "bundle": bundle is not None,
                                    "exists": Path(state["watch"]).exists()}) + "\n")
    key = predicate + " " + sha256(path.read_bytes())
    # The release bundle may say what the attestation store does not, when a test gives it its own results.
    results = state.get("bundle_attestations", {}).get(key) if bundle is not None else None
    if results is None:
        results = state["attestations"].get(key)
    if not results:
        fail("no attestation verifies")
    print(json.dumps(results))
elif args[:1] == ["api"]:
    found, positional = options(1, {"--hostname", "--method", "-H", "-f", "-F"})
    path = positional[0]
    if path == "graphql":
        fields = dict(item.split("=", 1) for item in found.get("-f", []) if not item.startswith("query="))
        release = state["latest"].get(fields.get("tag"))
        print(json.dumps({"data": {"repository": {"release": None if release is None
                                                  else {"isLatest": release}}}}))
        sys.exit(0)
    if found.get("--method") == ["POST"]:
        # Only a new tag ref can be created; GitHub refuses a ref that exists (HTTP 422).
        fields = dict(item.split("=", 1) for item in found.get("-f", []))
        if path != "repos/910-software-solutions/stego/git/refs" or not fields.get("ref", "").startswith("refs/tags/"):
            fail("the fake gh does not create " + path)
        key = "repos/910-software-solutions/stego/git/matching-refs/tags/" + fields["ref"][len("refs/tags/"):]
        if any(ref["ref"] == fields["ref"] for ref in state["api"].get(key) or []):
            fail("gh: Reference already exists (HTTP 422)")
        record = {"ref": fields["ref"], "object": {"type": "commit", "sha": fields["sha"]}}
        state["api"].setdefault(key, []).append(record)
        save()
        print(json.dumps(record))
        sys.exit(0)
    answer = state["api"].get(path)
    if isinstance(answer, dict) and "sequence" in answer:
        sequence = answer["sequence"]
        answer = sequence[0]
        if len(sequence) > 1:
            sequence.pop(0)
            save()
    if answer is None:
        fail("gh: Not Found (HTTP 404)")
    if isinstance(answer, dict) and "file" in answer:
        sys.stdout.buffer.write((here / answer["file"]).read_bytes())
    else:
        print(json.dumps(answer))
elif args[:2] == ["release", "create"]:
    files_flags = [arg for arg in args if arg.startswith("--latest")]
    found, files = options(2, {"--repo", "--target", "--title", "--notes-file", "--notes"})
    files = [name for name in files if not name.startswith("--latest")]
    tag, files = files[0], files[1:]
    target = found["--target"][0]
    assets = []
    for number, name in enumerate(files, 301):
        data = Path(name).read_bytes()
        if state["upload_changes"] and number == 301:
            data += b"changed in upload"
        (here / ("asset-" + str(number))).write_bytes(data)
        state["api"]["repos/910-software-solutions/stego/releases/assets/" + str(number)] = {"file": "asset-" + str(number)}
        assets.append({"id": number, "name": Path(name).name, "size": len(data),
                       "digest": "sha256:" + sha256(data), "state": "uploaded"})
    url = "https://github.com/910-software-solutions/stego/releases/tag/" + tag
    record = {"id": 900, "tag_name": tag, "target_commitish": target, "draft": False,
              "prerelease": False, "immutable": state["immutable"], "html_url": url,
              "name": found["--title"][0], "assets": assets,
              "body": Path(found["--notes-file"][0]).read_text()}
    state["api"]["repos/910-software-solutions/stego/releases/tags/" + tag] = record
    state["api"]["repos/910-software-solutions/stego/releases?per_page=100"].append(record)
    state["api"]["repos/910-software-solutions/stego/git/matching-refs/tags/" + tag] = [
        {"ref": "refs/tags/" + tag, "object": {"type": "commit", "sha": target}}]
    state["latest"][tag] = ("--latest=false" not in files_flags and "--latest=false" not in sys.argv) or state["latest_anyway"]
    save()
    print(url)
else:
    fail("the fake gh does not know " + " ".join(args))
'''


def sha256(data):
    return hashlib.sha256(data).hexdigest()


def workflow(name):
    data = yaml.safe_load((WORKFLOWS / name).read_text())
    # YAML 1.1 reads the key on as true.
    if True in data:
        data["on"] = data.pop(True)
    return data


def archive(files):
    stream = io.BytesIO()
    with zipfile.ZipFile(stream, "w") as bundle:
        for name, data in files.items():
            bundle.writestr(zipfile.ZipInfo(name, (2026, 11, 1, 0, 0, 0)), data)
    return stream.getvalue()


class World:
    """GitHub as the fake gh sees it: a commit whose release gate passed and whose signed artifact run succeeded."""

    def __init__(self, root, commit="c0ffee" + "1" * 34):
        self.root = root
        self.commit = commit
        self.tag = "compiler-" + commit
        self.bin = root / "bin"
        self.bin.mkdir()
        self.gh = self.bin / "gh"
        self.gh.write_text(FAKE_GH.replace("PYTHON", sys.executable, 1))
        self.gh.chmod(0o755)
        self.binary = b"fixture compiler; do not execute\n"
        record = {"format": 1, "source_revision": commit,
                  "artifact": {"name": "stego-linux-amd64", "sha256": sha256(self.binary),
                               "size": len(self.binary)},
                  "version": {"version": "v0.1.0", "build": {"goos": "linux", "goarch": "amd64", "revision": commit,
                                        "vcs": "git", "source_state": "clean"}}}
        self.record = record
        self.build = json.dumps(record).encode()
        self.sums = "".join(sha256(data) + "  " + name + "\n" for name, data in
                            [("stego-linux-amd64", self.binary), ("build.json", self.build)]).encode()
        self.bundle = b'{"mediaType": "application/vnd.dev.sigstore.bundle.v0.3+json"}\n'
        self.archives = {
            "compiler-linux-amd64": {"stego-linux-amd64": self.binary, "build.json": self.build,
                                     "SHA256SUMS": self.sums},
            "compiler-attestation": {"attestation.json": self.bundle}}
        self.state = {
            "commit": commit, "bundle": sha256(self.bundle), "immutable": True, "latest": {},
            "latest_anyway": False, "upload_changes": False,
            "signers": {DECISION_PREDICATE: ".github/workflows/proof-run.yml",
                        COMPILER_PREDICATE: ".github/workflows/compiler-artifact.yml"},
            "attestations": {}, "api": {}}
        self.decide(passed=True)
        for name, data in [("stego-linux-amd64", self.binary), ("build.json", self.build)]:
            self.state["attestations"][COMPILER_PREDICATE + " " + sha256(data)] = [self.signature(ARTIFACT_RUN)]
        api = self.state["api"]
        prefix = "repos/" + REPOSITORY + "/"
        api[prefix + "actions/runs?head_sha=" + commit + "&per_page=100"] = self.runs(
            self.run(CHECKS_RUN, ".github/workflows/checks.yml"),
            self.run(ARTIFACT_RUN, ".github/workflows/compiler-artifact.yml"))
        api[prefix + "actions/runs/" + str(CHECKS_RUN) + "/jobs?per_page=100"] = self.jobs(
            qualification.CHECKS_JOB_NAMES)
        api[prefix + "actions/runs/" + str(ARTIFACT_RUN) + "/jobs?per_page=100"] = self.jobs(
            qualification.ARTIFACT_JOB_NAMES)
        self.store_artifacts()
        api[prefix + "git/matching-refs/tags/" + self.tag] = []
        api[prefix + "releases?per_page=100"] = []
        # The common registry at the commit: three archetypes that pin one runtime version with no tag yet.
        self.runtime_tag = "registry/runtime/" + RUNTIME_VERSION
        self.pin_archetypes({name: RUNTIME_PIN for name in ["browser-service", "rest-crud", "rpc-service"]})
        api[prefix + "git/matching-refs/tags/" + self.runtime_tag] = []
        self.save()

    def name_version(self, version):
        """Sign a build record that says the program reports this version, or none."""
        self.record["version"].pop("version")
        if version is not None:
            self.record["version"]["version"] = version
        self.build = json.dumps(self.record).encode()
        self.sums = "".join(sha256(data) + "  " + name + "\n" for name, data in
                            [("stego-linux-amd64", self.binary), ("build.json", self.build)]).encode()
        self.archives["compiler-linux-amd64"].update({"build.json": self.build, "SHA256SUMS": self.sums})
        self.state["attestations"][COMPILER_PREDICATE + " " + sha256(self.build)] = [self.signature(ARTIFACT_RUN)]
        self.store_artifacts()
        self.save()

    def pin_archetypes(self, pins):
        """Keep the archetype folders at the commit, each with its archetype.yaml text, as the contents API gives them."""
        prefix = "repos/" + REPOSITORY + "/contents/registry/archetypes"
        api = self.state["api"]
        for key in [key for key in api if key.startswith(prefix)]:
            del api[key]
        api[prefix + "?ref=" + self.commit] = [{"name": name, "type": "dir"} for name in pins] + [
            {"name": "README.md", "type": "file"}]
        for name, pin in pins.items():
            text = "kind: archetype\nname: " + name + "\nversion: 1.0.0\n# The runtime library.\n" + pin + "\ncomponents:\n  - rest-api\n"
            api[prefix + "/" + name + "/archetype.yaml?ref=" + self.commit] = {
                "encoding": "base64", "content": base64.encodebytes(text.encode()).decode()}

    def runtime_refs(self):
        return self.state["api"]["repos/" + REPOSITORY + "/git/matching-refs/tags/" + self.runtime_tag]

    def store_artifacts(self, change=None):
        artifacts = []
        for number, kind in [(9001, "compiler-linux-amd64"), (9002, "compiler-attestation")]:
            data = archive(self.archives[kind])
            (self.bin / (kind + ".zip")).write_bytes(data)
            self.state["api"]["repos/" + REPOSITORY + "/actions/artifacts/" + str(number) + "/zip"] = {
                "file": kind + ".zip"}
            artifacts.append({"id": number, "name": kind + "-" + self.commit, "size_in_bytes": len(data),
                              "digest": "sha256:" + sha256(data), "expired": False})
        artifacts.append({"id": 9003, "name": "compiler-provenance-" + self.commit, "size_in_bytes": 4096,
                          "digest": "sha256:" + "5" * 64, "expired": False})
        if change:
            change(artifacts)
        self.state["api"]["repos/" + REPOSITORY + "/actions/runs/" + str(ARTIFACT_RUN)
                          + "/artifacts?per_page=100"] = {"total_count": len(artifacts), "artifacts": artifacts}

    def run(self, identity, path, **change):
        record = {"id": identity, "run_attempt": 1, "path": path, "event": "push", "head_branch": "main",
                  "head_sha": self.commit, "status": "completed", "conclusion": "success",
                  "updated_at": "2026-11-01T12:00:00Z"}
        record.update(change)
        return record

    @staticmethod
    def runs(*runs):
        return {"total_count": len(runs), "workflow_runs": list(runs)}

    @staticmethod
    def jobs(names):
        return {"total_count": len(names), "jobs": [{"name": name, "conclusion": "success"} for name in names]}

    def certificate(self, workflow, run):
        return {"subjectAlternativeName": "https://github.com/" + REPOSITORY + "/" + workflow + "@refs/heads/main",
                "issuer": "https://token.actions.githubusercontent.com",
                "sourceRepositoryDigest": self.commit, "sourceRepositoryRef": "refs/heads/main",
                "runInvocationURI": "https://github.com/" + REPOSITORY + "/actions/runs/" + str(run) + "/attempts/1"}

    def signature(self, run):
        return {"verificationResult": {
            "signature": {"certificate": self.certificate(".github/workflows/compiler-artifact.yml", run)},
            "statement": {"predicateType": COMPILER_PREDICATE}}}

    def decide(self, **predicate):
        """Keep the one release decision attested at the commit; with no fields, keep none."""
        key = DECISION_PREDICATE + " " + sha256(self.commit.encode())
        if not predicate:
            self.state["attestations"].pop(key, None)
            return
        document = {"commit": self.commit, "kind": "release", "passed": True, "reasons": [], "codeFaults": []}
        document.update(predicate)
        self.state["attestations"][key] = [{"verificationResult": {
            "signature": {"certificate": self.certificate(".github/workflows/proof-run.yml", 7000)},
            "statement": {"predicateType": DECISION_PREDICATE, "predicate": document}}}]

    def save(self):
        (self.bin / "state.json").write_text(json.dumps(self.state))

    def load(self):
        self.state = json.loads((self.bin / "state.json").read_text())
        return self.state

    def calls(self):
        log = self.bin / "calls.jsonl"
        return [json.loads(line) for line in log.read_text().splitlines()] if log.exists() else []

    def clear_calls(self):
        (self.bin / "calls.jsonl").unlink(missing_ok=True)


class Run:
    """The result of one job: its exit status, its log, its job outputs, and the outputs of each step."""

    def __init__(self, status, log, outputs, steps):
        self.status, self.log, self.outputs, self.steps = status, log, outputs, steps


CONTEXT = {"github.actor": "910conveyor[bot]", "github.sha": "", "vars.RELEASE_REQUIRE_SIGNED_PASS": "",
           "vars.STEGO_RELEASE_APP_ID": "", "runner.temp": ""}


def resolve(text, needs, steps, context=None):
    """Resolve the expressions a job of the test may use: the token, the outputs of steps and needs, and a few
    github, vars and runner values (CONTEXT, with the job's own values)."""
    values = dict(CONTEXT, **(context or {}))

    def one(match):
        expression = match.group(1).strip()
        if expression == "github.token":
            return "fixture-token"
        if expression in values:
            return values[expression]
        found = re.fullmatch(r"steps\.([\w-]+)\.outputs\.([\w-]+) \|\| github\.token", expression)
        if found is not None:
            return steps.get(found.group(1), {}).get(found.group(2), "") or "fixture-token"
        found = re.fullmatch(r"(steps|needs)\.([\w-]+)\.outputs\.([\w-]+)", expression)
        if found is None:
            raise AssertionError("the test does not resolve ${{ " + expression + " }}")
        source = steps if found.group(1) == "steps" else needs
        return source.get(found.group(2), {}).get(found.group(3), "")
    return re.sub(r"\$\{\{(.*?)\}\}", one, str(text))


def run_job(world, name, folder, needs=None, override=None, file="proof-run.yml", context=None, before=None):
    """Run each step of the job with bash -e, as GitHub Actions does with no shell named, until one fails. A step
    that uses an action is skipped; before(temp) may stand in for what such steps leave in the runner's folder."""
    job = workflow(file)["jobs"][name]
    temp = Path(tempfile.mkdtemp(prefix=name + "-", dir=world.root))
    context = dict(context or {}, **{"github.sha": world.commit, "runner.temp": str(temp)})
    if before is not None:
        before(temp)
    summary = temp / "summary"
    summary.write_text("")
    environment = {"PATH": str(world.bin) + os.pathsep + os.environ.get("PATH", "/usr/bin:/bin"),
                   "HOME": str(world.root), "LANG": "C.UTF-8", "COMMIT": world.commit,
                   "RUNNER_TEMP": str(temp), "GITHUB_WORKSPACE": str(folder),
                   "GITHUB_STEP_SUMMARY": str(summary)}
    for key, text in workflow(file).get("env", {}).items():
        if key in ("COMMIT", "LATHE_REF"):
            continue  # the commit of the world, as the environment above holds it
        environment[key] = resolve(text, needs or {}, {}, context)
    for key, text in job.get("env", {}).items():
        environment[key] = resolve(text, needs or {}, {}, context)
    steps, log, status = {}, [], 0
    for index, step in enumerate(job["steps"]):
        if "uses" in step:
            continue
        output = temp / ("output-" + str(index))
        output.write_text("")
        env = dict(environment, GITHUB_OUTPUT=str(output))
        for key, text in step.get("env", {}).items():
            env[key] = resolve(text, needs or {}, steps, context)
        env.update(override or {})
        script = temp / ("step-" + str(index) + ".sh")
        script.write_text(step["run"])
        done = subprocess.run([shutil.which("bash"), "-e", str(script)], cwd=folder, env=env, stdin=subprocess.DEVNULL,
                              stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=120)
        log.append(done.stdout.decode())
        if "id" in step:
            steps[step["id"]] = dict(line.split("=", 1) for line in output.read_text().splitlines() if line)
        if done.returncode != 0:
            status = done.returncode
            break
    outputs = {key: resolve(text, needs or {}, steps, context) for key, text in job.get("outputs", {}).items()}
    return Run(status, "".join(log), outputs, steps)


RELEASE = "release.yml"
VERSION = "v0.1.0"
PROOF_RUN = 7000


def plan_files(world, folder, releases=("compiler", "runtime")):
    """The plan job's artifact, as scripts/release-plan.py writes it, for the releases named."""
    folder.mkdir(parents=True, exist_ok=True)
    entries = []
    if "compiler" in releases:
        (folder / "compiler.md").write_text("## STEGO " + VERSION + "\n\n### Features\n\n- feat: a change — work item w\n")
        entries.append({"artifact": "compiler", "tag": VERSION, "version": VERSION, "previous": None, "bump": "minor",
                        "reason": "The first release of the compiler: " + VERSION + ".", "latest": True,
                        "notes": "compiler.md"})
    if "runtime" in releases:
        (folder / "runtime.md").write_text("## Runtime library " + RUNTIME_VERSION + "\n")
        entries.append({"artifact": "runtime", "tag": "registry/runtime/" + RUNTIME_VERSION, "version": RUNTIME_VERSION,
                        "previous": "registry/runtime/v0.238.0", "bump": "minor", "reason": "pinned", "latest": False,
                        "notes": "runtime.md"})
    (folder / "plan.json").write_text(json.dumps({"commit": world.commit, "evidence": [], "releases": entries}))


@unittest.skipUnless(shutil.which("jq") and shutil.which("unzip"), "the jobs need jq and unzip, as the runner has")
class ReleasePublishing(unittest.TestCase):
    """release.yml's evidence, publish and qualify jobs, run as GitHub Actions runs them, against the fake gh."""

    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.world = self.new_world("world")
        # The publish job checks out nothing: it runs in an empty working folder.
        self.empty = self.root / "workspace"
        self.empty.mkdir()

    def new_world(self, name):
        folder = self.root / name
        folder.mkdir()
        world = World(folder)
        prefix = "repos/" + REPOSITORY + "/"
        runs = world.state["api"][prefix + "actions/runs?head_sha=" + world.commit + "&per_page=100"]
        runs["workflow_runs"].append(world.run(PROOF_RUN, ".github/workflows/proof-run.yml"))
        # World holds the checks run 101 and the signed artifact run 202 already.
        runs["total_count"] = len(runs["workflow_runs"])
        world.state["api"][prefix + "actions/runs/" + str(PROOF_RUN) + "/jobs?per_page=100"] = {
            "total_count": 3, "jobs": [{"name": "suites", "conclusion": "success"},
                                       {"name": "gate release", "conclusion": "success"},
                                       {"name": "publish release", "conclusion": "skipped"}]}
        world.state["api"][prefix + "commits/" + world.commit + "/statuses?per_page=100"] = []
        world.state["api"][prefix + "git/matching-refs/tags/" + VERSION] = []
        world.save()
        return world

    def evidence(self, actor="910conveyor[bot]", require="", **override):
        self.world.save()
        self.world.clear_calls()
        return run_job(self.world, "evidence", self.empty, file=RELEASE, override=override or None,
                       context={"github.actor": actor, "vars.RELEASE_REQUIRE_SIGNED_PASS": require})

    def publish(self, releases=("compiler", "runtime"), **override):
        self.world.save()
        self.world.clear_calls()
        needs = {"evidence": {"artifact-run": str(ARTIFACT_RUN) + " 1"}}
        return run_job(self.world, "publish", self.empty, file=RELEASE, needs=needs, override=override or None,
                       before=lambda temp: plan_files(self.world, temp / "plan", releases))

    def created(self):
        return [call for call in self.world.calls() if call[:2] == ["release", "create"]]

    def assert_nothing_published(self, run, message):
        self.assertNotEqual(run.status, 0, run.log)
        self.assertIn(message, run.log)
        self.assertEqual(self.created(), [], run.log)
        self.assertEqual(run.outputs["compiler"], "")

    def assert_published(self, run, tags=(VERSION, "registry/runtime/" + RUNTIME_VERSION)):
        self.assertEqual(run.status, 0, run.log)
        self.assertEqual([call[2] for call in self.created()], list(tags), run.log)
        for tag in tags:
            self.assertIn("Released " + tag + ": https://github.com/910-software-solutions/stego/releases/tag/" + tag,
                          run.log)

    def status(self, context="sdlc/signed-pass", login="910conveyor[bot]", state="success", at="2026-12-18T00:00:00Z",
               description="Landed on signed pass 01a284e3 (batch 1160)"):
        return {"context": context, "state": state, "description": description, "created_at": at, "id": len(at),
                "creator": {"login": login}}

    def test_publish_and_qualify_flow(self):
        with self.subTest("ST-DIS-UC11-FL-T Main's evidence publishes the commit's releases, the compiler release qualifies through the consumer path, and every refused path publishes nothing"):
            evidence = self.evidence()
            self.assertEqual(evidence.status, 0, evidence.log)
            self.assertEqual(evidence.outputs["artifact-run"], str(ARTIFACT_RUN) + " 1")
            run = self.publish()
            self.assert_published(run)
            release = self.world.load()["api"]["repos/910-software-solutions/stego/releases/tags/" + VERSION]
            self.assertEqual(sorted(asset["name"] for asset in release["assets"]), sorted(ASSETS))
            self.assertTrue(self.world.state["latest"][VERSION])
            self.assertFalse(self.world.state["latest"]["registry/runtime/" + RUNTIME_VERSION])
            self.assertEqual(run.outputs["compiler"], VERSION)
            qualified = run_job(self.world, "qualify", ROOT, file=RELEASE, needs={"publish": run.outputs})
            self.assertEqual(qualified.status, 0, qualified.log)
            record = json.loads(self.qualification_folder().joinpath("qualification.json").read_text())
            self.assertEqual(record["mode"], "verify-release")
            self.assertEqual(record["release"]["tag_name"], VERSION)
            self.assertEqual(record["release"]["signing_run"], {"id": ARTIFACT_RUN, "attempt": 1})

        with self.subTest("ST-DIS-UC11-FL-T A commit with no evidence of the hub's signed pass publishes nothing"):
            self.world = self.new_world("pushed-by-a-person")
            refused = self.evidence(actor="elsell")
            self.assertEqual(refused.status, 0, refused.log)
            self.assertEqual(refused.outputs["landed-by"], "elsell")

        with self.subTest("ST-DIS-UC11-FL-T An existing tag at another commit stops publishing and names the tag"):
            self.world = self.new_world("tagged")
            self.world.state["api"]["repos/910-software-solutions/stego/git/matching-refs/tags/" + VERSION] = [
                {"ref": "refs/tags/" + VERSION, "object": {"type": "commit", "sha": "b" * 40}}]
            self.assert_nothing_published(self.publish(), "The tag " + VERSION + " exists (commit " + "b" * 40 + ")")

        with self.subTest("ST-DIS-UC11-FL-T A re-run after a partly published run checks what exists and publishes the rest"):
            self.world = self.new_world("rerun")
            # The first run published the compiler release, then the runtime release failed.
            first = self.publish(releases=("compiler",))
            self.assert_published(first, tags=(VERSION,))
            self.world.load()
            again = self.publish()
            self.assertEqual(again.status, 0, again.log)
            self.assertIn("The tag " + VERSION + " exists at " + self.world.commit + ": a re-run checks its release",
                          again.log)
            self.assertEqual([call[2] for call in self.created()], ["registry/runtime/" + RUNTIME_VERSION])
            self.assertEqual(again.outputs["compiler"], VERSION)

        with self.subTest("ST-DIS-UC11-FL-T A mismatched asset digest stops before the release"):
            self.world = self.new_world("mismatched")
            self.world.store_artifacts(lambda artifacts: artifacts[0].update(digest="sha256:" + "0" * 64))
            self.assert_nothing_published(self.publish(), "does not match the digest that run 202 lists for it")

    def qualification_folder(self):
        folders = sorted(self.world.root.glob("qualify-*"))
        self.assertEqual(len(folders), 1)
        return folders[0] / "qualification"

    def test_only_a_gated_commit_is_published(self):
        with self.subTest("ST-DIS-UC11-R01-T01 Publishing starts only from main's evidence of the hub's signed pass: Conveyor's sdlc/signed-pass status from 910conveyor[bot], or until that is required Conveyor's landing; the proof run's suites and the signed compiler artifact"):
            # No status, pushed by Conveyor: evidence C carries the landing to the plan job.
            run = self.evidence()
            self.assertEqual(run.status, 0, run.log)
            self.assertEqual((run.outputs["landed-by"], run.outputs["signed-pass"]), ("910conveyor[bot]", ""))
            # Only 910conveyor[bot]'s newest sdlc/signed-pass status counts, and only when it is a success.
            statuses = "repos/" + REPOSITORY + "/commits/" + self.world.commit + "/statuses?per_page=100"
            for label, found, expected in [
                    ("Conveyor's success", [self.status()], "Landed on signed pass 01a284e3 (batch 1160)"),
                    ("another creator", [self.status(login="github-actions[bot]")], ""),
                    ("another context", [self.status(context="sdlc/other")], ""),
                    ("a newer failure", [self.status(), self.status(state="failure", at="2026-12-18T01:00:00Z")], ""),
                    ("a newer success", [self.status(state="failure"), self.status(at="2026-12-18T01:00:00Z",
                                                                                   description="again")], "again")]:
                self.world.state["api"][statuses] = found
                run = self.evidence(require="true")
                if expected:
                    self.assertEqual(run.status, 0, label + "\n" + run.log)
                    self.assertEqual(run.outputs["signed-pass"], expected, label)
                else:
                    self.assertNotEqual(run.status, 0, label)
                    self.assertIn("has no successful sdlc/signed-pass status from 910conveyor[bot]. Nothing is released.",
                                  run.log, label)
            # The statuses list is read, never the combined status, which hides the creator.
            self.assertFalse(any(call[-1].endswith("/status") for call in self.world.calls()))
            # The proof run's suites job must pass; a refused release gate is information only (D1).
            self.world = self.new_world("suites-failed")
            jobs = "repos/" + REPOSITORY + "/actions/runs/" + str(PROOF_RUN) + "/jobs?per_page=100"
            self.world.state["api"][jobs]["jobs"][0]["conclusion"] = "failure"
            run = self.evidence()
            self.assertNotEqual(run.status, 0)
            self.assertIn("The suites job of proof run 7000 at " + self.world.commit + " did not succeed.", run.log)
            self.world = self.new_world("gate-refused")
            self.world.state["api"][jobs]["jobs"][1]["conclusion"] = "skipped"
            run = self.evidence()
            self.assertEqual(run.status, 0, run.log)
            self.assertIn("ended skipped", run.outputs["gate"])
            # A failed checks run releases nothing: qualification needs it.
            self.world = self.new_world("checks-failed")
            runs = "repos/" + REPOSITORY + "/actions/runs?head_sha=" + self.world.commit + "&per_page=100"
            self.world.state["api"][runs]["workflow_runs"][0]["conclusion"] = "failure"
            run = self.evidence()
            self.assertNotEqual(run.status, 0)
            self.assertIn("The checks run 101 at " + self.world.commit + " ended failure.", run.log)
            # A run list that is not one complete page releases nothing.
            self.world = self.new_world("long-list")
            self.world.state["api"][runs]["total_count"] = 101
            run = self.evidence()
            self.assertNotEqual(run.status, 0)
            self.assertIn("is not one complete page", run.log)
            # A failed compiler artifact run releases nothing.
            self.world = self.new_world("artifact-failed")
            runs = "repos/" + REPOSITORY + "/actions/runs?head_sha=" + self.world.commit + "&per_page=100"
            self.world.state["api"][runs]["workflow_runs"][1]["conclusion"] = "failure"
            run = self.evidence()
            self.assertNotEqual(run.status, 0)
            self.assertIn("The compiler-artifact run 202 at " + self.world.commit + " ended failure.", run.log)

    def test_the_release_is_the_commits_own(self):
        with self.subTest("ST-DIS-UC11-R02-T01 The compiler release is vX.Y.Z at the full commit with exactly the four assets, each fetched by artifact ID and verified before upload"):
            run = self.publish()
            self.assert_published(run)
            create = self.created()[0]
            self.assertEqual(create[2], VERSION)
            self.assertEqual(create[create.index("--target") + 1], self.world.commit)
            self.assertEqual([Path(item).name for item in create[-4:]], ASSETS)
            downloads = [call[-1] for call in self.world.calls() if call[0] == "api" and call[-1].endswith("/zip")]
            self.assertEqual(downloads, ["repos/910-software-solutions/stego/actions/artifacts/9001/zip",
                                         "repos/910-software-solutions/stego/actions/artifacts/9002/zip"])
            release = self.world.load()["api"]["repos/910-software-solutions/stego/releases/tags/" + VERSION]
            published = {asset["name"]: asset["digest"] for asset in release["assets"]}
            self.assertEqual(published, {
                "stego-linux-amd64": "sha256:" + sha256(self.world.binary),
                "build.json": "sha256:" + sha256(self.world.build),
                "SHA256SUMS": "sha256:" + sha256(self.world.sums),
                "provenance.jsonl": "sha256:" + sha256(self.world.bundle)})
            verified = [call for call in self.world.calls() if call[:2] == ["attestation", "verify"]
                        and COMPILER_PREDICATE in call]
            self.assertEqual(sorted(Path(call[2]).name for call in verified), ["build.json", "stego-linux-amd64"])
            self.assertTrue(all("--bundle" in call for call in verified))
            # The notes are the plan's, with the signed run and the digests the consumer path checks.
            self.assertTrue(release["body"].startswith("## STEGO " + VERSION))
            self.assertIn(str(ARTIFACT_RUN), release["body"])
            self.assertIn(sha256(self.world.binary), release["body"])
            # A runtime release alone needs no compiler assets.
            self.world = self.new_world("runtime-only")
            run = self.publish(releases=("runtime",))
            self.assert_published(run, tags=("registry/runtime/" + RUNTIME_VERSION,))
            self.assertEqual(self.created()[0][-1].startswith("--"), False)
            self.assertFalse(any(call[-1].endswith("/zip") for call in self.world.calls()))
            # A plan about another commit, or with a release of another shape, publishes nothing.
            for label, change in [("another commit", lambda plan: plan.update(commit="b" * 40)),
                                  ("a latest runtime", lambda plan: plan["releases"][1].update(latest=True)),
                                  ("a tag of another form", lambda plan: plan["releases"][0].update(tag="compiler-x"))]:
                self.world = self.new_world(re.sub(r"\W+", "-", label))

                def changed(temp, change=change):
                    plan_files(self.world, temp / "plan")
                    plan = json.loads((temp / "plan" / "plan.json").read_text())
                    change(plan)
                    (temp / "plan" / "plan.json").write_text(json.dumps(plan))
                self.world.save()
                self.world.clear_calls()
                run = run_job(self.world, "publish", self.empty, file=RELEASE,
                              needs={"evidence": {"artifact-run": str(ARTIFACT_RUN) + " 1"}}, before=changed)
                self.assertNotEqual(run.status, 0, label)
                self.assertNotIn(["release", "create", "registry/runtime/" + RUNTIME_VERSION],
                                 [call[:3] for call in self.created()], label)

    def test_the_signed_artifact_run_is_found_and_awaited(self):
        with self.subTest("ST-DIS-UC11-R02-T02 The evidence job takes the newest compiler-artifact.yml run on main at the commit from a push or a dispatch, waits for it within a bound, and the publish job uses that run's assets"):
            artifact = ".github/workflows/compiler-artifact.yml"
            runs = "repos/" + REPOSITORY + "/actions/runs?head_sha=" + self.world.commit + "&per_page=100"
            run = self.world.run
            proof = run(PROOF_RUN, ".github/workflows/proof-run.yml")
            checks = run(CHECKS_RUN, ".github/workflows/checks.yml")
            # Decoys: an older run, and runs on another branch, from a pull request and of another workflow, with
            # higher IDs. Only the newest run on main from a push or a dispatch counts.
            self.world.state["api"][runs] = self.world.runs(
                proof, checks, run(ARTIFACT_RUN, artifact), run(150, artifact, conclusion="failure"),
                run(301, artifact, head_branch="feature", conclusion="failure"),
                run(302, artifact, event="pull_request", conclusion="failure"),
                run(303, ".github/workflows/application-build.yml", conclusion="failure"))
            evidence = self.evidence()
            self.assertEqual(evidence.status, 0, evidence.log)
            self.assertEqual(evidence.outputs["artifact-run"], str(ARTIFACT_RUN) + " 1")
            # A dispatch of main counts as a push does.
            self.world = self.new_world("dispatch")
            self.world.state["api"][runs] = self.world.runs(proof, checks, self.world.run(ARTIFACT_RUN, artifact,
                                                                                            event="workflow_dispatch"))
            self.assertEqual(self.evidence().status, 0)
            # The newest run on main failed: nothing is released, and the run is named.
            self.world = self.new_world("newest-failed")
            self.world.state["api"][runs] = self.world.runs(proof, checks, self.world.run(ARTIFACT_RUN, artifact),
                                                            self.world.run(400, artifact, conclusion="failure"))
            failed = self.evidence()
            self.assertNotEqual(failed.status, 0)
            self.assertIn("The compiler-artifact run 400 at " + self.world.commit + " ended failure.", failed.log)
            # The publish job takes the assets of exactly the run the evidence job named.
            self.world = self.new_world("named-run")
            self.assert_published(self.publish())
            self.assertIn("https://github.com/910-software-solutions/stego/actions/runs/202/attempts/1",
                          self.world.load()["api"]["repos/910-software-solutions/stego/releases/tags/" + VERSION]["body"])

    def test_immutable_and_latest(self):
        with self.subTest("ST-DIS-UC11-R03-T01 The compiler release is made latest and the runtime release never; each must be immutable; a tag at another commit stops publishing and names the tag"):
            run = self.publish()
            self.assert_published(run)
            created = self.created()
            self.assertIn("--latest=true", created[0])
            self.assertIn("--latest=false", created[1])
            for label, change, message, count in [
                    ("an existing tag", lambda world: world.state["api"].update({
                        "repos/910-software-solutions/stego/git/matching-refs/tags/" + VERSION: [
                            {"ref": "refs/tags/" + VERSION, "object": {"type": "commit", "sha": "b" * 40}}]}),
                     "The tag " + VERSION + " exists (commit " + "b" * 40 + ")", 0),
                    ("a release that is not immutable", lambda world: world.state.update(immutable=False),
                     "The release " + VERSION + " is not an immutable release at", 1),
                    ("an upload that changes an asset", lambda world: world.state.update(upload_changes=True),
                     "The release " + VERSION + " is not exactly the four verified assets at", 1)]:
                self.world = self.new_world(re.sub(r"\W+", "-", label))
                change(self.world)
                run = self.publish()
                self.assertNotEqual(run.status, 0, label)
                self.assertIn(message, run.log, label)
                self.assertEqual(len(self.created()), count, label)

    def test_every_gated_commit_on_main(self):
        with self.subTest("ST-DIS-UC11-R04-T01 Pushes to main run the release workflow one at a time, never cancelling a running one; it waits for the proof run, the checks and the signed artifact within a bound; the plan maps each work item to its pull request; a plan with nothing to release skips publishing"):
            release = workflow(RELEASE)
            self.assertEqual(release["on"], {"workflow_dispatch": None, "push": {"branches": ["main"]}})
            self.assertEqual(release["concurrency"], {"group": "release-main", "cancel-in-progress": False})
            self.assertEqual(release["permissions"], {"contents": "read"})
            jobs = release["jobs"]
            self.assertEqual(jobs["plan"]["needs"], "evidence")
            self.assertEqual(jobs["publish"]["needs"], ["evidence", "plan"])
            self.assertEqual(jobs["publish"]["if"], "${{ needs.plan.outputs.count != '0' }}")
            self.assertEqual(jobs["qualify"]["needs"], "publish")
            for job in jobs.values():
                self.assertNotIn("continue-on-error", job)
            # The runs at the commit are in progress at the first look and complete at the second: the job waits.
            runs = "repos/" + REPOSITORY + "/actions/runs?head_sha=" + self.world.commit + "&per_page=100"
            done = self.world.state["api"][runs]
            waiting = json.loads(json.dumps(done))
            for record in waiting["workflow_runs"]:
                record.update(status="in_progress", conclusion=None)
            self.world.state["api"][runs] = {"sequence": [waiting, done]}
            run = self.evidence(RUN_WAIT_SECONDS="60", RUN_POLL_SECONDS="0")
            self.assertEqual(run.status, 0, run.log)
            self.assertEqual(sum(1 for call in self.world.calls() if call[-1] == runs), 2)
            # Still in progress at the bound: the job fails and names the runs.
            self.world = self.new_world("bound")
            self.world.state["api"][runs.replace(self.world.commit, self.world.commit)] = waiting
            run = self.evidence(RUN_WAIT_SECONDS="0", RUN_POLL_SECONDS="0")
            self.assertNotEqual(run.status, 0)
            self.assertIn("did not complete within 0 seconds. Nothing is released.", run.log)

    def test_the_publish_job_runs_no_repository_code(self):
        with self.subTest("ST-DIS-UC11-R05-T01 The only job that can write releases checks out nothing, runs only shell with gh and jq, and publishes from an empty folder"):
            jobs = workflow(RELEASE)["jobs"]
            job = jobs["publish"]
            self.assertEqual(job["permissions"], {"contents": "write", "actions": "read"})
            self.assertEqual(job["environment"], "release")
            writers = [name for name, other in jobs.items()
                       if (other.get("permissions") or {}).get("contents") == "write"]
            self.assertEqual(writers, ["publish"])
            for other in workflow("proof-run.yml")["jobs"].values():
                self.assertNotEqual((other.get("permissions") or {}).get("contents"), "write")
            self.assertEqual([step.get("name") or step["uses"].split("@")[0] for step in job["steps"]], [
                "Mint the release App's token", "actions/download-artifact",
                "Fetch the four compiler assets by their artifact IDs and verify them", "Publish the planned releases"])
            for step in job["steps"]:
                if "uses" in step:
                    self.assertRegex(step["uses"], r"^actions/(create-github-app-token|download-artifact)@[0-9a-f]{40}$")
                    continue
                self.assertEqual(set(step) - {"name", "id", "env", "run"}, set(), step["name"])
                code = "\n".join(line for line in step["run"].splitlines() if not line.lstrip().startswith("#"))
                for banned in ["GITHUB_WORKSPACE", "scripts/", "python", "node", "npm", "go run", "go build",
                               "bash ", "source ", "eval ", "curl"]:
                    self.assertNotIn(banned, code, step["name"])
            # With only gh, jq, unzip and coreutils on the PATH, and an empty working folder, the job publishes.
            tools = self.root / "tools"
            tools.mkdir()
            os.symlink(self.world.gh, tools / "gh")
            for tool in ["jq", "unzip", "sha256sum", "cut", "sort", "tr", "cmp", "stat", "cat", "tee", "mkdir",
                         "rm", "sleep"]:
                os.symlink(shutil.which(tool), tools / tool)
            self.assert_published(self.publish(PATH=str(tools)))
            self.assertEqual(list(self.empty.iterdir()), [])

    def test_the_release_tags_the_pinned_runtime_version(self):
        with self.subTest("ST-DIS-UC11-R06-T01 The runtime release registry/runtime/vX.Y.Z is created at the commit for the version the archetypes pin, never latest, and a tag that exists is never moved"):
            run = self.publish(releases=("runtime",))
            self.assert_published(run, tags=("registry/runtime/" + RUNTIME_VERSION,))
            self.assertEqual(self.world.load()["api"]["repos/" + REPOSITORY + "/git/matching-refs/tags/"
                                                      + self.world.runtime_tag],
                             [{"ref": "refs/tags/" + self.world.runtime_tag,
                               "object": {"type": "commit", "sha": self.world.commit}}])
            for kind, sha in [("commit", "b" * 40), ("tag", "c" * 40)]:
                self.world = self.new_world("other-" + kind)
                other = {"ref": "refs/tags/" + self.world.runtime_tag, "object": {"type": kind, "sha": sha}}
                self.world.runtime_refs().append(other)
                run = self.publish(releases=("runtime",))
                self.assertNotEqual(run.status, 0)
                self.assertIn("The tag " + self.world.runtime_tag + " exists (" + kind + " " + sha + ")", run.log)
                self.assertEqual(self.created(), [])
                self.assertEqual(self.world.load()["api"]["repos/" + REPOSITORY + "/git/matching-refs/tags/"
                                                          + self.world.runtime_tag], [other])
            # proof-run.yml no longer tags or publishes anything.
            self.assertFalse({"publish-release", "qualify-release"} & set(workflow("proof-run.yml")["jobs"]))

    ON_MAIN = ("github.repository == '910-software-solutions/stego' && github.event_name != 'pull_request'"
               " && github.ref == 'refs/heads/main'")
    RELEASE_RUNS = "repos/" + REPOSITORY + "/actions/workflows/release.yml/runs?branch=main&per_page=100"

    def choose_version(self, repository, runs, event="push", on_main="true", **override):
        """Run the version job of compiler-artifact.yml in a checkout of the repository, with these release runs."""
        self.world.commit = repository.git("rev-parse", "HEAD").strip()
        if runs is not None:
            self.world.state["api"][self.RELEASE_RUNS] = runs
        self.world.save()
        self.world.clear_calls()
        return run_job(self.world, "version", repository.root, file="compiler-artifact.yml",
                       override=dict({"RELEASE_POLL_SECONDS": "0"}, **override),
                       context={self.ON_MAIN: on_main, "github.event_name": event, "github.run_id": "500"})

    def test_the_program_is_built_as_its_release(self):
        with self.subTest("ST-DIS-UC11-R07-T01 The version job waits until each older release run has ended and then gives the version of the commit's compiler release, or dev when it has none; at the end of its time it fails and gives no version"):
            folder = self.root / "checkout"
            folder.mkdir()
            repository = release_plan_tests.Repository(folder)
            (folder / "scripts").mkdir()
            shutil.copyfile(ROOT / "scripts" / "release-plan.py", folder / "scripts" / "release-plan.py")
            repository.commit("feat: a generator", {"internal/gen/a.go": "package gen\n"})
            repository.tag("v0.6.0")
            repository.commit("fix: a bug", {"internal/gen/a.go": "package gen // b\n"})
            commit = repository.git("rev-parse", "HEAD").strip()

            def release(identity, status, sha="d" * 40, conclusion=None):
                return {"id": identity, "head_sha": sha, "status": status, "conclusion": conclusion}
            own = release(501, "pending", sha=commit)
            # The own release run is not in the list yet; then an older run is in progress; then it has failed. A
            # failed or cancelled run has ended, a newer run is no reason to wait, and neither is the own run.
            looks = [self.world.runs(release(400, "completed", conclusion="success")),
                     self.world.runs(own, release(450, "in_progress"), release(440, "completed", conclusion="cancelled")),
                     self.world.runs(own, release(600, "queued"), release(450, "completed", conclusion="failure"),
                                     release(440, "completed", conclusion="cancelled"))]
            run = self.choose_version(repository, {"sequence": looks}, RELEASE_WAIT_SECONDS="60")
            self.assertEqual((run.status, run.outputs), (0, {"version": "v0.6.1"}), run.log)
            self.assertIn("the release run of this commit is not in the list yet", run.log)
            self.assertIn("release run 450 is in_progress", run.log)
            self.assertEqual(sum(1 for call in self.world.calls() if call[-1] == self.RELEASE_RUNS), 3)
            # A dispatch of main starts no release run of its own, so it does not wait for one.
            run = self.choose_version(repository, self.world.runs(release(400, "completed")), event="workflow_dispatch")
            self.assertEqual((run.status, run.outputs), (0, {"version": "v0.6.1"}), run.log)
            # At the end of the time the job fails with what to do, for an open older run and for a list that it can't
            # read or that is no list. It gives no version, so nothing is built.
            for runs, message in [(self.world.runs(own, release(450, "waiting")), "release run 450 is waiting"),
                                  (self.world.runs(), "the release run of this commit is not in the list yet"),
                                  ({"message": "a fault"}, "the list of release runs is not valid"),
                                  (False, "the list of release runs can't be read")]:
                with self.subTest(message=message):
                    if runs is False:
                        self.world.state["api"].pop(self.RELEASE_RUNS)
                    run = self.choose_version(repository, runs or None, RELEASE_WAIT_SECONDS="0")
                    self.assertNotEqual(run.status, 0)
                    self.assertEqual(run.outputs, {"version": ""})
                    self.assertIn("::error::No version is chosen for " + commit, run.log)
                    self.assertIn(message, run.log)
                    self.assertIn("If main has moved on, do nothing", run.log)
            # A commit with no change of the compiler has no compiler release, as one that only releases the runtime:
            # the program is dev. So is the program of a pull request or another branch, which asks GitHub nothing.
            repository.tag("v0.6.1")
            repository.commit("feat(runtime): a package", {"registry/runtime/a.go": "package a\n"})
            own = release(501, "pending", sha=repository.git("rev-parse", "HEAD").strip())
            run = self.choose_version(repository, self.world.runs(own))
            self.assertEqual((run.status, run.outputs), (0, {"version": "dev"}), run.log)
            run = self.choose_version(repository, self.world.runs(own), event="pull_request", on_main="false")
            self.assertEqual((run.status, run.outputs), (0, {"version": "dev"}), run.log)
            self.assertEqual(self.world.calls(), [])
            # The job can only read. The checkout comes after the wait, with the tags. The build and the signing job get
            # the version in an environment variable, never as text of a script.
            jobs = workflow("compiler-artifact.yml")["jobs"]
            job = jobs["version"]
            self.assertEqual(job["permissions"], {"contents": "read", "actions": "read"})
            self.assertEqual(job["env"]["ON_MAIN"], "${{ " + self.ON_MAIN + " }}")
            self.assertEqual([step.get("name") or step["uses"].split("@")[0] for step in job["steps"]], [
                "Wait until each older release run has ended", "actions/checkout", "Choose the version"])
            self.assertEqual(job["steps"][1]["with"], {"fetch-depth": 0, "persist-credentials": False})
            self.assertEqual(jobs["linux-amd64"]["needs"], "version")
            build = next(step for step in jobs["linux-amd64"]["steps"] if step.get("id") == "build")
            self.assertEqual(build["env"], {"VERSION": "${{ needs.version.outputs.version }}"})
            self.assertIn('--version "$VERSION"', build["run"])
            for other in jobs.values():
                for step in other["steps"]:
                    self.assertNotIn("${{", step.get("run", ""))

    def test_a_program_that_names_another_version_is_not_published(self):
        with self.subTest("ST-DIS-UC11-R07-T02 The publish job refuses a program whose signed build record names another version than the planned tag, before it creates anything, and a runtime release alone asks for no version"):
            for label, version in [("dev", "dev"), ("another version", "v0.1.1"), ("no version", None)]:
                with self.subTest(label):
                    self.world = self.new_world(re.sub(r"\W+", "-", label))
                    self.world.name_version(version)
                    self.assert_nothing_published(self.publish(), "reports the version " + json.dumps(version)
                                                  + ", and the plan releases " + VERSION)
            self.assert_published(self.publish(releases=("runtime",)), tags=("registry/runtime/" + RUNTIME_VERSION,))

    def test_the_plan_maps_work_items_to_pull_requests(self):
        with self.subTest("ST-DIS-UC11-R04-T01 Pushes to main run the release workflow one at a time, never cancelling a running one; it waits for the proof run, the checks and the signed artifact within a bound; the plan maps each work item to its pull request; a plan with nothing to release skips publishing"):
            step = next(step for step in workflow(RELEASE)["jobs"]["plan"]["steps"]
                        if step.get("name") == "Map each work item to its pull request")
            item, other = "01a28733-8db3-7de5-9f34-8069fdfe5507", "01a2822d-42da-7ff9-bb57-4729bedd2462"
            pulls = "repos/" + REPOSITORY + "/pulls?state=all&per_page=100&sort=created&direction=desc"
            # Newest first: the work item's newest pull request wins; a branch of another form is left out.
            self.world.state["api"][pulls] = [
                {"number": 140, "head": {"ref": "wi/" + item}}, {"number": 130, "head": {"ref": "wi/" + other}},
                {"number": 120, "head": {"ref": "wi/" + item}}, {"number": 110, "head": {"ref": "feature/x"}},
                {"number": 100, "head": {"ref": "wi/not-an-id"}}]
            self.world.save()
            temp = Path(tempfile.mkdtemp(dir=self.root))
            done = subprocess.run(["bash", "-e", "-c", step["run"]], cwd=self.empty, capture_output=True, timeout=60,
                                  env={"PATH": str(self.world.bin) + os.pathsep + os.environ["PATH"],
                                       "RUNNER_TEMP": str(temp), "REPOSITORY": REPOSITORY, "GH_TOKEN": "x"})
            self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
            self.assertEqual(json.loads((temp / "prs.json").read_text()), {item: 140, other: 130})
            plan = next(step for step in workflow(RELEASE)["jobs"]["plan"]["steps"] if step.get("id") == "plan")
            self.assertIn('--prs "$RUNNER_TEMP/prs.json"', plan["run"])
            self.assertEqual(workflow(RELEASE)["jobs"]["plan"]["permissions"],
                             {"contents": "read", "pull-requests": "read"})

    def test_the_publish_job_hears_the_plan(self):
        with self.subTest("ST-DIS-PO06-T The publish job hears the evidence and plan jobs of the same run, and publishes only what the plan names"):
            jobs = workflow(RELEASE)["jobs"]
            self.assertEqual(jobs["publish"]["needs"], ["evidence", "plan"])
            self.assert_published(self.publish(releases=("compiler",)), tags=(VERSION,))

    def test_the_qualify_job_hears_the_published_release(self):
        with self.subTest("ST-DIS-PO05-T The qualify job hears the published compiler release in the same run and qualifies it through the consumer path"):
            job = workflow(RELEASE)["jobs"]["qualify"]
            self.assertEqual(job["needs"], "publish")
            self.assertEqual(job["if"], "${{ needs.publish.outputs.compiler != '' }}")
            self.assertEqual(job["permissions"], {"contents": "read", "actions": "read", "attestations": "read"})
            self.assertEqual(job["steps"][0]["with"], {"ref": "${{ env.COMMIT }}", "persist-credentials": False})
            qualify = job["steps"][-1]
            self.assertIn("--tag \"$RELEASE\" --revision \"$COMMIT\"", qualify["run"])
            self.assertIn("--verify-release", qualify["run"])
            published = self.publish()
            self.assert_published(published)
            run = run_job(self.world, "qualify", ROOT, file=RELEASE, needs={"publish": published.outputs})
            self.assertEqual(run.status, 0, run.log)
            record = json.loads(self.qualification_folder().joinpath("qualification.json").read_text())
            self.assertEqual(record["release"]["tag_name"], VERSION)
            self.assertEqual(record["release"]["reported_version"], VERSION)
            self.assertIs(record["downloaded_compiler_executed"], False)
            # A release whose tag points elsewhere fails qualification and writes no record.
            self.world = self.new_world("moved")
            published = self.publish()
            self.world.load()
            self.world.state["api"]["repos/" + REPOSITORY + "/git/matching-refs/tags/" + VERSION][0]["object"]["sha"] = "b" * 40
            self.world.save()
            run = run_job(self.world, "qualify", ROOT, file=RELEASE, needs={"publish": published.outputs})
            self.assertNotEqual(run.status, 0)
            self.assertIn("The compiler tag does not point at the source commit", run.log)
            self.assertFalse(self.qualification_folder().exists())


class QualificationReadsTheVersion(unittest.TestCase):
    def test_qualification_compares_the_signed_version_with_the_tag(self):
        with self.subTest("ST-DIS-UC11-R07-T03 Qualification requires that the signed build record names the release that the tag names; only a release up to v0.6.0, built before that, may say dev"):
            def named(version, tag):
                record = {"version": {"version": version, "build": {}}}
                return qualification.require_named_release(json.dumps(record).encode(), tag)
            for version, tag in [("v0.7.0", "v0.7.0"), ("v1.0.0", "v1.0.0"), ("v0.6.0", "v0.6.0"), ("dev", "v0.6.0"),
                                 ("dev", "v0.1.0"), ("dev", "compiler-" + "a" * 40)]:
                self.assertEqual(named(version, tag), version)
            for version, tag in [("dev", "v0.6.1"), ("dev", "v0.10.0"), ("dev", "v1.0.0"), ("v0.7.1", "v0.7.0"),
                                 ("v0.5.0", "v0.6.0"), (None, "v0.6.0"), (None, "v0.7.0"), ("v0.7.0 ", "v0.7.0")]:
                with self.assertRaisesRegex(qualification.CheckError, "the release is " + re.escape(tag)):
                    named(version, tag)
            for record in [b"{}", b"[]", b'{"version": "v0.7.0"}']:
                with self.assertRaisesRegex(qualification.CheckError, "reports the version null"):
                    qualification.require_named_release(record, "v0.7.0")


@unittest.skipUnless(sys.platform == "linux", "qualification runs GitHub CLI as a Linux process")
class QualificationReadsTheReleaseDecision(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)

    def qualify(self, world, name):
        world.save()
        output = world.root / name
        done = subprocess.run([sys.executable, "-B", str(ROOT / "scripts" / "qualify-compiler-release.py"),
                               "--revision", world.commit, "--output", str(output), "--gh", str(world.gh)],
                              cwd=world.root, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=120,
                              env={"PATH": "/usr/bin:/bin", "HOME": str(world.root)})
        return done.returncode, done.stdout.decode(), output

    def test_qualification_records_the_release_decision(self):
        with self.subTest("ST-DIS-UC08-R04-T01 Qualification records the release decision attested at exactly the commit by proof-run.yml at main, passed, refused or none, and does not require it (D1)"):
            world = World(self.root)
            status, log, output = self.qualify(world, "passed")
            self.assertEqual(status, 0, log)
            record = json.loads((output / "qualification.json").read_text())
            self.assertEqual(record["release_decision"], {
                "predicate_type": DECISION_PREDICATE,
                "signer": "https://github.com/910-software-solutions/stego/.github/workflows/proof-run.yml@refs/heads/main",
                "commit": world.commit, "kind": "release", "passed": True})
            decision = [call for call in world.calls() if DECISION_PREDICATE in call]
            self.assertEqual(len(decision), 1)
            self.assertEqual(decision[0][decision[0].index("--source-digest") + 1], world.commit)
            for label, change, passed in [
                    ("no decision", lambda world: world.decide(), None),
                    ("a refused decision", lambda world: world.decide(passed=False), False),
                    ("a decision about another commit", lambda world: world.decide(commit="b" * 40), False),
                    ("another signer", lambda world: world.state["signers"].update(
                        {DECISION_PREDICATE: ".github/workflows/gate.yml"}), None)]:
                change(world)
                status, log, output = self.qualify(world, re.sub(r"\W+", "-", label))
                self.assertEqual(status, 0, label + "\n" + log)
                self.assertIs(json.loads((output / "qualification.json").read_text())["release_decision"]["passed"],
                              passed, label)
                world.state["signers"][DECISION_PREDICATE] = ".github/workflows/proof-run.yml"
                world.decide(passed=True)


class VulnerabilityScanModules(unittest.TestCase):
    # No design record owns STEGO's own dependency scan yet (question ST-ASR-Q01), so this test names no record.
    def test_the_weekly_scan_covers_every_go_module_of_the_repository(self):
        scan = workflow("vulnerability-scan.yml")
        self.assertEqual(set(scan["on"]), {"workflow_dispatch", "schedule"})
        self.assertEqual(scan["jobs"]["scan"]["if"], "github.ref == 'refs/heads/main'")
        script = [step["run"] for step in scan["jobs"]["scan"]["steps"] if step.get("name") == "Scan every module"][0]
        listing = re.search(r"\$\((git ls-files [^)]*)\)", script).group(1)
        listed = subprocess.run(["bash", "-c", listing], cwd=ROOT, check=True, capture_output=True, text=True).stdout.split()
        tracked = subprocess.run(["git", "ls-files", "-z"], cwd=ROOT, check=True, capture_output=True).stdout.decode().split("\0")
        modules = sorted({str(Path(path).parent) for path in tracked
                          if Path(path).name == "go.mod" and "testdata" not in Path(path).parts})
        self.assertEqual(listed, modules)
        self.assertIn("registry/runtime", modules)
        pins = {name: re.findall(r"govulncheck@(v[0-9.]+)|GOVULNCHECK_VERSION: (v[0-9.]+)", (WORKFLOWS / name).read_text())
                for name in ["checks.yml", "runtime-library.yml", "vulnerability-scan.yml"]}
        versions = {version for found in pins.values() for pair in found for version in pair if version}
        self.assertEqual(len(versions), 1, pins)


# The vulnerability scan of release.yml's plan job, scripts/release-vulnscan.sh. Each test builds a git repository in a
# temporary folder with STEGO's module layout: a root module, the runtime library in registry/runtime, an examples
# module that requires a runtime version that is not tagged or published yet (the version the publish job tags after
# the plan), and a module under testdata. It runs the script as a process from the root of that repository, as the plan
# job does. govulncheck is a fake that builds the module with the real go and reports a known vulnerability in every
# package it builds whose source holds the marker, with govulncheck's exit status 3, so the tests reach no network and
# no vulnerability database. GOPROXY is off: a module version that is not in the fixture's folders cannot be fetched.
VULNSCAN = ROOT / "scripts" / "release-vulnscan.sh"
UNPUBLISHED_RUNTIME = "v0.999.3"
VULNERABILITY_MARKER = "FAKE-VULNERABILITY"

# The fake govulncheck: like the real one it loads and type-checks the packages of the pattern (a build error fails),
# then it finds the marker in the source of any package that they build with, also of a dependency such as the runtime.
FAKE_GOVULNCHECK = r'''#!/usr/bin/env bash
set -u
printf '%s GOWORK=%s\n' "$PWD" "${GOWORK:-}" >> "$FAKE_GOVULNCHECK_LOG"
go build -o /dev/null "$@" || exit 1
dirs="$(go list -deps -f '{{if not .Standard}}{{.Dir}}{{end}}' "$@")" || exit 1
for dir in $dirs; do
  if grep -q MARKER "$dir"/*.go; then
    echo "Vulnerability #1: GO-0000-0000 in $dir"
    exit 3
  fi
done
echo "No vulnerabilities found."
'''.replace("MARKER", VULNERABILITY_MARKER)


def vulnscan_gomod(path, requires=()):
    text = "module " + path + "\n\ngo 1.21\n"
    if requires:
        text += "\nrequire (\n" + "".join("\t" + module + " " + version + "\n" for module, version in requires) + ")\n"
    return text


class VulnscanFixture:
    def __init__(self, folder):
        self.root = folder / "repo"
        self.root.mkdir()
        self.temp = folder / "runner-temp"
        self.temp.mkdir()
        self.log = folder / "govulncheck.log"
        self.bin = folder / "bin"
        self.bin.mkdir()
        self.govulncheck = self.bin / "govulncheck"
        self.govulncheck.write_text(FAKE_GOVULNCHECK)
        self.govulncheck.chmod(0o755)
        self.write({
            "go.mod": vulnscan_gomod("example.com/root"),
            "root.go": "package root\n",
            "registry/runtime/go.mod": vulnscan_gomod(RUNTIME_MODULE),
            "registry/runtime/runtime.go": "package runtime\n\nfunc Name() string { return \"runtime\" }\n",
            "examples/app/go.mod": vulnscan_gomod("example.com/app", [(RUNTIME_MODULE, UNPUBLISHED_RUNTIME)]),
            # As in the real examples, go.sum holds the sums of the version that is not published yet.
            "examples/app/go.sum": (RUNTIME_MODULE + " " + UNPUBLISHED_RUNTIME + " h1:" + "A" * 43 + "=\n"
                                    + RUNTIME_MODULE + " " + UNPUBLISHED_RUNTIME + "/go.mod h1:" + "B" * 43 + "=\n"),
            "examples/app/main.go": ("package main\n\nimport \"" + RUNTIME_MODULE + "\"\n\n"
                                     "func main() { println(runtime.Name()) }\n"),
            "tools/go.mod": vulnscan_gomod("example.com/tools"),
            "tools/tools.go": "package tools\n",
            # Not scanned, as in vulnerability-scan.yml: a module under testdata is a fixture.
            "internal/testdata/broken/go.mod": vulnscan_gomod("example.com/broken"),
            "internal/testdata/broken/broken.go": "package broken\n\n// " + VULNERABILITY_MARKER + "\n",
        })
        self.git("init", "--quiet")
        self.commit("the fixture")
        # Cached builds and modules of the fixture stay in its folder; GOFLAGS=-modcacherw lets the clean-up remove
        # them. GOPROXY=off: the unpublished runtime version cannot come from anywhere but the checkout.
        self.env = {
            "PATH": os.pathsep.join([str(self.bin), str(Path(shutil.which("go")).parent), "/usr/bin", "/bin"]),
            "HOME": str(folder), "LANG": "C.UTF-8", "GOWORK": "off", "GOFLAGS": "-modcacherw",
            "GOPROXY": "off", "GOSUMDB": "off", "GOTOOLCHAIN": "local", "GOTELEMETRY": "off",
            "GOCACHE": os.environ.get("GOCACHE") or str(folder / "gocache"), "GOMODCACHE": str(folder / "gomod"),
            "GOPATH": str(folder / "gopath"), "TMPDIR": str(folder), "FAKE_GOVULNCHECK_LOG": str(self.log),
        }

    def write(self, files):
        for name, text in files.items():
            path = self.root / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(text)

    def git(self, *args):
        return subprocess.run(["git", "-c", "user.name=t", "-c", "user.email=t@example.com", *args], cwd=self.root,
                              check=True, capture_output=True, text=True, timeout=60).stdout

    def commit(self, message):
        self.git("add", "-A")
        self.git("commit", "--quiet", "--allow-empty", "-m", message)

    def scan(self):
        self.log.write_text("")
        done = subprocess.run(["bash", "-e", str(VULNSCAN), str(self.govulncheck), str(self.temp / "vulnscan")],
                              cwd=self.root, env=self.env, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                              stderr=subprocess.STDOUT, timeout=300)
        return done.returncode, done.stdout.decode()

    def scanned(self):
        return [line.split(" GOWORK=", 1) for line in self.log.read_text().splitlines()]

    def assert_untouched(self, test):
        """The scan leaves the checkout as the commit has it: the later steps of the plan job read the same tree."""
        test.assertEqual(self.git("status", "--porcelain", "--ignored", "--untracked-files=all"), "")


@unittest.skipUnless(shutil.which("go") and shutil.which("jq") and shutil.which("git"),
                     "the scan runs go, jq and git, as the plan job's runner has them")
class ReleaseVulnerabilityScan(unittest.TestCase):
    # No design record owns STEGO's own dependency scan yet (question ST-ASR-Q01), so this test names no record.
    def setUp(self):
        temporary = tempfile.TemporaryDirectory(dir=os.environ.get("TMPDIR"))
        self.addCleanup(temporary.cleanup)
        self.fixture = VulnscanFixture(Path(temporary.name))

    def test_an_example_scans_the_runtime_of_the_commit(self):
        fixture = self.fixture
        # Without the runtime of the checkout, the example does not build: its runtime version is not published.
        done = subprocess.run([str(fixture.govulncheck), "./..."], cwd=fixture.root / "examples" / "app",
                              env=fixture.env, capture_output=True, text=True, timeout=120)
        self.assertNotEqual(done.returncode, 0)
        self.assertIn(RUNTIME_MODULE + " " + UNPUBLISHED_RUNTIME, done.stdout + done.stderr)
        self.assertIn("module lookup disabled by GOPROXY=off", done.stdout + done.stderr)
        # The scan passes: every module outside testdata is scanned, the example with a go.work outside the checkout.
        status, log = fixture.scan()
        self.assertEqual(status, 0, log)
        scanned = fixture.scanned()
        self.assertEqual([Path(folder).relative_to(fixture.root).as_posix() for folder, _ in scanned],
                         [".", "examples/app", "registry/runtime", "tools"])
        work = dict(scanned)[str(fixture.root / "examples" / "app")]
        self.assertTrue(Path(work).is_relative_to(fixture.temp / "vulnscan"), work)
        self.assertIn("replace " + RUNTIME_MODULE + " => " + str(fixture.root / "registry" / "runtime"),
                      Path(work).read_text())
        # Every other module is scanned as before, with the job's GOWORK=off.
        self.assertEqual({gowork for folder, gowork in scanned if not folder.endswith("examples/app")}, {"off"})
        self.assertIn(RUNTIME_MODULE + ": scanned with the runtime of this commit", log)
        fixture.assert_untouched(self)
        # A second scan in the same folder starts from a fresh go.work.
        status, log = fixture.scan()
        self.assertEqual(status, 0, log)
        fixture.assert_untouched(self)

    def test_a_known_vulnerability_stops_the_release(self):
        fixture = self.fixture
        for name, path in [("a module", "tools/tools.go"), ("an example", "examples/app/vulnerable.go"),
                           ("the runtime that an example builds with", "registry/runtime/vulnerable.go")]:
            with self.subTest(name):
                package = {"tools": "tools", "examples": "main", "registry": "runtime"}[path.split("/")[0]]
                fixture.git("reset", "--quiet", "--hard")
                fixture.write({path: "package " + package + "\n\n// " + VULNERABILITY_MARKER + "\n"})
                fixture.commit(name)
                status, log = fixture.scan()
                self.assertEqual(status, 1, log)
                self.assertIn("Vulnerability #1", log)
                self.assertIn("::error::Known vulnerabilities in the modules:", log)
                self.assertIn("Nothing is released.", log)
                failed = log.split("in the modules:", 1)[1].split(".", 1)[0].split()
                expected = {"a module": ["tools"], "an example": ["examples/app"],
                            "the runtime that an example builds with": ["examples/app", "registry/runtime"]}[name]
                self.assertEqual(failed, expected, log)
                fixture.assert_untouched(self)
                fixture.git("reset", "--quiet", "--hard", "HEAD~1")

    def test_an_example_that_does_not_build_stops_the_release(self):
        fixture = self.fixture
        fixture.write({"examples/app/main.go": "package main\n\nimport \"" + RUNTIME_MODULE + "\"\n\n"
                                               "func main() { println(runtime.Missing()) }\n"})
        fixture.commit("a broken example")
        status, log = fixture.scan()
        self.assertEqual(status, 1, log)
        self.assertIn("runtime.Missing", log)
        self.assertIn("::error::Known vulnerabilities in the modules: examples/app. Nothing is released.", log)
        fixture.assert_untouched(self)

    def test_the_plan_job_runs_the_scan(self):
        plan = yaml.safe_load((ROOT / ".github" / "workflows" / "release.yml").read_text())["jobs"]["plan"]
        names = [step.get("name") for step in plan["steps"]]
        scan = plan["steps"][names.index("Scan every Go module for known vulnerabilities")]
        # Before the runtime API comparison and the plan, which read the same checkout.
        self.assertLess(names.index("Scan every Go module for known vulnerabilities"),
                        names.index("Compare the runtime API with its last tag"))
        self.assertEqual(plan["env"]["GOWORK"], "off")
        self.assertEqual(scan["env"]["GOVULNCHECK_VERSION"], "v1.4.0")
        self.assertIn('go install "golang.org/x/vuln/cmd/govulncheck@$GOVULNCHECK_VERSION"', scan["run"])
        self.assertIn('scripts/release-vulnscan.sh "$RUNNER_TEMP/bin/govulncheck" "$RUNNER_TEMP/vulnscan"', scan["run"])
        self.assertNotIn("continue-on-error", scan)
        # The same module listing as the weekly scan.
        listing = "git ls-files -- 'go.mod' '*/go.mod' | grep -v '/testdata/' | xargs -n 1 dirname | sort"
        self.assertIn(listing, VULNSCAN.read_text())
        self.assertIn(listing, (ROOT / ".github" / "workflows" / "vulnerability-scan.yml").read_text())


if __name__ == "__main__":
    unittest.main()
