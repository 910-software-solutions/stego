#!/usr/bin/env python3
"""Check compiler release qualification with fixed records and no network."""

from datetime import datetime, timedelta, timezone
import hashlib
import importlib.util
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch


spec = importlib.util.spec_from_file_location(
    "qualification", Path(__file__).with_name("qualify-compiler-release.py"))
qualification = importlib.util.module_from_spec(spec)
spec.loader.exec_module(qualification)
CheckError = qualification.CheckError
BINARY = qualification.BINARY

# gh 2.96.0 attestation verify --format json for the 94d285d7 release, trimmed
# to the fields the checks read. signature_result puts other values in a copy.
SIGNATURE_RESULT = json.loads("""[{"verificationResult": {
  "mediaType": "application/vnd.dev.sigstore.verificationresult+json;version=0.1",
  "signature": {"certificate": {
    "subjectAlternativeName": "https://github.com/910-software-solutions/stego/.github/workflows/compiler-artifact.yml@refs/heads/main",
    "issuer": "https://token.actions.githubusercontent.com",
    "githubWorkflowTrigger": "workflow_dispatch",
    "githubWorkflowSHA": "94d285d7a13466d4bb53a3ddf8737888f29fea5a",
    "githubWorkflowRef": "refs/heads/main",
    "buildSignerURI": "https://github.com/910-software-solutions/stego/.github/workflows/compiler-artifact.yml@refs/heads/main",
    "buildSignerDigest": "94d285d7a13466d4bb53a3ddf8737888f29fea5a",
    "runnerEnvironment": "github-hosted",
    "sourceRepositoryURI": "https://github.com/910-software-solutions/stego",
    "sourceRepositoryDigest": "94d285d7a13466d4bb53a3ddf8737888f29fea5a",
    "sourceRepositoryRef": "refs/heads/main",
    "buildTrigger": "workflow_dispatch",
    "runInvocationURI": "https://github.com/910-software-solutions/stego/actions/runs/36128796855/attempts/1"}},
  "statement": {"predicateType": "https://slsa.dev/provenance/v1"}}}]""")


def signature_result(revision, run, attempt=1):
    result = json.loads(json.dumps(SIGNATURE_RESULT[0]))
    certificate = result["verificationResult"]["signature"]["certificate"]
    for name in ["githubWorkflowSHA", "buildSignerDigest", "sourceRepositoryDigest"]:
        certificate[name] = revision
    certificate["runInvocationURI"] = ("https://github.com/" + qualification.REPOSITORY
                                       + "/actions/runs/" + str(run)
                                       + "/attempts/" + str(attempt))
    return result


def signer_policy(gh, path, revision, bundle):
    source = [] if bundle is None else ["--bundle", str(bundle)]
    return [str(gh), "attestation", "verify", str(path), *source,
            "--hostname", "github.com", "--repo", "910-software-solutions/stego",
            "--signer-digest", revision,
            "--cert-identity",
            "https://github.com/910-software-solutions/stego/.github/workflows/compiler-artifact.yml@refs/heads/main",
            "--cert-oidc-issuer", "https://token.actions.githubusercontent.com",
            "--source-ref", "refs/heads/main", "--source-digest", revision,
            "--predicate-type", "https://slsa.dev/provenance/v1", "--digest-alg", "sha256",
            "--deny-self-hosted-runners", "--format", "json"]


DECISION_PREDICATE = "https://github.com/jsell-rh/stego/assure/release-decision/v1"


def decision_result(revision, **predicate):
    # A verified release decision, in the shape of gh attestation verify.
    result = json.loads(json.dumps(SIGNATURE_RESULT[0]))
    certificate = result["verificationResult"]["signature"]["certificate"]
    for name in ["subjectAlternativeName", "buildSignerURI"]:
        certificate[name] = ("https://github.com/910-software-solutions/stego/.github/workflows/proof-run.yml"
                             "@refs/heads/main")
    for name in ["githubWorkflowSHA", "buildSignerDigest", "sourceRepositoryDigest"]:
        certificate[name] = revision
    document = {"commit": revision, "kind": "release", "passed": True}
    document.update(predicate)
    result["verificationResult"]["statement"] = {"predicateType": DECISION_PREDICATE,
                                                 "predicate": document}
    return result


def decision_policy(gh, path, revision):
    return [str(gh), "attestation", "verify", str(path),
            "--hostname", "github.com", "--repo", "910-software-solutions/stego",
            "--signer-digest", revision,
            "--cert-identity",
            "https://github.com/910-software-solutions/stego/.github/workflows/proof-run.yml@refs/heads/main",
            "--cert-oidc-issuer", "https://token.actions.githubusercontent.com",
            "--source-ref", "refs/heads/main", "--source-digest", revision,
            "--predicate-type", DECISION_PREDICATE, "--digest-alg", "sha256",
            "--deny-self-hosted-runners", "--format", "json"]


class QualificationChecks(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.output = self.root / "qualification"
        self.gh = self.root / "gh"
        self.gh.write_text("#!/bin/sh\nexit 0\n")
        self.gh.chmod(0o755)
        self.revision = "a" * 40
        self.tag = "compiler-" + self.revision
        self.checks_run = self.run_record(101, qualification.CHECKS_WORKFLOW, "main")
        self.artifact_run = self.run_record(202, qualification.ARTIFACT_WORKFLOW, "main")
        self.newer_runs = []
        self.jobs = {"checks": self.job_records(qualification.CHECKS_JOB_NAMES),
                     "artifact": self.job_records(qualification.ARTIFACT_JOB_NAMES)}
        self.artifacts = self.artifact_records()
        self.release = self.release_record()
        self.signing_runs = {(name, source): self.artifact_run["id"]
                             for name in [BINARY, "build.json"]
                             for source in ["bundle", "store"]}
        self.signature_calls = []
        self.decisions = [decision_result(self.revision)]
        # Every qualification first verifies the release decision through
        # GitHub CLI. The fixture answers for the decision and the signatures.
        command = patch.object(qualification.control, "command", self.signature_command)
        command.start()
        self.addCleanup(command.stop)

    def run_record(self, identity, path, branch):
        return {"id": identity, "run_attempt": 1, "path": path, "event": "workflow_dispatch",
                "head_branch": branch, "head_sha": self.revision,
                "status": "completed", "conclusion": "success",
                "updated_at": "2026-09-25T11:30:00Z"}

    def job_records(self, names):
        return [{"name": name, "conclusion": "success"} for name in names]

    def artifact_records(self):
        found = []
        for prefix, size in [("compiler-linux-amd64-", 42046207),
                             ("compiler-attestation-", 6893),
                             ("compiler-provenance-", 20141390)]:
            found.append({"name": prefix + self.revision, "size_in_bytes": size,
                          "digest": "sha256:" + "0" * 64, "expired": False})
        return found

    def release_record(self):
        binary = b"fixture compiler; do not execute"
        record = {"format": 1, "source_revision": self.revision,
                  "artifact": {"name": BINARY, "size": len(binary),
                               "sha256": hashlib.sha256(binary).hexdigest()},
                  "version": {"version": "dev", "build": {"goos": "linux", "goarch": "amd64",
                                        "revision": self.revision, "vcs": "git",
                                        "source_state": "clean"}}}
        build_bytes = json.dumps(record).encode()
        sha256sums = "".join(hashlib.sha256(data).hexdigest() + "  " + name + "\n"
                             for name, data in [(BINARY, binary),
                                                ("build.json", build_bytes)]).encode()
        files = {BINARY: binary, "build.json": build_bytes,
                 "SHA256SUMS": sha256sums, "provenance.jsonl": b"fixture signatures"}
        assets = []
        for identity, (name, data) in enumerate(files.items(), 300):
            assets.append({"id": identity, "name": name, "size": len(data),
                           "digest": "sha256:" + hashlib.sha256(data).hexdigest(),
                           "state": "uploaded"})
        notes = ("Compiler release from main at " + self.revision
                 + ". Signed artifact run " + str(self.artifact_run["id"])
                 + ". Binary sha256: " + files[BINARY].hex()[:0]
                 + hashlib.sha256(binary).hexdigest())
        return {"id": 999, "tag_name": self.tag, "target_commitish": self.revision,
                "draft": False, "prerelease": False, "immutable": True,
                "assets": assets, "body": notes}

    def api(self, gh, path, directory, *, limit=4 << 20):
        runs = {"repos/" + qualification.REPOSITORY + "/actions/runs?head_sha="
                + self.revision + "&per_page=" + str(qualification.RUN_PAGE):
                json.dumps({"total_count": 2 + len(self.newer_runs),
                            "workflow_runs": self.newer_runs
                            + [self.checks_run, self.artifact_run]}),
                "repos/" + qualification.REPOSITORY + "/actions/runs/101/jobs?per_page="
                + str(qualification.RUN_PAGE):
                json.dumps({"total_count": len(self.jobs["checks"]),
                            "jobs": self.jobs["checks"]}),
                "repos/" + qualification.REPOSITORY + "/actions/runs/202/jobs?per_page="
                + str(qualification.RUN_PAGE):
                json.dumps({"total_count": len(self.jobs["artifact"]),
                            "jobs": self.jobs["artifact"]}),
                "repos/" + qualification.REPOSITORY + "/actions/runs/202/artifacts?per_page="
                + str(qualification.RUN_PAGE):
                json.dumps({"total_count": len(self.artifacts),
                            "artifacts": self.artifacts}),
                "repos/" + qualification.REPOSITORY + "/git/matching-refs/tags/"
                + self.tag: json.dumps([]),
                "repos/" + qualification.REPOSITORY + "/releases/tags/" + self.tag:
                json.dumps(self.release)}
        if path in runs:
            return runs[path].encode()
        raise AssertionError("Unexpected API path: " + path)

    def install(self, revision, package, gh, tag=None):
        package.mkdir(parents=True)
        binary = b"fixture compiler; do not execute"
        record = {"format": 1, "source_revision": self.revision,
                  "artifact": {"name": BINARY, "size": len(binary),
                               "sha256": hashlib.sha256(binary).hexdigest()},
                  "version": {"version": "dev", "build": {"goos": "linux", "goarch": "amd64",
                                        "revision": self.revision, "vcs": "git",
                                        "source_state": "clean"}}}
        build_bytes = json.dumps(record).encode()
        (package / BINARY).write_bytes(binary)
        (package / "build.json").write_bytes(build_bytes)
        (package / "SHA256SUMS").write_text(
            "".join(hashlib.sha256(data).hexdigest() + "  " + name + "\n"
                    for name, data in [(BINARY, binary), ("build.json", build_bytes)]))
        (package / "provenance.jsonl").write_bytes(b"fixture signatures")
        return {"format": 1, "repository": qualification.REPOSITORY,
                "source_revision": self.revision,
                "artifact": {"name": BINARY, "size": len(binary),
                             "sha256": hashlib.sha256(binary).hexdigest()},
                "build_record_sha256": hashlib.sha256(build_bytes).hexdigest(),
                "bundle_sha256": hashlib.sha256(b"fixture signatures").hexdigest()}

    def signature_command(self, args, cwd, env, **keyword):
        # Stands in for GitHub CLI: one signature per file and source, and the
        # release decisions attested at the commit.
        path = Path(args[3])
        if DECISION_PREDICATE in args:
            self.assertEqual(path.read_bytes(), self.revision.encode())
            self.assertEqual(args, decision_policy(self.gh, path, self.revision))
            if not self.decisions:
                raise CheckError("no attestation")
            return json.dumps(self.decisions).encode()
        self.signature_calls.append(args)
        source = "bundle" if "--bundle" in args else "store"
        self.assertEqual(args, signer_policy(self.gh, path, self.revision,
                                             path.parent / "provenance.jsonl"
                                             if source == "bundle" else None))
        signers = self.signing_runs[(path.name, source)]
        signers = signers if isinstance(signers, list) else [signers]
        return json.dumps([signature_result(self.revision, *(signer if isinstance(signer, tuple)
                                                            else (signer, 1)))
                           for signer in signers]).encode()

    def with_tag(self, gh, path, directory, **keyword):
        if path.endswith("matching-refs/tags/" + self.tag):
            return json.dumps([{"ref": "refs/tags/" + self.tag,
                                "object": {"type": "commit",
                                           "sha": self.revision}}]).encode()
        return self.api(None, path, directory, **keyword)

    def verify_release(self):
        with patch.object(qualification, "api", self.with_tag), \
                patch.object(qualification.installer, "install", self.install), \
                patch.object(qualification.control, "command", self.signature_command):
            return self.qualify(verify_release=True)

    def qualify(self, **keyword):
        settings = {"revision": self.revision, "output": self.output,
                    "gh": self.gh}
        settings.update(keyword)
        return qualification.qualify(**settings)

    def test_prepare_qualification_records_both_run_sets(self):
        with patch.object(qualification, "api", self.api):
            result = self.qualify()
        self.assertEqual(result["mode"], "prepare")
        self.assertEqual(result["compiler_checks"]["run_id"], 101)
        self.assertEqual(result["signed_artifact"]["run_id"], 202)
        self.assertEqual(len(result["compiler_checks"]["jobs"]),
                         len(qualification.CHECKS_JOB_NAMES))
        self.assertEqual(len(result["signed_artifact"]["jobs"]),
                         len(qualification.ARTIFACT_JOB_NAMES))
        self.assertEqual(len(result["signed_artifact"]["artifacts"]), 3)
        self.assertIsNone(result["release"])
        self.assertTrue((self.output / "qualification.json").exists())

    def test_release_verification_cross_checks_assets_and_notes(self):
        with self.subTest("In process: Release verification cross-checks every asset digest and the release notes"):
            result = self.verify_release()
            self.assertEqual(result["mode"], "verify-release")
            release = result["release"]
            self.assertEqual(release["tag_name"], self.tag)
            self.assertTrue(release["immutable"])
            self.assertTrue(release["notes_retain_signed_artifact_run"])
            self.assertTrue(release["notes_retain_compiler_sha256"])
            self.assertEqual(release["assets"][BINARY],
                             self.release["assets"][0]["digest"])
            self.assertEqual(release["signatures_name_signed_artifact_run"], 202)
            self.assertTrue(result["signed_artifact"]["artifacts_retained"])

    def test_qualification_records_the_release_decision(self):
        # Since 2026-12-18 (D1) the release gate is information only: qualification records the decision attested
        # at the commit, passed or not, or none, and fails only on a signature about another commit or a broken one.
        with patch.object(qualification, "api", self.api):
            result = self.qualify()
        self.assertEqual(result["release_decision"]["commit"], self.revision)
        self.assertTrue(result["release_decision"]["passed"])
        for decisions, passed in [
                ([], None),
                ([decision_result(self.revision, passed=False)], False),
                ([decision_result(self.revision, commit="b" * 40)], False),
                ([decision_result(self.revision, kind="change")], False)]:
            with self.subTest(passed=passed, decisions=len(decisions)):
                self.output.joinpath("qualification.json").unlink()
                self.output.rmdir()
                self.decisions = decisions
                with patch.object(qualification, "api", self.api):
                    self.assertIs(self.qualify()["release_decision"]["passed"], passed)
        self.output.joinpath("qualification.json").unlink()
        self.output.rmdir()
        other = decision_result(self.revision)
        other["verificationResult"]["signature"]["certificate"]["sourceRepositoryDigest"] = "b" * 40
        for decisions, message in [
                ([other], "names another commit"),
                ([{"verificationResult": {}}], "no certificate or statement")]:
            with self.subTest(message=message, decisions=len(decisions)):
                self.decisions = decisions
                with patch.object(qualification, "api", self.api):
                    with self.assertRaisesRegex(CheckError, message):
                        self.qualify()
                with self.assertRaisesRegex(CheckError, message):
                    self.verify_release()
                self.assertFalse(self.output.exists())

    def test_missing_checks_run_fails(self):
        def without_checks(gh, path, directory, **keyword):
            if "actions/runs?head_sha=" in path:
                return json.dumps({"total_count": 1,
                                   "workflow_runs": [self.artifact_run]}).encode()
            return self.api(None, path, directory, **keyword)
        with patch.object(qualification, "api", without_checks):
            with self.assertRaises(CheckError):
                self.qualify()

    def test_incomplete_checks_job_set_fails(self):
        with self.subTest("In process: Qualification fails when a required checks job is missing"):
            self.jobs["checks"] = self.jobs["checks"][:-1]
            with patch.object(qualification, "api", self.api):
                with self.assertRaises(CheckError):
                    self.qualify()

    def test_skipped_provenance_job_fails(self):
        for job in self.jobs["artifact"]:
            if job["name"] == "provenance":
                job["conclusion"] = "skipped"
        with patch.object(qualification, "api", self.api):
            with self.assertRaises(CheckError):
                self.qualify()

    def test_failed_compiler_job_fails(self):
        self.jobs["checks"][2]["conclusion"] = "failure"
        with patch.object(qualification, "api", self.api):
            with self.assertRaises(CheckError):
                self.qualify()

    def test_missing_provenance_artifact_fails(self):
        self.artifacts = [a for a in self.artifacts
                          if not a["name"].startswith("compiler-provenance-")]
        with patch.object(qualification, "api", self.api):
            with self.assertRaises(CheckError):
                self.qualify()

    def test_extra_artifact_fails(self):
        with self.subTest("ST-STD-TRUST-R01-T02 Qualification fails when the signed artifact run holds a second artifact"):
            self.artifacts.append({"name": "generator-rest-api-" + self.revision,
                                   "size_in_bytes": 1024,
                                   "digest": "sha256:" + "0" * 64, "expired": False})
            with patch.object(qualification, "api", self.api):
                with self.assertRaisesRegex(CheckError, "unknown or repeated artifact"):
                    self.qualify()

    def test_expired_artifact_fails_prepare_mode(self):
        for artifact in self.artifacts:
            artifact["expired"] = True
        with patch.object(qualification, "api", self.api):
            with self.assertRaises(CheckError):
                self.qualify()

    def test_existing_tag_fails_prepare_mode(self):
        def with_tag(gh, path, directory, **keyword):
            if path.endswith("matching-refs/tags/" + self.tag):
                return json.dumps([{"ref": "refs/tags/" + self.tag,
                                    "object": {"type": "commit",
                                               "sha": self.revision}}]).encode()
            return self.api(None, path, directory, **keyword)
        with patch.object(qualification, "api", with_tag):
            with self.assertRaises(CheckError):
                self.qualify()

    def test_tag_pointing_elsewhere_fails_release_verification(self):
        with self.subTest("In process: Verification fails when the release tag points at another commit"):
            def with_other_tag(gh, path, directory, **keyword):
                if path.endswith("matching-refs/tags/" + self.tag):
                    return json.dumps([{"ref": "refs/tags/" + self.tag,
                                        "object": {"type": "commit",
                                                   "sha": "b" * 40}}]).encode()
                return self.api(None, path, directory, **keyword)
            with patch.object(qualification, "api", with_other_tag), \
                    patch.object(qualification.installer, "install", self.install), \
                    patch.object(qualification.control, "command", self.signature_command):
                with self.assertRaises(CheckError):
                    self.qualify(verify_release=True)

    def test_release_without_evidence_notes_fails(self):
        notes = self.release["body"]
        digest = hashlib.sha256(b"fixture compiler; do not execute").hexdigest()
        for body in ["no run identifiers", notes.replace("run 202", "run"),
                     notes.replace(digest, "")]:
            with self.subTest(body=body):
                self.release["body"] = body
                with self.assertRaisesRegex(CheckError, "release notes do not retain"):
                    self.verify_release()

    def test_bundle_with_two_signing_runs_fails(self):
        self.signing_runs[(BINARY, "bundle")] = [202, 203]
        with self.assertRaisesRegex(CheckError, "exactly one signing run"):
            self.verify_release()

    def test_tag_triggered_checks_run_does_not_qualify(self):
        # Only a checks run on main proves the commit: checks.yml runs on push for main only.
        self.checks_run["head_branch"] = self.tag
        with self.assertRaisesRegex(CheckError, "No compiler checks run exists"):
            self.verify_release()

    def test_release_verification_proves_removed_artifacts_by_signature(self):
        with self.subTest("In process: Release verification proves the signed artifact run by the release signatures after its artifacts expire"):
            self.artifacts = []
            result = self.verify_release()
            self.assertEqual(result["signed_artifact"]["artifacts"], [])
            self.assertFalse(result["signed_artifact"]["artifacts_retained"])
            self.assertEqual(result["release"]["signatures_name_signed_artifact_run"], 202)

    def test_signature_from_another_run_fails_release_verification(self):
        with self.subTest("In process: Release verification fails when a release signature names another signed artifact run"):
            for key in list(self.signing_runs):
                for artifacts in [self.artifact_records(), []]:
                    with self.subTest(file=key[0], source=key[1], artifacts=len(artifacts)):
                        self.artifacts = artifacts
                        self.signing_runs = dict.fromkeys(self.signing_runs, 202)
                        self.signing_runs[key] = 303
                        with self.assertRaisesRegex(
                                CheckError, "does not name the signed artifact run"):
                            self.verify_release()
                        self.assertFalse(self.output.exists())
            self.artifacts = self.artifact_records()
            self.signing_runs = dict.fromkeys(self.signing_runs, (202, 1))
            self.artifact_run["run_attempt"] = 2
            with self.assertRaisesRegex(CheckError, "signed by attempt 1 of CI run 202"):
                self.verify_release()
            self.assertFalse(self.output.exists())

    def test_release_verification_takes_the_run_its_signatures_name(self):
        with self.subTest("In process: Release verification proves the signed artifact run by the release signatures after its artifacts expire"):
            newer = self.run_record(203, qualification.ARTIFACT_WORKFLOW, "main")
            self.newer_runs = [newer]
            self.artifacts = []
            result = self.verify_release()
            self.assertEqual(result["signed_artifact"]["run_id"], 202)
            self.assertEqual(result["release"]["signing_run"], {"id": 202, "attempt": 1})
            self.output.joinpath("qualification.json").unlink()
            self.output.rmdir()
            self.signing_runs = dict.fromkeys(self.signing_runs, 404)
            self.release["body"] += " 404"
            with self.assertRaisesRegex(CheckError, "No signed artifact run exists"):
                self.verify_release()

    def test_release_verification_uses_the_installer_signer_policy(self):
        self.verify_release()
        checked = sorted((Path(args[3]).name, "--bundle" in args)
                         for args in self.signature_calls)
        self.assertEqual(checked, [("build.json", False), ("build.json", True),
                                   (BINARY, False), (BINARY, True)])
        installer_calls = []
        def record(args, cwd, env, **keyword):
            installer_calls.append(args)
            return b"[]"
        path = Path(self.signature_calls[0][3])
        with patch.object(qualification.installer.verification.control, "command", record):
            qualification.installer.verification.authenticate(
                self.gh, path, path.parent / "provenance.jsonl", self.revision, {})
        bundled = [args for args in self.signature_calls if args[3] == str(path)
                   and "--bundle" in args]
        self.assertEqual(installer_calls, bundled)

    def test_missing_signed_artifacts_fail(self):
        with self.subTest("In process: Qualification fails when the signed artifact run holds no artifacts or only some of them"):
            self.artifacts = []
            with patch.object(qualification, "api", self.api):
                with self.assertRaises(CheckError) as refused:
                    self.qualify()
            self.assertEqual(str(refused.exception),
                             "The signed artifact run is missing required artifacts: "
                             + ", ".join(prefix + self.revision for prefix in
                                         ["compiler-attestation-", "compiler-linux-amd64-",
                                          "compiler-provenance-"]))
            self.artifacts = [a for a in self.artifact_records()
                              if not a["name"].startswith("compiler-provenance-")]
            with self.assertRaises(CheckError) as refused:
                self.verify_release()
            self.assertEqual(str(refused.exception),
                             "The signed artifact run is missing required artifacts: "
                             "compiler-provenance-" + self.revision)
            # An empty list before the retention time is not expiry.
            self.artifacts = []
            recent = datetime.now(timezone.utc) - timedelta(days=6, hours=23)
            self.artifact_run["updated_at"] = recent.strftime("%Y-%m-%dT%H:%M:%SZ")
            with self.assertRaisesRegex(CheckError, "missing required artifacts"):
                self.verify_release()
            for invalid in [None, "2026-09-25", 7]:
                self.artifact_run["updated_at"] = invalid
                with self.assertRaisesRegex(CheckError, "run time is invalid"):
                    self.verify_release()
            self.assertFalse(self.output.exists())



def workflow_job_names(path):
    """The job names of a workflow as GitHub shows them: a matrix job's name expanded for each matrix value."""
    import yaml
    names = []
    for key, job in yaml.safe_load(path.read_text())["jobs"].items():
        name = job.get("name", key)
        matrix = (job.get("strategy") or {}).get("matrix") or {}
        values = [(axis, value) for axis, items in matrix.items() if isinstance(items, list) for value in items]
        if "${{" not in name:
            names.append(name)
        for axis, value in values:
            expanded = name.replace("${{ matrix." + axis + " }}", str(value))
            if "${{" not in expanded:
                names.append(expanded)
    return names


class RequiredJobNames(unittest.TestCase):
    """The jobs qualification requires are jobs the workflows run, so a green run at main qualifies."""

    def test_required_jobs_are_the_workflow_jobs(self):
        root = Path(__file__).resolve().parents[1] / ".github" / "workflows"
        with self.subTest("In process: every required checks job is a job of checks.yml, and every checks.yml job is required"):
            self.assertEqual(sorted(qualification.CHECKS_JOB_NAMES),
                             sorted(workflow_job_names(root / "checks.yml")))
        with self.subTest("In process: every required artifact job is a job of compiler-artifact.yml"):
            self.assertLessEqual(set(qualification.ARTIFACT_JOB_NAMES),
                                 set(workflow_job_names(root / "compiler-artifact.yml")))

class SignatureRunChecks(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.path = self.root / BINARY
        self.path.write_bytes(b"fixture compiler; do not execute")
        self.revision = "94d285d7a13466d4bb53a3ddf8737888f29fea5a"

    def runs(self, output, bundle=None):
        calls = []
        def command(args, cwd, env, **keyword):
            calls.append(args)
            if isinstance(output, Exception):
                raise output
            return json.dumps(output).encode()
        with patch.object(qualification.control, "command", command):
            runs = qualification.attested_runs(self.root / "gh", self.path,
                                               self.revision, bundle)
        return runs, calls

    def test_real_signature_result_names_its_run(self):
        runs, calls = self.runs(SIGNATURE_RESULT)
        self.assertEqual(runs, {(36128796855, 1)})
        self.assertEqual(calls, [signer_policy(self.root / "gh", self.path,
                                               self.revision, None)])
        bundle = self.root / "provenance.jsonl"
        _, calls = self.runs(SIGNATURE_RESULT, bundle)
        self.assertEqual(calls, [signer_policy(self.root / "gh", self.path,
                                               self.revision, bundle)])
        runs, _ = self.runs([signature_result(self.revision, 202),
                             signature_result(self.revision, 404)])
        self.assertEqual(runs, {(202, 1), (404, 1)})

    def test_invalid_signature_results_fail(self):
        no_run = signature_result(self.revision, 202)
        del no_run["verificationResult"]["signature"]["certificate"]["runInvocationURI"]
        other_repository = signature_result(self.revision, 202)
        other_repository["verificationResult"]["signature"]["certificate"][
            "runInvocationURI"] = "https://github.com/other/stego/actions/runs/202/attempts/1"
        for refused in [[], {}, [no_run], [signature_result("b" * 40, 202)],
                        [other_repository], [{"verificationResult": {}}], ["text"],
                        CheckError("not signed")]:
            with self.subTest(refused=refused):
                with self.assertRaises(CheckError):
                    self.runs(refused)



if __name__ == "__main__":
    unittest.main()
