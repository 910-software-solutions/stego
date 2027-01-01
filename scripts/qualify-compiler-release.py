#!/usr/bin/env python3
"""Qualify a compiler release from its completed CI runs, and verify a published release as a consumer does.

Since 2026-12-18 (D1) the release gate's decision is information only: main's evidence that the runner hub's signed
batch pass landed the commit, the proof run's suites and the signed compiler artifact let release.yml publish. So
qualification records the release decision attested at the commit when there is one, and no longer requires one
(ST-DIS-UC08-R04). A release is tagged vX.Y.Z (--tag), or compiler-<full commit> for the releases before semantic
versions.
"""

import argparse
from datetime import datetime, timedelta, timezone
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import signal
import subprocess
import tempfile


spec = importlib.util.spec_from_file_location(
    "verification", Path(__file__).with_name("verify-compiler-artifact.py"))
verification = importlib.util.module_from_spec(spec)
spec.loader.exec_module(verification)
control = verification.control
CheckError = verification.CheckError
REPOSITORY = verification.REPOSITORY
BINARY = verification.BINARY

installer_spec = importlib.util.spec_from_file_location(
    "installer", Path(__file__).with_name("install-compiler.py"))
installer = importlib.util.module_from_spec(installer_spec)
installer_spec.loader.exec_module(installer)

CHECKS_WORKFLOW = ".github/workflows/checks.yml"
# The release gate's decision (ST-DIS-UC08-R04): the proof run workflow at
# main signs a passed release decision with the commit as its subject.
DECISION_WORKFLOW = ".github/workflows/proof-run.yml"
DECISION_PREDICATE = "https://github.com/jsell-rh/stego/assure/release-decision/v1"
ARTIFACT_WORKFLOW = ".github/workflows/compiler-artifact.yml"
# The job names of checks.yml, each of which must succeed (ST-DIS-UC08-R02). A test reads them from checks.yml, so a
# job the workflow drops, as the resource-state-storage job went with ST-SUP-RC20-OC39, can't stay required here.
CHECKS_JOB_NAMES = ["examples (user-management)", "examples (user-management-rhsso)",
                    "compiler", "postgres-provisioning", "keycloak-provider"]
ARTIFACT_JOB_NAMES = ["linux-amd64", "provenance"]
# The signed artifact run must come from the main branch because its provenance
# job signs only on main-branch events that are not pull requests.
CHECKS_BRANCHES = ["main"]
RUN_PAGE = 100
RELEASE_NOTES_LIMIT = 65536
# The signed build record of each compiler release names the release (ST-DIS-UC11-R07). The releases up to this one were
# built before that, and their records say dev.
LAST_UNNAMED_RELEASE = (0, 6, 0)
# The retention-days of the three artifacts in compiler-artifact.yml.
ARTIFACT_RETENTION = timedelta(days=7)
RUN_INVOCATION = re.compile(r"https://github\.com/" + re.escape(REPOSITORY)
                            + r"/actions/runs/([1-9][0-9]{0,18})/attempts/([1-9][0-9]{0,3})")


def api(gh, path, directory, *, limit=4 << 20):
    return control.command(
        [str(gh), "api", "--hostname", "github.com", "--method", "GET",
         "-H", "Accept: application/vnd.github+json",
         "-H", "X-GitHub-Api-Version: 2026-03-10", path],
        directory, verification.verifier_environment(), timeout=90, limit=limit)


def fetch(gh, path, directory):
    data = json.loads(api(gh, path, directory), object_pairs_hook=verification.unique_object)
    if not isinstance(data, dict):
        raise CheckError("A GitHub API response is not an object")
    return data


def run_record(run):
    if not isinstance(run, dict):
        raise CheckError("A CI run record is invalid")
    for name in ["id", "run_attempt", "path", "event", "head_branch", "head_sha", "status",
                 "conclusion"]:
        if name not in run:
            raise CheckError("A CI run record is incomplete")
    if (type(run["id"]) is not int or run["id"] <= 0
            or type(run["run_attempt"]) is not int or run["run_attempt"] <= 0):
        raise CheckError("A CI run identity is invalid")
    return run


def run_age(run):
    updated = run.get("updated_at")
    try:
        if not isinstance(updated, str):
            raise ValueError(updated)
        moment = datetime.strptime(updated, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
    except ValueError:
        raise CheckError("A CI run time is invalid") from None
    return datetime.now(timezone.utc) - moment


def runs_at(gh, revision, directory):
    record = fetch(gh, "repos/" + REPOSITORY + "/actions/runs?head_sha=" + revision
                   + "&per_page=" + str(RUN_PAGE), directory)
    total, runs = record.get("total_count"), record.get("workflow_runs")
    if type(total) is not int or total < 0 or not isinstance(runs, list):
        raise CheckError("The CI run list is invalid")
    if total > RUN_PAGE:
        raise CheckError("The source commit has more CI runs than one bounded page")
    if len(runs) != total:
        raise CheckError("The CI run list is incomplete")
    # A result counts only at exactly the source commit: a run of a descendant
    # or an ancestor in the list is never taken (ST-DIS-UC08-R01).
    return [run for run in map(run_record, runs) if run["head_sha"] == revision]


def select_run(runs, workflow, branches, label, identity=None):
    # Without an identity, take the newest successful run. With one, take
    # only that run: the run that the release signatures name.
    candidates = [run for run in runs
                  if run["path"] == workflow and run["head_branch"] in branches
                  and (identity is None or run["id"] == identity)]
    if not candidates:
        raise CheckError("No " + label + " run exists at the source commit")
    for run in candidates:
        if (run["status"] == "completed" and run["conclusion"] == "success"
                and run["event"] in ["push", "workflow_dispatch"]):
            return run
    raise CheckError("No completed successful " + label
                     + " run exists at the source commit")


def run_jobs(gh, run, directory):
    record = fetch(gh, "repos/" + REPOSITORY + "/actions/runs/"
                   + str(run["id"]) + "/jobs?per_page=" + str(RUN_PAGE), directory)
    total, jobs = record.get("total_count"), record.get("jobs")
    if type(total) is not int or total < 0 or not isinstance(jobs, list):
        raise CheckError("A CI job list is invalid")
    if total > RUN_PAGE:
        raise CheckError("A CI run has more jobs than one bounded page")
    if len(jobs) != total:
        raise CheckError("A CI job list is incomplete")
    names = []
    for job in jobs:
        if not isinstance(job, dict) or not isinstance(job.get("name"), str):
            raise CheckError("A CI job record is invalid")
        names.append(job["name"])
    return jobs, names


def require_jobs(jobs, names, expected, run_id):
    missing = [name for name in expected if name not in names]
    if missing:
        raise CheckError("CI run " + str(run_id) + " is missing required jobs: "
                         + ", ".join(missing))
    for job in jobs:
        if job["name"] in expected and job.get("conclusion") != "success":
            raise CheckError("CI run " + str(run_id) + " has a job that did not succeed: "
                             + job["name"])
    return [{"name": job["name"], "conclusion": job["conclusion"]}
            for job in jobs if job["name"] in expected]


def run_artifacts(gh, run, directory):
    record = fetch(gh, "repos/" + REPOSITORY + "/actions/runs/"
                   + str(run["id"]) + "/artifacts?per_page=" + str(RUN_PAGE), directory)
    total, artifacts = record.get("total_count"), record.get("artifacts")
    if type(total) is not int or total < 0 or not isinstance(artifacts, list):
        raise CheckError("A CI artifact list is invalid")
    if total > RUN_PAGE:
        raise CheckError("A CI run has more artifacts than one bounded page")
    if len(artifacts) != total:
        raise CheckError("A CI artifact list is incomplete")
    return artifacts


def require_artifacts(artifacts, revision, run_id, require_current, removable=False):
    limits = {"compiler-linux-amd64-" + revision: 100 << 20,
              "compiler-attestation-" + revision: 4 << 20,
              "compiler-provenance-" + revision: 100 << 20}
    found = {}
    for artifact in artifacts:
        if not isinstance(artifact, dict):
            raise CheckError("A CI artifact record is invalid")
        name = artifact.get("name")
        if not isinstance(name, str) or name not in limits or name in found:
            raise CheckError("The signed artifact run holds an unknown or repeated artifact")
        size, digest, expired = (artifact.get("size_in_bytes"), artifact.get("digest"),
                                 artifact.get("expired"))
        if (type(size) is not int or not 0 < size <= limits[name]
                or not isinstance(digest, str)
                or not re.fullmatch(r"sha256:[0-9a-f]{64}", digest)
                or type(expired) is not bool):
            raise CheckError("A signed artifact identity, size, digest, or state is invalid")
        if require_current and expired:
            raise CheckError("A signed artifact of CI run " + str(run_id)
                             + " expired before qualification")
        found[name] = {"name": name, "digest": digest, "size_in_bytes": size,
                       "expired": expired}
    if not found and removable:
        # GitHub removes an expired artifact from the run's list. After
        # publication, verify_published_release requires the signatures of the
        # release to name this run instead. A partial list still fails.
        return []
    missing = sorted(set(limits) - set(found))
    if missing:
        raise CheckError("The signed artifact run is missing required artifacts: "
                         + ", ".join(missing))
    return [found[name] for name in limits]


def tag_ref(gh, revision, directory, tag=None):
    name = installer.release_tag(revision, tag)
    data = json.loads(api(gh, "repos/" + REPOSITORY + "/git/matching-refs/tags/" + name, directory),
                      object_pairs_hook=verification.unique_object)
    if not isinstance(data, list):
        raise CheckError("The tag reference list is invalid")
    # matching-refs matches by prefix: only the ref of exactly this name counts.
    return [ref for ref in data if isinstance(ref, dict) and ref.get("ref") == "refs/tags/" + name]


def attested_runs(gh, path, revision, bundle=None):
    """Return the (run, attempt) pairs whose signatures authenticate one file."""
    try:
        # The installer's signer policy. Without a bundle, GitHub CLI reads the
        # attestation store of the repository. With the release bundle, it
        # reads what a consumer reads.
        raw = verification.authenticate(gh, path, bundle, revision,
                                        verification.verifier_environment())
    except CheckError:
        raise CheckError("No signature authenticates " + path.name + " at the source commit"
                         + ("" if bundle is None else " in the release bundle")) from None
    results = json.loads(raw, object_pairs_hook=verification.unique_object)
    if not isinstance(results, list) or not results:
        raise CheckError("The signature verification result for " + path.name + " is invalid")
    runs = set()
    for result in results:
        outcome = result.get("verificationResult") if isinstance(result, dict) else None
        signature = outcome.get("signature") if isinstance(outcome, dict) else None
        certificate = signature.get("certificate") if isinstance(signature, dict) else None
        if not isinstance(certificate, dict):
            raise CheckError("A signature of " + path.name + " has no certificate")
        if certificate.get("sourceRepositoryDigest") != revision:
            raise CheckError("A signature of " + path.name + " names another commit")
        invocation = certificate.get("runInvocationURI")
        match = (RUN_INVOCATION.fullmatch(invocation)
                 if isinstance(invocation, str) else None)
        if match is None:
            raise CheckError("A signature of " + path.name + " does not name its signing run")
        runs.add((int(match.group(1)), int(match.group(2))))
    return runs


def release_decision(gh, revision, stage):
    """The release decision attested at exactly the commit, for the record: passed True or False, or None when
    none is attested. A signature that names another commit or another predicate type still fails."""
    # The subject of the decision is the commit ID. The file holds exactly its
    # bytes, so its SHA-256 is the subject digest that GitHub CLI verifies.
    subject = stage / "release-decision-subject"
    subject.write_bytes(revision.encode())
    try:
        raw = verification.authenticate_subject(
            gh, subject, None, revision, verification.verifier_environment(), REPOSITORY,
            DECISION_WORKFLOW, verification.REFERENCE, predicate=DECISION_PREDICATE)
    except CheckError:
        # The release gate is information only (D1): with no decision attested, qualification records that.
        return {"predicate_type": DECISION_PREDICATE, "commit": revision, "kind": "release", "passed": None,
                "note": "No release decision is attested at the commit; since 2026-12-18 it is information only (D1)."}
    results = json.loads(raw, object_pairs_hook=verification.unique_object)
    if not isinstance(results, list) or not results:
        raise CheckError("The release decision verification result is invalid")
    for result in results:
        outcome = result.get("verificationResult") if isinstance(result, dict) else None
        signature = outcome.get("signature") if isinstance(outcome, dict) else None
        certificate = signature.get("certificate") if isinstance(signature, dict) else None
        statement = outcome.get("statement") if isinstance(outcome, dict) else None
        if not isinstance(certificate, dict) or not isinstance(statement, dict):
            raise CheckError("A release decision signature has no certificate or statement")
        if certificate.get("sourceRepositoryDigest") != revision:
            raise CheckError("A release decision signature names another commit")
        if statement.get("predicateType") != DECISION_PREDICATE:
            raise CheckError("A release decision statement has another predicate type")
        predicate = statement.get("predicate")
        if (isinstance(predicate, dict) and predicate.get("commit") == revision
                and predicate.get("kind") == "release" and predicate.get("passed") is True):
            return {"predicate_type": DECISION_PREDICATE,
                    "signer": "https://github.com/" + REPOSITORY + "/" + DECISION_WORKFLOW
                    + "@" + verification.REFERENCE,
                    "commit": revision, "kind": "release", "passed": True}
    return {"predicate_type": DECISION_PREDICATE, "commit": revision, "kind": "release", "passed": False,
            "note": "The release decision attested at the commit did not pass; since 2026-12-18 it is information only (D1)."}


def qualify(revision, output, gh, verify_release=False, tag=None):
    if not re.fullmatch(r"[0-9a-f]{40}", revision):
        raise CheckError("Select a full lowercase source commit ID")
    if not gh.is_absolute() or not gh.is_file() or not os.access(gh, os.X_OK):
        raise CheckError("Select an installed GitHub CLI by its absolute path")
    output = output.absolute()
    recorded = None
    if verify_release and output.is_dir() and not output.is_symlink():
        # A result folder of an earlier run for the commit: verification reads its qualification record and checks
        # the published release against it (ST-DIS-PO04). It writes the verified release beside the record.
        recorded = qualification_record(output, revision, tag)
    elif output.exists() or output.is_symlink() or not output.parent.is_dir():
        raise CheckError("The result directory must be new and its parent must exist")
    # The checks run on main proves the commit: checks.yml runs on push for main only, not for a tag.
    branches = list(CHECKS_BRANCHES)
    with tempfile.TemporaryDirectory(prefix=".stego-qualification-", dir=output.parent) as temporary:
        stage = Path(temporary)
        decision = release_decision(gh, revision, stage)
        runs = runs_at(gh, revision, stage)
        checks = select_run(runs, CHECKS_WORKFLOW, branches, "compiler checks")
        release = None
        if verify_release:
            if recorded is not None:
                verify_against_record(gh, revision, stage, recorded, tag)
            # A published release names its signed artifact run in its
            # signatures. Another successful run at the commit is not it.
            release = verify_published_release(gh, revision, stage, tag)
            if recorded is not None and release["signing_run"] != recorded["release"]["signing_run"]:
                raise CheckError("The signatures of " + installer.release_tag(revision, tag) + " name another signed artifact run"
                                 " than the qualification record")
            signer = release["signing_run"]
            artifact = select_run(runs, ARTIFACT_WORKFLOW, CHECKS_BRANCHES,
                                  "signed artifact", signer["id"])
            if artifact["run_attempt"] != signer["attempt"]:
                raise CheckError("The release was signed by attempt " + str(signer["attempt"])
                                 + " of CI run " + str(artifact["id"])
                                 + ", not by its successful attempt")
        else:
            artifact = select_run(runs, ARTIFACT_WORKFLOW, CHECKS_BRANCHES,
                                  "signed artifact")
        checks_jobs, checks_names = run_jobs(gh, checks, stage)
        checks_result = require_jobs(checks_jobs, checks_names, CHECKS_JOB_NAMES,
                                     checks["id"])
        artifact_jobs, artifact_names = run_jobs(gh, artifact, stage)
        artifact_result = require_jobs(artifact_jobs, artifact_names,
                                       ARTIFACT_JOB_NAMES, artifact["id"])
        # An empty list is expiry only when the retention time has passed since
        # the run; earlier, it is a deletion or a fault, and it fails.
        removable = verify_release and run_age(artifact) > ARTIFACT_RETENTION
        artifacts = require_artifacts(run_artifacts(gh, artifact, stage), revision,
                                      artifact["id"], require_current=not verify_release,
                                      removable=removable)
        if not verify_release:
            refs = tag_ref(gh, revision, stage, tag)
            if refs:
                raise CheckError("The compiler tag already exists; never replace a release")
        result = {
            "format": 1,
            "mode": "verify-release" if verify_release else "prepare",
            "repository": REPOSITORY,
            "source_revision": revision,
            "release_decision": decision,
            "compiler_checks": {
                "run_id": checks["id"], "event": checks["event"],
                "head_branch": checks["head_branch"], "conclusion": checks["conclusion"],
                "jobs": checks_result},
            "signed_artifact": {
                "run_id": artifact["id"], "run_attempt": artifact["run_attempt"],
                "event": artifact["event"],
                "head_branch": artifact["head_branch"], "conclusion": artifact["conclusion"],
                "jobs": artifact_result, "artifacts": artifacts,
                "artifacts_retained": bool(artifacts)},
            "release": release,
            "downloaded_compiler_executed": False,
        }
        if recorded is not None:
            result["qualification_record"] = recorded["sha256"]
            # The record of an earlier run stays as it is; a second verified release record is never replaced.
            with (output / VERIFIED_RELEASE).open("x") as stream:
                stream.write(json.dumps(result, indent=2) + "\n")
            return result
        output.mkdir(mode=0o700)
        (output / "qualification.json").write_text(json.dumps(result, indent=2) + "\n")
        return result


QUALIFICATION_RECORD = "qualification.json"
VERIFIED_RELEASE = "verified-release.json"
RECORD_LIMIT = 1 << 20


def qualification_record(folder, revision, tag=None):
    """Read the qualification record that an earlier run for the commit wrote into the result folder."""
    path = folder / QUALIFICATION_RECORD
    if path.is_symlink() or not path.is_file():
        raise CheckError("The result folder holds no qualification record " + QUALIFICATION_RECORD
                         + "; verification needs the record of the qualified release")
    if (folder / VERIFIED_RELEASE).exists() or (folder / VERIFIED_RELEASE).is_symlink():
        raise CheckError("The result folder already holds a verified release record " + VERIFIED_RELEASE)
    data = path.read_bytes()
    if len(data) > RECORD_LIMIT:
        raise CheckError("The qualification record is too large")
    try:
        record = json.loads(data, object_pairs_hook=verification.unique_object)
    except ValueError:
        raise CheckError("The qualification record is not valid JSON") from None
    if not isinstance(record, dict) or record.get("format") != 1 or record.get("repository") != REPOSITORY:
        raise CheckError("The qualification record has another format or repository")
    if record.get("source_revision") != revision:
        raise CheckError("The qualification record is for another commit than " + revision)
    release = record.get("release")
    # Only a record that names the published release holds the asset digests to verify against. A record that a
    # prepare run wrote before publication names none, and verification never skips the asset check.
    if record.get("mode") != "verify-release" or not isinstance(release, dict):
        raise CheckError("The qualification record names no published release, so it holds no asset digests"
                         " to verify the release against")
    assets = release.get("assets")
    signing = release.get("signing_run")
    verified = release.get("verified")
    artifact = verified.get("artifact") if isinstance(verified, dict) else None
    if (release.get("tag_name") != installer.release_tag(revision, tag) or not isinstance(assets, dict)
            or sorted(assets) != sorted(installer.ASSETS)
            or not all(isinstance(d, str) and re.fullmatch(r"sha256:[0-9a-f]{64}", d) for d in assets.values())
            or not isinstance(signing, dict) or sorted(signing) != ["attempt", "id"]
            or not all(type(v) is int and v > 0 for v in signing.values())
            or not isinstance(artifact, dict) or not isinstance(artifact.get("sha256"), str)
            or not re.fullmatch(r"[0-9a-f]{64}", artifact["sha256"])):
        raise CheckError("The qualification record of the release is incomplete")
    return {"release": {"tag_name": release["tag_name"], "assets": dict(assets), "signing_run": dict(signing),
                        "compiler_sha256": artifact["sha256"]},
            "sha256": "sha256:" + hashlib.sha256(data).hexdigest()}


def verify_against_record(gh, revision, stage, recorded, release_tag=None):
    """Check the tag, each asset digest and the notes of the published release against its qualification record."""
    tag = recorded["release"]["tag_name"]
    refs = tag_ref(gh, revision, stage, release_tag)
    target = refs[0].get("object") if len(refs) == 1 and isinstance(refs[0], dict) else None
    if (not isinstance(target, dict) or target.get("type") != "commit"
            or target.get("sha") != revision):
        raise CheckError("The tag " + tag + " does not point at " + revision
                         + ", the commit of the qualification record")
    raw = api(gh, "repos/" + REPOSITORY + "/releases/tags/" + tag, stage)
    record = json.loads(raw, object_pairs_hook=verification.unique_object)
    published = installer.release_assets(record, revision, release_tag)
    for name in sorted(installer.ASSETS):
        if published[name]["digest"] != recorded["release"]["assets"][name]:
            raise CheckError("The asset " + name + " of " + tag + " has the digest " + published[name]["digest"]
                             + ", and the qualification record holds " + recorded["release"]["assets"][name])
    notes = record.get("body")
    if not isinstance(notes, str) or not 0 < len(notes) <= RELEASE_NOTES_LIMIT:
        raise CheckError("The release notes of " + tag + " are missing")
    if recorded["release"]["compiler_sha256"] not in notes:
        raise CheckError("The release notes of " + tag + " do not hold the compiler digest "
                         + recorded["release"]["compiler_sha256"] + " of the qualification record")
    if str(recorded["release"]["signing_run"]["id"]) not in notes:
        raise CheckError("The release notes of " + tag + " do not hold the signed artifact run "
                         + str(recorded["release"]["signing_run"]["id"]) + " of the qualification record")


def require_named_release(build_record, tag):
    """Require that the signed build record holds the release as the version that the program reports. The build job ran
    the program for that record; qualification reads the record and never runs the downloaded program."""
    record = json.loads(build_record, object_pairs_hook=verification.unique_object)
    identity = record.get("version") if isinstance(record, dict) else None
    reported = identity.get("version") if isinstance(identity, dict) else None
    semver = installer.SEMVER_TAG.fullmatch(tag)
    unnamed = semver is None or tuple(int(part) for part in semver.groups()) <= LAST_UNNAMED_RELEASE
    if reported != tag and not (unnamed and reported == control.NO_RELEASE):
        raise CheckError("The signed build record says that the program reports the version " + json.dumps(reported)
                         + ", and the release is " + tag)
    return reported


def verify_published_release(gh, revision, stage, tag=None):
    refs = tag_ref(gh, revision, stage, tag)
    if len(refs) != 1:
        raise CheckError("The compiler release tag must exist exactly once")
    target = refs[0].get("object") if isinstance(refs[0], dict) else None
    if (not isinstance(target, dict) or target.get("type") != "commit"
            or target.get("sha") != revision):
        raise CheckError("The compiler tag does not point at the source commit")
    # Download and authenticate the published release exactly as a consumer does.
    package = stage / "release-verification"
    verified = installer.install(revision, package, gh, tag=tag)
    raw = api(gh, "repos/" + REPOSITORY + "/releases/tags/" + installer.release_tag(revision, tag), stage)
    record = json.loads(raw, object_pairs_hook=verification.unique_object)
    assets = installer.release_assets(record, revision, tag)
    binary_digest = "sha256:" + verified["artifact"]["sha256"]
    build_digest = "sha256:" + verified["build_record_sha256"]
    if assets[BINARY]["digest"] != binary_digest:
        raise CheckError("The release compiler digest differs from the verified bytes")
    if assets["build.json"]["digest"] != build_digest:
        raise CheckError("The release build record digest differs from the verified bytes")
    reported = require_named_release((package / "build.json").read_bytes(), installer.release_tag(revision, tag))
    # Run artifacts expire. The signatures name the run and the attempt that
    # signed these bytes. The release bundle is what a consumer verifies, and
    # it must name one signing run for both files.
    signers = attested_runs(gh, package / BINARY, revision, package / "provenance.jsonl")
    if len(signers) != 1:
        raise CheckError("The release bundle must name exactly one signing run")
    signer = next(iter(signers))
    if signer not in attested_runs(gh, package / "build.json", revision,
                                   package / "provenance.jsonl"):
        raise CheckError("The signature of build.json in the release bundle"
                         " does not name the signed artifact run")
    # The attestation store is checked too: GitHub lets an owner delete an
    # attestation, and a deletion is a revocation that the bundle cannot show.
    for name in [BINARY, "build.json"]:
        if signer not in attested_runs(gh, package / name, revision):
            raise CheckError("The signature of " + name + " in the attestation store"
                             " does not name the signed artifact run")
    notes = record.get("body")
    if not isinstance(notes, str) or not 0 < len(notes) <= RELEASE_NOTES_LIMIT:
        raise CheckError("The release record must retain its evidence notes")
    if str(signer[0]) not in notes:
        raise CheckError("The release notes do not retain the signed artifact run")
    if verified["artifact"]["sha256"] not in notes:
        raise CheckError("The release notes do not retain the compiler digest")
    return {
        "id": record["id"], "tag_name": record["tag_name"],
        "immutable": record["immutable"], "reported_version": reported,
        "assets": {name: assets[name]["digest"] for name in assets},
        "notes_retain_signed_artifact_run": True,
        "notes_retain_compiler_sha256": True,
        "signatures_name_signed_artifact_run": signer[0],
        "signing_run": {"id": signer[0], "attempt": signer[1]},
        "verified": verified,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--revision", required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--gh", type=Path, required=True)
    parser.add_argument("--tag", help="the release tag, vX.Y.Z (default: compiler-<revision>)")
    parser.add_argument("--verify-release", action="store_true",
                        help="Verify an already published release instead of a candidate; with an existing"
                        " result folder, verify it against the qualification record in that folder")
    args = parser.parse_args()
    def interrupted(_number, _frame):
        raise CheckError("Compiler release qualification was interrupted")
    signal.signal(signal.SIGTERM, interrupted)
    signal.signal(signal.SIGINT, interrupted)
    os.umask(0o077)
    print(json.dumps(qualify(args.revision, args.output, args.gh,
                             verify_release=args.verify_release, tag=args.tag), indent=2))


if __name__ == "__main__":
    try:
        main()
    except (CheckError, OSError, ValueError, TypeError, AttributeError,
            subprocess.TimeoutExpired) as error:
        raise SystemExit(str(error)) from None
