#!/usr/bin/env python3
"""Check that sdlc-signed-pass.py accepts only a verified signed pass of the exact tree (ST-ASR-UC02-R10): a good
signature of a pinned signer, a bad or unknown one, another tree, repository or settings, a wrong signer, a failing
outcome and a missing attestation; that it fetches with the job's GitHub OIDC token; and that the signed-pass
workflow keeps the shape of CI's one required check."""

import base64
import contextlib
import hashlib
import http.server
import importlib.util
import io
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import threading
import unittest
import urllib.parse

import yaml


spec = importlib.util.spec_from_file_location("signedpass", Path(__file__).with_name("sdlc-signed-pass.py"))
signedpass = importlib.util.module_from_spec(spec)
spec.loader.exec_module(signedpass)

ROOT = Path(__file__).resolve().parent.parent
REPO = "910-software-solutions/stego"
TREE = "4b825dc642cb6eb9a060e54bf8d69288fbee4904"
OTHER_TREE = "1111111111111111111111111111111111111111"
ITEM = "01a23f60-1111-7aaa-8bbb-0123456789ab"
OTHER_ITEM = "01a23f61-2222-7ccc-8ddd-0123456789cd"
SETTINGS = """schema: sdlc.settings/1
repo: 910-software-solutions/stego
checks_run_in: cluster
checks:
  - id: build
    run: go build ./...
  - id: unit
    run: go test ./...
"""


def openssl(*arguments, data=None):
    return subprocess.run(["openssl", *arguments], check=True, capture_output=True, input=data, timeout=30).stdout


class Fixture:
    """A folder with settings, signer keys and attestations, as Cockpit would serve them."""

    def __init__(self, folder, run_in="cluster"):
        self.folder = Path(folder)
        self.settings = self.folder / "sdlc.yaml"
        self.settings.write_text(SETTINGS.replace("cluster", run_in))
        self.digest = "sha256:" + hashlib.sha256(self.settings.read_bytes()).hexdigest()
        self.keys = {}
        self.run_in = run_in
        self.signers = []
        self.cockpit = None
        self.attestations = []

    def key(self, signer, version=1, valid_from="2026-12-04T00:00:00Z", valid_to=None, keyid=None, listed=True,
            revoked=False):
        private = self.folder / f"{signer}-{version}.pem"
        openssl("genpkey", "-algorithm", "ed25519", "-out", str(private))
        public = openssl("pkey", "-in", str(private), "-pubout").decode()
        keyid = keyid or f"openbao:transit/sdlc-{signer}:v{version}"
        self.keys[keyid] = private
        if listed:
            self.signers.append({"signer": signer, "keyid": keyid, "alg": "ed25519", "public_key_pem": public,
                                 "valid_from": valid_from, "valid_to": valid_to, "revoked": revoked})
        return keyid

    def statement(self, **changes):
        statement = {"schema": "sdlc.attestation/1", "repo": REPO, "tree": TREE, "commit": "9" * 40,
                     "scope": "batch", "batch": "stego-2026-12-04-03", "work_items": [ITEM, OTHER_ITEM],
                     "agent": "stego-engineer:subagent:7c1d", "session": "agent:stego-engineer:subagent:7c1d",
                     "signer": "conveyor-batch", "checks_run_in": self.run_in, "settings_digest": self.digest, "lifecycle_version": "2.40.0",
                     "checks": [{"id": "build", "result": "pass"}, {"id": "unit", "result": "pass"}],
                     "outcome": "pass", "started_at": "2026-12-04T05:10:02Z", "finished_at": "2026-12-04T05:35:11Z"}
        statement.update(changes)
        return statement

    def sign(self, keyid, payload, signing_key=None):
        message = signedpass.pae(signedpass.PAYLOAD_TYPE, payload)
        source = self.folder / "message"
        source.write_bytes(message)
        signature = openssl("pkeyutl", "-sign", "-inkey", str(signing_key or self.keys[keyid]), "-rawin", "-in",
                            str(source))
        return {"keyid": keyid, "sig": base64.b64encode(signature).decode()}

    def attest(self, keyid, name="01a23f70-5555-7eee-8fff-0123456789ef", tamper=None, signing_key=None,
               **changes):
        payload = json.dumps(self.statement(**changes)).encode()
        signature = self.sign(keyid, payload, signing_key)
        if tamper:
            payload = tamper(payload)
        self.attestations.append({"id": name, "repo": REPO, "tree": TREE, "outcome": "pass", "envelope": {
            "payloadType": signedpass.PAYLOAD_TYPE, "payload": base64.b64encode(payload).decode(),
            "signatures": [signature]}})

    def write(self):
        (self.folder / "signers.json").write_text(json.dumps({"signers": self.signers}))
        cockpit = self.signers if self.cockpit is None else self.cockpit
        (self.folder / "cockpit.json").write_text(json.dumps({"signers": cockpit}))
        (self.folder / "attestations.json").write_text(json.dumps({"attestations": self.attestations}))

    def verify(self, tree=TREE, repo=REPO):
        self.write()
        return signedpass.verify(repo, tree, self.settings, self.folder / "signers.json",
                                 self.folder / "cockpit.json", self.folder / "attestations.json")

    def main(self, tree=TREE):
        self.write()
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = signedpass.main(["verify", "--repo", REPO, "--tree", tree, "--settings", str(self.settings),
                                    "--pinned", str(self.folder / "signers.json"), "--signers",
                                    str(self.folder / "cockpit.json"), "--attestations",
                                    str(self.folder / "attestations.json"), "--report",
                                    str(self.folder / "report.json")])
        return code, out.getvalue(), err.getvalue()


class GoodPass(unittest.TestCase):
    def test_batch_pass_signed_by_conveyor_is_accepted(self):
        with self.subTest("ST-ASR-UC02-R10-T01 a verified signed pass of the exact tree is accepted"):
            with tempfile.TemporaryDirectory() as folder:
                fixture = Fixture(folder)
                fixture.attest(fixture.key("conveyor-batch"))
                code, out, _ = fixture.main()
                self.assertEqual(code, 0, out)
                self.assertIn("signed by conveyor-batch", out)
                self.assertIn(ITEM, out)
                report = json.loads((fixture.folder / "report.json").read_text())
                self.assertTrue(report["signed_pass"])
                self.assertEqual(report["attestation"]["agent"], "stego-engineer:subagent:7c1d")

    def test_local_pass_rotated_key_and_pass_after_a_fail(self):
        with self.subTest("ST-ASR-UC02-R10-T01 a verified signed pass of the exact tree is accepted: a local pass,"
                          " an old key version within its validity, a pass listed after a failing run"):
            with tempfile.TemporaryDirectory() as folder:
                fixture = Fixture(folder)
                old = fixture.key("conveyor-batch", 1, valid_to="2026-12-04T06:00:00Z")
                fixture.key("conveyor-batch", 2, valid_from="2026-12-04T06:00:00Z")
                fixture.attest(old, name="fail", outcome="fail",
                               checks=[{"id": "build", "result": "pass"}, {"id": "unit", "result": "fail"}])
                fixture.attest(old, name="local", scope="local", batch=None, work_items=[ITEM])
                verdict = fixture.verify()
                self.assertTrue(verdict["signed_pass"], verdict)
                self.assertEqual(verdict["attestation"]["id"], "local")

    def test_gateway_signs_a_local_pass_of_a_workspace_repository(self):
        with self.subTest("ST-ASR-UC02-R10-T01 a verified signed pass of the exact tree is accepted: the gateway's"
                          " local pass when checks run in the workspace"):
            with tempfile.TemporaryDirectory() as folder:
                fixture = Fixture(folder, run_in="workspace")
                fixture.attest(fixture.key("gateway"), scope="local", batch=None, work_items=[ITEM],
                               signer="gateway")
                fixture.attest(fixture.key("gateway", 2), name="batch", signer="gateway")
                self.assertTrue(fixture.verify()["signed_pass"])


class OptionalAndSpelling(unittest.TestCase):
    def test_optional_check_listed_as_skipped_and_sdlc_signer_spelling(self):
        with self.subTest("ST-ASR-UC02-R10-T01 a verified signed pass of the exact tree is accepted: an optional"
                          " check listed as skipped, the signer spelled sdlc-conveyor-batch"):
            with tempfile.TemporaryDirectory() as folder:
                fixture = Fixture(folder)
                fixture.settings.write_text(SETTINGS + "  - id: design\n    run: make design\n    optional: true\n")
                fixture.digest = "sha256:" + hashlib.sha256(fixture.settings.read_bytes()).hexdigest()
                keyid = fixture.key("conveyor-batch")
                fixture.attest(keyid, name="both", skipped=[{"id": "design", "reason": "needs docker"}],
                               checks=[{"id": "build", "result": "pass"}, {"id": "unit", "result": "pass"},
                                       {"id": "design", "result": "pass"}])
                fixture.attest(keyid, name="required-skipped", skipped=[{"id": "unit", "reason": "x"}],
                               checks=[{"id": "build", "result": "pass"}])
                fixture.attest(keyid, name="skipped", signer="sdlc-conveyor-batch",
                               skipped=[{"id": "design", "reason": "needs docker"}])
                verdict = fixture.verify()
                self.assertTrue(verdict["signed_pass"], verdict)
                self.assertEqual(verdict["attestation"]["id"], "skipped")
                fixture.attestations = fixture.attestations[:2]
                self.assertEqual(fixture.verify()["problems"], [
                    "attestation both is no signed pass: checks design are both passed and skipped",
                    "attestation required-skipped is no signed pass: checks unit, design of the settings have no result"])


class BadSignature(unittest.TestCase):
    def test_bad_or_unknown_signature_is_refused(self):
        with self.subTest("ST-ASR-UC02-R10-T02 a bad signature or a key that is not pinned is refused"):
            with tempfile.TemporaryDirectory() as folder:
                fixture = Fixture(folder)
                keyid = fixture.key("conveyor-batch")
                unlisted = fixture.key("conveyor-batch", 7, listed=False)
                fixture.attest(keyid, name="tampered",
                               tamper=lambda payload: payload.replace(b'"stego-engineer', b'"other-engineer'))
                fixture.attest(keyid, name="other-key", signing_key=fixture.keys[unlisted])
                fixture.attest(unlisted, name="unlisted")
                stranger = fixture.key("stranger", keyid="openbao:transit/sdlc-stranger:v1")
                fixture.attest(stranger, name="stranger", signer="stranger")
                misnamed = fixture.key("conveyor-batch", keyid="openbao:transit/sdlc-gateway:v9")
                fixture.attest(misnamed, name="misnamed")
                code, out, _ = fixture.main()
                self.assertEqual(code, 1, out)
                self.assertIn("attestation tampered is no signed pass: the signature of key"
                              " openbao:transit/sdlc-conveyor-batch:v1 does not verify", out)
                self.assertIn("attestation other-key is no signed pass: the signature of key", out)
                self.assertIn("attestation unlisted is no signed pass: key openbao:transit/sdlc-conveyor-batch:v7"
                              " is not a key of a pinned signer", out)
                self.assertIn("Ignored signer entry: key openbao:transit/sdlc-stranger:v1 of unknown signer"
                              " stranger", out)
                self.assertIn("Ignored signer entry: key openbao:transit/sdlc-gateway:v9 is not a key id of signer"
                              " conveyor-batch", out)
                self.assertIn("::error::No signed pass of tree", out)

    def test_key_outside_its_validity_or_not_ed25519_is_refused(self):
        with self.subTest("ST-ASR-UC02-R10-T02 a bad signature or a key that is not pinned is refused: a retired"
                          " key, a key that is not ed25519"):
            with tempfile.TemporaryDirectory() as folder:
                fixture = Fixture(folder)
                retired = fixture.key("conveyor-batch", 1, valid_to="2026-12-04T05:00:00Z")
                fixture.attest(retired)
                rsa = fixture.folder / "rsa.pem"
                openssl("genpkey", "-algorithm", "rsa", "-pkeyopt", "rsa_keygen_bits:2048", "-out", str(rsa))
                fixture.signers.append({"signer": "conveyor-batch", "keyid": "openbao:transit/sdlc-conveyor-batch:v3",
                                        "alg": "ed25519", "public_key_pem": openssl("pkey", "-in", str(rsa),
                                                                                    "-pubout").decode(),
                                        "valid_from": "2026-12-04T00:00:00Z", "valid_to": None,
                                        "revoked": False})
                verdict = fixture.verify()
                self.assertFalse(verdict["signed_pass"])
                self.assertIn("outside the validity of key openbao:transit/sdlc-conveyor-batch:v1",
                              verdict["problems"][0])
                self.assertIn("key openbao:transit/sdlc-conveyor-batch:v3 is not an ed25519 key",
                              verdict["ignored_keys"])


class OtherTree(unittest.TestCase):
    def test_another_tree_repository_or_settings_is_refused(self):
        with self.subTest("ST-ASR-UC02-R10-T03 a pass of another tree, repository or settings is refused"):
            with tempfile.TemporaryDirectory() as folder:
                fixture = Fixture(folder)
                keyid = fixture.key("conveyor-batch")
                fixture.attest(keyid, name="tree", tree=OTHER_TREE)
                fixture.attest(keyid, name="repo", repo="910-software-solutions/cockpit")
                fixture.attest(keyid, name="settings", settings_digest="sha256:" + "0" * 64)
                fixture.attest(keyid, name="missing", checks=[{"id": "build", "result": "pass"}])
                verdict = fixture.verify()
                self.assertFalse(verdict["signed_pass"])
                self.assertEqual(verdict["problems"], [
                    f"attestation tree is no signed pass: it is for tree {OTHER_TREE}, not {TREE}",
                    "attestation repo is no signed pass: it is for repository 910-software-solutions/cockpit,"
                    f" not {REPO}",
                    f"attestation settings is no signed pass: it was made under settings sha256:{'0' * 64}, not"
                    f" this tree's {fixture.digest}",
                    "attestation missing is no signed pass: checks unit of the settings have no result"])

    def test_good_pass_does_not_count_for_another_tree(self):
        with self.subTest("ST-ASR-UC02-R10-T03 a pass of another tree, repository or settings is refused: the"
                          " head's tree differs"):
            with tempfile.TemporaryDirectory() as folder:
                fixture = Fixture(folder)
                fixture.attest(fixture.key("conveyor-batch"))
                code, out, _ = fixture.main(tree=OTHER_TREE)
                self.assertEqual(code, 1)
                self.assertIn(f"it is for tree {TREE}, not {OTHER_TREE}", out)


class WrongSigner(unittest.TestCase):
    def test_signer_that_may_not_sign_the_scope_is_refused(self):
        with self.subTest("ST-ASR-UC02-R10-T04 a signer that may not sign the pass is refused"):
            with tempfile.TemporaryDirectory() as folder:
                fixture = Fixture(folder)
                gateway = fixture.key("gateway")
                batch = fixture.key("conveyor-batch")
                fixture.attest(gateway, name="gateway-batch", signer="gateway")
                fixture.attest(gateway, name="gateway-local", signer="gateway", scope="local", batch=None,
                               work_items=[ITEM])
                fixture.attest(batch, name="claims-gateway", signer="gateway")
                fixture.attest(batch, name="local-two", scope="local", batch=None)
                verdict = fixture.verify()
                self.assertFalse(verdict["signed_pass"])
                self.assertEqual(verdict["problems"], [
                    "attestation gateway-batch is no signed pass: checks run in the cluster are signed by"
                    " conveyor-batch, not gateway",
                    "attestation gateway-local is no signed pass: checks run in the cluster are signed by"
                    " conveyor-batch, not gateway",
                    "attestation claims-gateway is no signed pass: its statement names signer gateway, but key"
                    " openbao:transit/sdlc-conveyor-batch:v1 signed it",
                    "attestation local-two is no signed pass: a local pass names one work item and no batch"])

    def test_statement_without_agent_or_full_work_item_ids_is_refused(self):
        with self.subTest("ST-ASR-UC02-R10-T04 a signer that may not sign the pass is refused: no agent named, a"
                          " short work item id"):
            with tempfile.TemporaryDirectory() as folder:
                fixture = Fixture(folder)
                keyid = fixture.key("conveyor-batch")
                fixture.attest(keyid, name="agent", agent="")
                fixture.attest(keyid, name="short", work_items=["01a23f60"])
                problems = fixture.verify()["problems"]
                self.assertEqual(problems, ["attestation agent is no signed pass: it names no agent",
                                            "attestation short is no signed pass: it does not name its work items"
                                            " by their full ids"])


class FailingOutcome(unittest.TestCase):
    def test_signed_fail_is_refused(self):
        with self.subTest("ST-ASR-UC02-R10-T05 a signed failing run is no pass"):
            with tempfile.TemporaryDirectory() as folder:
                fixture = Fixture(folder)
                keyid = fixture.key("conveyor-batch")
                fixture.attest(keyid, name="fail", outcome="fail",
                               checks=[{"id": "build", "result": "pass"}, {"id": "unit", "result": "fail"}])
                fixture.attest(keyid, name="claims-pass",
                               checks=[{"id": "build", "result": "pass"}, {"id": "unit", "result": "skipped"}])
                code, out, _ = fixture.main()
                self.assertEqual(code, 1)
                self.assertIn("attestation fail is no signed pass: its outcome is fail (failed: unit)", out)
                self.assertIn("attestation claims-pass is no signed pass: checks unit did not pass", out)


class MissingAttestation(unittest.TestCase):
    def test_tree_without_attestation_is_refused(self):
        with self.subTest("ST-ASR-UC02-R10-T06 a tree with no attestation is refused, and unreadable input exits 2"):
            with tempfile.TemporaryDirectory() as folder:
                fixture = Fixture(folder)
                fixture.key("conveyor-batch")
                code, out, _ = fixture.main()
                self.assertEqual(code, 1)
                self.assertIn(f"no attestation of tree {TREE}", out)
                self.assertFalse(json.loads((fixture.folder / "report.json").read_text())["signed_pass"])
                (fixture.folder / "attestations.json").write_text("not json")
                out, err = io.StringIO(), io.StringIO()
                with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                    code = signedpass.main(["verify", "--repo", REPO, "--tree", TREE, "--settings",
                                            str(fixture.settings), "--pinned", str(fixture.folder / "signers.json"),
                                            "--signers", str(fixture.folder / "cockpit.json"),
                                            "--attestations", str(fixture.folder / "attestations.json")])
                self.assertEqual(code, 2)
                self.assertIn("cannot be read", err.getvalue())


class Cockpit(http.server.BaseHTTPRequestHandler):
    """A local stand-in of Cockpit's signers and attestations endpoints and of GitHub's OIDC token endpoint."""
    seen = []

    def do_GET(self):
        url = urllib.parse.urlsplit(self.path)
        query = dict(urllib.parse.parse_qsl(url.query))
        Cockpit.seen.append((url.path, query, self.headers.get("Authorization")))
        if url.path == "/token":
            body = {"value": "oidc-" + query.get("audience", "")}
        elif url.path == "/v1/sdlc/signers":
            body = {"signers": []}
        elif url.path == "/v1/sdlc/attestations" and self.headers.get("Authorization") == "Bearer oidc-cockpit-sdlc":
            body = {"attestations": [], "as_of": "2026-12-04T05:36:00Z"}
        else:
            self.send_response(401)
            self.end_headers()
            return
        data = json.dumps(body).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.end_headers()
        self.wfile.write(data)

    def log_message(self, *arguments):
        pass


class Fetch(unittest.TestCase):
    def test_fetch_uses_the_oidc_token_for_cockpit(self):
        with self.subTest("ST-ASR-UC02-R10-T07 fetch reads the signers with no credential and the attestations"
                          " with the job's OIDC token for cockpit-sdlc"):
            server = http.server.HTTPServer(("127.0.0.1", 0), Cockpit)
            thread = threading.Thread(target=server.serve_forever, daemon=True)
            thread.start()
            Cockpit.seen = []
            try:
                base = f"http://127.0.0.1:{server.server_port}"
                environ = {"ACTIONS_ID_TOKEN_REQUEST_URL": f"{base}/token?api-version=2.0&audience=other",
                           "ACTIONS_ID_TOKEN_REQUEST_TOKEN": "request-token"}
                with tempfile.TemporaryDirectory() as folder:
                    signers, attestations = Path(folder, "s.json"), Path(folder, "a.json")
                    out = io.StringIO()
                    with contextlib.redirect_stdout(out):
                        code = signedpass.main(["fetch", "--cockpit", base, "--repo", REPO, "--tree", TREE,
                                                "--signers", str(signers), "--attestations", str(attestations)],
                                               environ)
                    self.assertEqual(code, 0)
                    self.assertEqual(json.loads(attestations.read_text())["attestations"], [])
                    self.assertNotIn("oidc-", out.getvalue())
                self.assertEqual(Cockpit.seen, [
                    ("/v1/sdlc/signers", {}, None),
                    ("/token", {"api-version": "2.0", "audience": "cockpit-sdlc"}, "Bearer request-token"),
                    ("/v1/sdlc/attestations", {"repo": REPO, "tree": TREE}, "Bearer oidc-cockpit-sdlc")])
                err = io.StringIO()
                with contextlib.redirect_stderr(err):
                    code = signedpass.main(["fetch", "--cockpit", base, "--repo", REPO, "--tree", TREE, "--signers",
                                            "s", "--attestations", "a"], {})
                self.assertEqual(code, 2)
                self.assertIn("id-token: write", err.getvalue())
            finally:
                server.shutdown()
                server.server_close()

    def test_fetch_refuses_plain_http_off_the_loopback(self):
        with self.subTest("ST-ASR-UC02-R10-T07 fetch reads the signers with no credential and the attestations"
                          " with the job's OIDC token for cockpit-sdlc: only https"):
            for cockpit in ["http://cockpit.jsksell.com", "ftp://x", "https://cockpit.jsksell.com?x=1"]:
                with self.assertRaises(signedpass.Unusable):
                    signedpass.address(cockpit, "/v1/sdlc/signers")
            self.assertEqual(signedpass.address("https://cockpit.jsksell.com", "/v1/sdlc/attestations",
                                                {"repo": REPO, "tree": TREE}),
                             f"https://cockpit.jsksell.com/v1/sdlc/attestations?repo=910-software-solutions%2Fstego"
                             f"&tree={TREE}")


PINNED = re.compile(r"^[^@\s]+@[0-9a-f]{40}$")


def steps_text(job):
    return "\n".join(str(step.get("run", "")) for step in job["steps"])


class Workflow(unittest.TestCase):
    def test_signed_pass_workflow_is_the_required_check(self):
        with self.subTest("ST-ASR-UC02-R10-T08 the signed-pass workflow runs the check from the base with an OIDC"
                          " token and no secret"):
            path = ROOT / ".github/workflows/sdlc-signed-pass.yml"
            text = path.read_text(encoding="utf-8")
            workflow = yaml.safe_load(text)
            triggers = workflow[True]
            self.assertEqual(list(triggers), ["pull_request_target"])
            self.assertEqual(triggers["pull_request_target"]["types"], ["opened", "synchronize", "reopened",
                                                                        "ready_for_review"])
            self.assertEqual(workflow["permissions"], {"contents": "read"})
            self.assertEqual(list(workflow["jobs"]), ["signed-pass"])
            job = workflow["jobs"]["signed-pass"]
            self.assertEqual(job["name"], "signed-pass")
            self.assertEqual(job["if"], "github.event.pull_request.draft == false")
            self.assertEqual(job["permissions"], {"contents": "read", "id-token": "write"})
            self.assertNotIn("secrets.", text)
            for step in job["steps"]:
                if "uses" in step:
                    self.assertRegex(step["uses"], PINNED)
                    self.assertEqual(step["with"]["persist-credentials"], False)
            run = steps_text(job)
            programs = re.findall(r"python3 -B (\S+)", run)
            self.assertEqual(programs, ["trusted/scripts/sdlc-signed-pass.py", "trusted/scripts/sdlc-signed-pass.py",
                                        "trusted/scripts/check-work-item-ids.py"])
            self.assertIn("--pinned trusted/.github/sdlc-signers.json", run)
            self.assertIn('--repo change --base "$BASE" --head "$HEAD"', run)
            self.assertEqual(job["steps"][0]["with"]["ref"], "${{ github.event.pull_request.base.sha }}")
            self.assertEqual(job["steps"][1]["with"]["ref"], "${{ github.event.pull_request.head.sha }}")


GIT_ENV = {"GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@example.invalid", "GIT_COMMITTER_NAME": "t",
           "GIT_COMMITTER_EMAIL": "t@example.invalid", "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": "/dev/null"}


class HeadCannotChangeTheGate(unittest.TestCase):
    def test_verifier_and_keys_of_the_head_have_no_effect(self):
        with self.subTest("ST-ASR-UC02-R10-T12 a change to the verifier or the pinned keys in the head has no effect"
                          " on the gate"):
            workflow = yaml.safe_load((ROOT / ".github/workflows/sdlc-signed-pass.yml").read_text(encoding="utf-8"))
            steps = {step.get("name"): step for step in workflow["jobs"]["signed-pass"]["steps"]}
            with tempfile.TemporaryDirectory() as folder:
                folder = Path(folder)
                fixture = Fixture(folder)
                fixture.key("conveyor-batch")
                # The head's own key signs a pass, and the head's verifier passes everything; neither may count.
                (folder / "forged").mkdir()
                forged = Fixture(folder / "forged")
                fixture.attest(forged.key("conveyor-batch"), signing_key=forged.keys["openbao:transit/sdlc-conveyor-batch:v1"])
                fixture.write()
                env = {**GIT_ENV, "PATH": os.pathsep.join([str(Path(sys.executable).parent), "/usr/bin", "/bin"])}
                git = lambda *a: subprocess.run(["git", *a], check=True, capture_output=True, text=True, env=env,
                                                timeout=30).stdout.strip()
                change = folder / "change"
                git("init", "-q", "-b", "main", str(change))
                (change / "scripts").mkdir()
                (change / ".github").mkdir()
                (change / "sdlc.yaml").write_text(fixture.settings.read_text())
                for name in ["sdlc-signed-pass.py", "check-work-item-ids.py"]:
                    (change / "scripts" / name).write_text((ROOT / "scripts" / name).read_text())
                (change / ".github" / "sdlc-signers.json").write_text((folder / "signers.json").read_text())
                git("-C", str(change), "add", "-A")
                git("-C", str(change), "commit", "-q", "-m", "base")
                base = git("-C", str(change), "rev-parse", "HEAD")
                git("clone", "-q", str(change), str(folder / "trusted"))
                for name in ["sdlc-signed-pass.py", "check-work-item-ids.py"]:
                    (change / "scripts" / name).write_text("import sys\nsys.exit(0)\n")
                (change / ".github" / "sdlc-signers.json").write_text(json.dumps({"signers": forged.signers}))
                git("-C", str(change), "commit", "-q", "-am", f"weaken the gate\n\nWork-Item: {ITEM}")
                head = git("-C", str(change), "rev-parse", "HEAD")
                runner = folder / "runner"
                runner.mkdir()
                (runner / "head-sdlc.yaml").write_text(fixture.settings.read_text())
                (runner / "signers.json").write_text((folder / "cockpit.json").read_text())
                (runner / "attestations.json").write_text((folder / "attestations.json").read_text())
                step_env = {**env, "REPO": REPO, "TREE": TREE, "RUNNER_TEMP": str(runner), "BASE": base,
                            "HEAD": head, "HEAD_REF": f"wi/{ITEM}"}
                verify = subprocess.run(["bash", "-e", "-c", steps["Verify the signed pass offline against the pinned"
                                                                  " keys"]["run"]], cwd=folder, env=step_env,
                                        capture_output=True, text=True, timeout=60)
                self.assertEqual(verify.returncode, 1, verify.stdout + verify.stderr)
                self.assertIn("the signature of key openbao:transit/sdlc-conveyor-batch:v1 does not verify",
                              verify.stdout)
                ids = subprocess.run(["bash", "-e", "-c", steps["Check that every commit names its work item"]["run"]],
                                     cwd=folder, env=step_env, capture_output=True, text=True, timeout=60)
                self.assertEqual(ids.returncode, 0, ids.stdout + ids.stderr)
                git("-C", str(change), "commit", "-q", "--allow-empty", "-m", "no work item")
                step_env["HEAD"] = git("-C", str(change), "rev-parse", "HEAD")
                ids = subprocess.run(["bash", "-e", "-c", steps["Check that every commit names its work item"]["run"]],
                                     cwd=folder, env=step_env, capture_output=True, text=True, timeout=60)
                self.assertEqual(ids.returncode, 1, ids.stdout + ids.stderr)


class PinnedKeys(unittest.TestCase):
    def test_only_pinned_keys_count_and_cockpit_only_cross_checks(self):
        with self.subTest("ST-ASR-UC02-R10-T09 only pinned keys count, and Cockpit's signers list is a cross-check"
                          " only"):
            with tempfile.TemporaryDirectory() as folder:
                fixture = Fixture(folder)
                pinned = fixture.key("conveyor-batch", 1)
                moved = fixture.key("conveyor-batch", 2)
                dropped = fixture.key("conveyor-batch", 3)
                fixture.cockpit = [dict(entry) for entry in fixture.signers]
                cockpit_only = Fixture(Path(folder))
                extra = cockpit_only.key("conveyor-batch", 4)
                fixture.keys[extra] = cockpit_only.keys[extra]
                fixture.cockpit.append(cockpit_only.signers[0])
                fixture.cockpit[1]["public_key_pem"] = fixture.signers[0]["public_key_pem"]
                fixture.cockpit[2]["revoked"] = True
                fixture.attest(extra, name="cockpit-only")
                fixture.attest(moved, name="moved")
                fixture.attest(dropped, name="revoked-by-cockpit")
                fixture.signers.append({"signer": "conveyor-batch", "keyid": "openbao:transit/sdlc-conveyor-batch:v5",
                                        "alg": "ed25519", "public_key_pem": fixture.signers[0]["public_key_pem"],
                                        "valid_from": "2026-12-04T00:00:00Z", "valid_to": None})
                verdict = fixture.verify()
                self.assertFalse(verdict["signed_pass"])
                self.assertEqual(verdict["problems"], [
                    "attestation cockpit-only is no signed pass: key openbao:transit/sdlc-conveyor-batch:v4 is not a"
                    " key of a pinned signer",
                    "attestation moved is no signed pass: key openbao:transit/sdlc-conveyor-batch:v2 is revoked",
                    "attestation revoked-by-cockpit is no signed pass: key openbao:transit/sdlc-conveyor-batch:v3 is"
                    " revoked"])
                self.assertIn("Cockpit lists key openbao:transit/sdlc-conveyor-batch:v4, which is not pinned; it does"
                              " not count", verdict["ignored_keys"])
                self.assertIn("Cockpit lists pinned key openbao:transit/sdlc-conveyor-batch:v2 with another public"
                              " key; it is refused", verdict["ignored_keys"])
                self.assertIn("Cockpit lists pinned key openbao:transit/sdlc-conveyor-batch:v3 as revoked, or does not"
                              " say it is not; it is refused", verdict["ignored_keys"])
                self.assertIn("key openbao:transit/sdlc-conveyor-batch:v5 does not say whether it is revoked",
                              verdict["ignored_keys"])
                fixture.attestations = []
                fixture.attest(pinned)
                self.assertTrue(fixture.verify()["signed_pass"])


class PlaceholderAndUnlisted(unittest.TestCase):
    def test_placeholder_and_key_cockpit_does_not_list_are_refused(self):
        with self.subTest("ST-ASR-UC02-R10-T09 only pinned keys count, and Cockpit's signers list is a cross-check"
                          " only: a placeholder, a key Cockpit does not list, Cockpit's entry without revoked"):
            with tempfile.TemporaryDirectory() as folder:
                fixture = Fixture(folder)
                first = fixture.key("conveyor-batch", 1)
                second = fixture.key("conveyor-batch", 2)
                third = fixture.key("conveyor-batch", 3)
                fixture.signers[0]["placeholder"] = True
                fixture.cockpit = [dict(fixture.signers[0]), dict(fixture.signers[2])]
                del fixture.cockpit[1]["revoked"]
                fixture.attest(first, name="placeholder")
                fixture.attest(second, name="unlisted")
                fixture.attest(third, name="no-revoked")
                verdict = fixture.verify()
                self.assertFalse(verdict["signed_pass"])
                self.assertIn(f"key {first} is a placeholder, so nothing it signs counts", verdict["ignored_keys"])
                self.assertIn(f"Cockpit does not list pinned key {second}; it is refused", verdict["ignored_keys"])
                self.assertIn(f"Cockpit lists pinned key {third} as revoked, or does not say it is not; it is"
                              " refused", verdict["ignored_keys"])
                self.assertEqual(len(verdict["problems"]), 3)
            pinned = json.loads((ROOT / ".github/sdlc-signers.json").read_text(encoding="utf-8"))
            self.assertEqual(signedpass.keys_of(pinned)[0], {})


class RevokedKey(unittest.TestCase):
    def test_revoked_key_is_refused_whatever_the_time(self):
        with self.subTest("ST-ASR-UC02-R10-T10 a revoked key is refused for every attestation, whatever its"
                          " finished_at"):
            with tempfile.TemporaryDirectory() as folder:
                fixture = Fixture(folder)
                keyid = fixture.key("conveyor-batch", revoked=True, valid_to="2026-12-05T00:00:00Z")
                fixture.attest(keyid, name="backdated", finished_at="2026-12-04T01:00:00Z")
                code, out, _ = fixture.main()
                self.assertEqual(code, 1)
                self.assertIn("attestation backdated is no signed pass: key openbao:transit/sdlc-conveyor-batch:v1 is"
                              " revoked", out)


class SignerOfWhereChecksRan(unittest.TestCase):
    def test_signer_must_match_checks_run_in(self):
        with self.subTest("ST-ASR-UC02-R10-T11 the signer must match where the checks ran, in the settings and in the"
                          " statement"):
            with tempfile.TemporaryDirectory() as folder:
                fixture = Fixture(folder)
                gateway = fixture.key("gateway")
                batch = fixture.key("conveyor-batch")
                fixture.attest(gateway, name="gateway", signer="gateway", scope="local", batch=None,
                               work_items=[ITEM])
                fixture.attest(batch, name="says-workspace", checks_run_in="workspace")
                fixture.attest(batch, name="says-nothing", checks_run_in=None)
                self.assertEqual(fixture.verify()["problems"], [
                    "attestation gateway is no signed pass: checks run in the cluster are signed by conveyor-batch,"
                    " not gateway",
                    "attestation says-workspace is no signed pass: its statement says checks_run_in workspace, but"
                    " the settings say cluster",
                    "attestation says-nothing is no signed pass: its statement says checks_run_in None, but the"
                    " settings say cluster"])
            with tempfile.TemporaryDirectory() as folder:
                fixture = Fixture(folder, run_in="workspace")
                fixture.attest(fixture.key("conveyor-batch"), name="cluster-key")
                self.assertEqual(fixture.verify()["problems"], [
                    "attestation cluster-key is no signed pass: checks run in the workspace are signed by gateway, not"
                    " conveyor-batch"])


if __name__ == "__main__":
    unittest.main()
