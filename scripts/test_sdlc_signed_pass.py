#!/usr/bin/env python3
"""Check STEGO's signed-pass check (ST-ASR-UC02-R10) and the nightly first-parent check (ST-ASR-UC02-R11): Cockpit's
shared verifier, vendored unchanged in scripts/sdlc/ and run as the workflows run it, against a local stand-in of
GitHub's API, GitHub's OIDC token endpoint and Cockpit, with throwaway ed25519 keys made by openssl; the upstream
tests on the vendored copies; scripts/sdlc-signed-pass.py verdict; and the shape and steps of the workflows."""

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
from unittest import mock
import urllib.parse

import yaml


spec = importlib.util.spec_from_file_location("signedpass", Path(__file__).with_name("sdlc-signed-pass.py"))
signedpass = importlib.util.module_from_spec(spec)
spec.loader.exec_module(signedpass)
verifier = signedpass.load()
VENDORED = Path(__file__).resolve().parent / "sdlc"
# The vendored fetch allows plain http only for a test's stub server, with this variable, and never in Actions.
TEST_HTTP = {"SDLC_TEST_ALLOW_HTTP": "1", "GITHUB_ACTIONS": "false"}

ROOT = Path(__file__).resolve().parent.parent
REPO = "910-software-solutions/stego"
TREE = "4b825dc642cb6eb9a060e54bf8d69288fbee4904"
OTHER_TREE = "1111111111111111111111111111111111111111"
HEAD = "9f2c1e0a7d3b5c8e1f4a6b9d0c2e5f7a8b1d3c6e"
ITEM = "01a23f60-1111-7aaa-8bbb-0123456789ab"
BATCH = "conveyor-batch"
GATEWAY = "gateway"
SETTINGS = b"""schema: sdlc.settings/1
repo: 910-software-solutions/stego
checks_run_in: cluster
checks:
  - id: build
    run: go build ./...
  - id: unit
    run: go test ./...
  - id: design
    run: make design
    optional: true
"""
GIT_ENV = {"GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@example.invalid", "GIT_COMMITTER_NAME": "t",
           "GIT_COMMITTER_EMAIL": "t@example.invalid", "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": os.devnull}


def openssl(*arguments):
    return subprocess.run(["openssl", *arguments], check=True, capture_output=True, timeout=30).stdout


class Stand_in(http.server.BaseHTTPRequestHandler):
    """GitHub's API and OIDC token endpoint, and Cockpit, as one local server. The test sets `world`."""
    world = {}
    seen = []

    def do_GET(self):
        url = urllib.parse.urlsplit(self.path)
        query = dict(urllib.parse.parse_qsl(url.query))
        auth = self.headers.get("Authorization")
        Stand_in.seen.append((self.server.server_port, url.path, query, auth))
        world = Stand_in.world
        redirect = world.get("redirect", {}).get(url.path)
        if redirect:
            self.send_response(302)
            self.send_header("Location", redirect)
            self.end_headers()
            return
        body = None
        if url.path == "/token" and auth == "bearer request-token":
            body = json.dumps({"value": "oidc-" + query.get("audience", "")}).encode()
        elif url.path == f"/repos/{REPO}/git/commits/{world.get('head')}":
            body = json.dumps({"tree": {"sha": world["tree"]}}).encode()
        elif url.path == f"/repos/{REPO}/contents/sdlc.yaml" and query.get("ref") == world.get("head"):
            body = world["settings"]
        elif url.path == "/v1/sdlc/signers":
            body = json.dumps({"signers": world["cockpit"]}).encode()
        elif url.path == "/v1/sdlc/attestations" and auth == "Bearer oidc-cockpit-sdlc":
            items = [a for a in world["attestations"] if a.get("tree", query.get("tree")) == query.get("tree")]
            body = json.dumps({"attestations": items}).encode()
        if body is None:
            self.send_response(404)
            self.end_headers()
            return
        self.send_response(200)
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *arguments):
        pass


@contextlib.contextmanager
def server():
    httpd = http.server.HTTPServer(("127.0.0.1", 0), Stand_in)
    thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    thread.start()
    try:
        yield f"http://127.0.0.1:{httpd.server_port}"
    finally:
        httpd.shutdown()
        httpd.server_close()


class Keys:
    """Throwaway ed25519 keys, pinned and listed by Cockpit, and signed attestations."""

    def __init__(self, folder):
        self.folder = Path(folder)
        self.private, self.pinned, self.cockpit = {}, {}, []

    def key(self, name="sdlc-conveyor-batch", version=1, pinned=True, listed=True, **entry):
        keyid = f"openbao:transit/{name}:v{version}"
        private = self.folder / f"{name}-{version}.pem"
        openssl("genpkey", "-algorithm", "ed25519", "-out", str(private))
        public = openssl("pkey", "-in", str(private), "-pubout").decode()
        self.private[keyid] = private
        if pinned:
            self.pinned[keyid] = dict(public_key_pem=public, **entry) if entry else public
        if listed:
            self.cockpit.append({"signer": name.removeprefix("sdlc-"), "keyid": keyid, "alg": "ed25519",
                                 "public_key_pem": public, "valid_from": "2026-12-04T00:00:00Z", "valid_to": None,
                                 "revoked": False})
        return keyid

    def statement(self, **changes):
        statement = {"schema": "sdlc.attestation/1", "repo": REPO, "tree": TREE, "scope": "item", "batch": None,
                     "work_items": [ITEM], "agent": "stego-engineer:subagent:7c1d", "signer": BATCH,
                     "checks_run_in": "cluster", "settings_digest": "sha256:" + hashlib.sha256(SETTINGS).hexdigest(),
                     "checks": [{"id": "build", "result": "pass"}, {"id": "unit", "result": "pass"},
                                {"id": "design", "result": "pass"}],
                     "outcome": "pass", "finished_at": "2026-12-04T05:35:11Z"}
        statement.update(changes)
        return {key: value for key, value in statement.items() if value is not ...}

    def attest(self, keyid, signing_key=None, tree=TREE, tamper=None, **changes):
        payload = json.dumps(self.statement(tree=tree, **changes)).encode()
        message = self.folder / "message"
        message.write_bytes(verifier.pae(verifier.PAYLOAD_TYPE, payload))
        signature = openssl("pkeyutl", "-sign", "-inkey", str(signing_key or self.private[keyid]), "-rawin", "-in",
                            str(message))
        if tamper:
            payload = tamper(payload)
        return {"tree": tree, "envelope": {"payloadType": verifier.PAYLOAD_TYPE,
                                           "payload": base64.b64encode(payload).decode(),
                                           "signatures": [{"keyid": keyid, "sig": base64.b64encode(signature).decode()}]}}

    def pinned_file(self):
        path = self.folder / "signers.pinned.json"
        self.folder.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps({"keys": self.pinned}))
        return path


# A job's environment: no GIT_CONFIG_* that sets git config, which the vendored guard refuses.
CLEAN_ENV = {"PATH": "/usr/bin:/bin", "TMPDIR": os.environ.get("TMPDIR", "/tmp"), **GIT_ENV}
PINNED_COCKPIT = "https://cockpit.jsksell.com"  # the URL whose sha256 the vendored COCKPIT_SHA256 pins


def vendored(name):
    """A vendored module, loaded once; first_parent_drift imports the same verify_signed_pass."""
    if name == "verify_signed_pass":
        return verifier
    if name not in sys.modules:
        spec = importlib.util.spec_from_file_location(name, VENDORED / f"{name}.py")
        module = importlib.util.module_from_spec(spec)
        sys.modules[name] = module
        spec.loader.exec_module(module)
    return sys.modules[name]


def run_vendored(name, environ, cwd=None):
    """Run a vendored script's main as its __main__ does, in this process, with only the given environment, and
    with COCKPIT_SHA256 pinning the test's stand-in tracker (as the upstream tests do), so the stand-in can answer.
    The pin itself is tested with the scripts run as the workflows run them (python -I), in CockpitAddress."""
    module = vendored(name)
    env = {"PATH": "/usr/bin:/bin", "TMPDIR": os.environ.get("TMPDIR", "/tmp"), **TEST_HTTP, **GIT_ENV, **environ}
    pin = hashlib.sha256(environ.get("SDLC_COCKPIT", "").encode()).hexdigest()
    prefix = {"verify_signed_pass": "No signed pass", "first_parent_drift": "First-parent check failed"}.get(name, name)
    out, cwd0 = io.StringIO(), os.getcwd()
    try:
        if cwd:
            os.chdir(cwd)
        with mock.patch.dict(os.environ, env, clear=True), mock.patch.object(verifier, "COCKPIT_SHA256", pin), \
                mock.patch.object(module, "COCKPIT_SHA256", pin, create=True), contextlib.redirect_stdout(out):
            try:
                code = module.main()
            except SystemExit as stop:
                code = stop.code
            except verifier.Refused as error:
                print(f"::error::{prefix}: {error}.")
                code = 1
            except Exception as error:  # noqa: BLE001 - as the vendored __main__ blocks
                print(f"::error::{prefix}: could not verify ({type(error).__name__}).")
                code = 1
    finally:
        os.chdir(cwd0)
    return code, out.getvalue()


def python(script, environ, cwd=None):
    """Run a script as the workflows do (python -I), with only the given environment: no pin is patched."""
    env = {"PATH": "/usr/bin:/bin", "TMPDIR": os.environ.get("TMPDIR", "/tmp"), **TEST_HTTP, **GIT_ENV, **environ}
    result = subprocess.run([sys.executable, "-I", str(script), *environ.get("_ARGS", [])], cwd=cwd,
                            env={k: v for k, v in env.items() if k != "_ARGS"}, capture_output=True, text=True,
                            timeout=120)
    return result.returncode, result.stdout + result.stderr


def gate(keys, attestations, settings=SETTINGS, tree=TREE, extra=None):
    """Run the vendored verify_signed_pass.py against the stand-in: (exit code, output, requests seen)."""
    with server() as base:
        Stand_in.world = {"head": HEAD, "tree": tree, "settings": settings, "cockpit": keys.cockpit,
                          "attestations": attestations, **(extra or {})}
        Stand_in.seen = []
        environ = {"SDLC_REPO": REPO, "SDLC_SHA": HEAD, "SDLC_COCKPIT": base, "GITHUB_API_URL": base,
                   "GITHUB_TOKEN": "github-token", "SDLC_PINNED_SIGNERS_FILE": str(keys.pinned_file()),
                   "ACTIONS_ID_TOKEN_REQUEST_URL": f"{base}/token?api-version=2.0",
                   "ACTIONS_ID_TOKEN_REQUEST_TOKEN": "request-token"}
        code, out = run_vendored("verify_signed_pass", environ)
        return code, out, list(Stand_in.seen)

class GoodPass(unittest.TestCase):
    def test_item_and_batch_passes_are_accepted(self):
        with self.subTest("ST-ASR-UC02-R10-T01 a verified signed pass of the exact tree is accepted"):
            with tempfile.TemporaryDirectory() as folder:
                keys = Keys(folder)
                keyid = keys.key()
                code, out, seen = gate(keys, [keys.attest(keyid)])
                self.assertEqual(code, 0, out)
                self.assertIn(f"Signed pass: {keyid} for stego-engineer:subagent:7c1d, work items {ITEM}, tree {TREE}",
                              out)
                batch = keys.attest(keyid, scope="batch", batch="stego-2026-12-04-03", base="a" * 40,
                                    commits=["b" * 40, HEAD])
                self.assertEqual(gate(keys, [batch])[0], 0)
                skipped = keys.attest(keyid, checks=[{"id": "build", "result": "pass"}, {"id": "unit", "result": "pass"}],
                                      skipped=[{"id": "design", "reason": "needs docker"}])
                self.assertEqual(gate(keys, [skipped])[0], 0)


class BadSignature(unittest.TestCase):
    def test_bad_signature_or_unpinned_key_is_refused(self):
        with self.subTest("ST-ASR-UC02-R10-T02 a bad signature or a key that is not pinned is refused"):
            with tempfile.TemporaryDirectory() as folder:
                keys = Keys(folder)
                keyid = keys.key()
                other = keys.key(version=2, pinned=False)
                tampered = keys.attest(keyid, tamper=lambda p: p.replace(b"stego-engineer", b"other-engineer"))
                forged = keys.attest(keyid, signing_key=keys.private[other])
                unpinned = keys.attest(other)
                code, out, _ = gate(keys, [tampered, forged, unpinned])
                self.assertEqual(code, 1)
                self.assertEqual(out.count(f"Not counted: bad signature for {keyid}"), 2, out)
                self.assertIn(f"Not counted: {other} is not a pinned key", out)
                self.assertIn(f"::error::No valid signed pass for tree {TREE}", out)


class OtherTree(unittest.TestCase):
    def test_another_tree_repository_or_settings_is_refused(self):
        with self.subTest("ST-ASR-UC02-R10-T03 a pass of another tree, repository or settings is refused"):
            with tempfile.TemporaryDirectory() as folder:
                keys = Keys(folder)
                keyid = keys.key()
                code, out, _ = gate(keys, [keys.attest(keyid, repo="910-software-solutions/cockpit"),
                                           keys.attest(keyid, settings_digest="sha256:" + "0" * 64),
                                           keys.attest(keyid, checks=[{"id": "build", "result": "pass"}])])
                self.assertEqual(code, 1)
                for reason in ["another repo", "made under other sdlc.yaml settings", "missing checks: design, unit"]:
                    self.assertIn(reason, out)
                code, out, _ = gate(keys, [keys.attest(keyid)], tree=OTHER_TREE)
                self.assertEqual(code, 1)
                self.assertIn(f"No valid signed pass for tree {OTHER_TREE}", out)
                misfiled = keys.attest(keyid)
                misfiled["tree"] = OTHER_TREE
                code, out, _ = gate(keys, [misfiled], tree=OTHER_TREE)
                self.assertIn("another tree", out)


class WrongSigner(unittest.TestCase):
    def test_signer_that_may_not_sign_is_refused(self):
        with self.subTest("ST-ASR-UC02-R10-T04 a signer that may not sign the pass is refused, the retired forms too"):
            with tempfile.TemporaryDirectory() as folder:
                keys = Keys(folder)
                batch = keys.key()
                gateway = keys.key("sdlc-gateway")
                cases = [keys.attest(gateway, signer=GATEWAY),
                         keys.attest(gateway, signer=GATEWAY, scope="batch", base="a" * 40, commits=[HEAD]),
                         keys.attest(batch, signer="sdlc-conveyor-batch"),
                         keys.attest(batch, scope="local"),
                         keys.attest(batch, scope="batch")]
                code, out, _ = gate(keys, cases)
                self.assertEqual(code, 1)
                self.assertIn(f"{gateway} does not sign item-scope checks run in the cluster", out)
                self.assertIn(f"{gateway} does not sign batch-scope checks run in the cluster", out)
                self.assertIn("signer and key differ", out)
                self.assertIn("another scope", out)
                self.assertIn("a batch-scope pass needs base and commits", out)


class FailingOutcome(unittest.TestCase):
    def test_signed_fail_is_refused(self):
        with self.subTest("ST-ASR-UC02-R10-T05 a signed failing run is no pass"):
            with tempfile.TemporaryDirectory() as folder:
                keys = Keys(folder)
                keyid = keys.key()
                failed = keys.attest(keyid, outcome="fail", checks=[{"id": "build", "result": "pass"},
                                                                   {"id": "unit", "result": "fail"}])
                code, out, _ = gate(keys, [failed])
                self.assertEqual(code, 1)
                self.assertIn("not a pass", out)
                self.assertIn("missing checks: design, unit", out)


class MissingAttestation(unittest.TestCase):
    def test_no_attestation_or_no_pinned_key_is_refused(self):
        with self.subTest("ST-ASR-UC02-R10-T06 a tree with no attestation, or no pinned key, is refused"):
            with tempfile.TemporaryDirectory() as folder:
                keys = Keys(folder)
                keys.key()
                code, out, _ = gate(keys, [])
                self.assertEqual(code, 1)
                self.assertIn(f"::error::No valid signed pass for tree {TREE}", out)
                keys.pinned = {}
                code, out, seen = gate(keys, [])
                self.assertEqual(code, 1)
                self.assertIn("no signer keys are pinned yet", out)
                self.assertEqual(seen, [], "an empty pinned list ends before any request")


class Transport(unittest.TestCase):
    def test_token_never_crosses_a_redirect(self):
        with self.subTest("ST-ASR-UC02-R10-T07 the OIDC token goes to Cockpit only, never across a redirect"):
            with tempfile.TemporaryDirectory() as folder, server() as elsewhere:
                keys = Keys(folder)
                keyid = keys.key()
                code, out, seen = gate(keys, [keys.attest(keyid)], extra={
                    "redirect": {"/v1/sdlc/attestations": f"{elsewhere}/stolen"}})
                self.assertEqual(code, 1)
                self.assertIn("could not verify (HTTPError)", out)
                port = int(elsewhere.rsplit(":", 1)[1])
                self.assertEqual([s for s in seen if s[0] == port], [], "the redirect target got no request")
                self.assertNotIn("oidc-", out)
                tokens = [s for s in seen if s[1] == "/token"]
                self.assertEqual([(s[2]["audience"], s[3]) for s in tokens], [("cockpit-sdlc", "bearer request-token")])
                cockpit = [s for s in seen if s[1] == "/v1/sdlc/attestations"]
                self.assertEqual([s[3] for s in cockpit], ["Bearer oidc-cockpit-sdlc"])

    def test_plain_http_is_refused_outside_a_test(self):
        with self.subTest("ST-ASR-UC02-R10-T07 the OIDC token goes to Cockpit only, never across a redirect: plain"
                          " http only for a test, never in Actions"):
            with tempfile.TemporaryDirectory() as folder:
                keys = Keys(folder)
                keyid = keys.key()
                for allow in [{"SDLC_TEST_ALLOW_HTTP": ""}, {"GITHUB_ACTIONS": "true"}]:
                    with mock.patch.dict(TEST_HTTP, allow):
                        code, out, seen = gate(keys, [keys.attest(keyid)])
                    self.assertEqual(code, 1, out)
                    self.assertIn("No signed pass", out)
                    self.assertEqual(seen, [], "nothing is fetched over plain http")

class CockpitCrossCheck(unittest.TestCase):
    def test_cockpit_can_refuse_a_pinned_key_but_never_add_one(self):
        with self.subTest("ST-ASR-UC02-R10-T09 only pinned keys count, and Cockpit's signers list is a cross-check"
                          " only"):
            with tempfile.TemporaryDirectory() as folder:
                keys = Keys(folder)
                unlisted = keys.key(version=1, listed=False)
                revoked = keys.key(version=2)
                moved = keys.key(version=3)
                cockpit_only = keys.key(version=4, pinned=False)
                keys.cockpit[0]["revoked"] = True
                keys.cockpit[1]["public_key_pem"] = keys.cockpit[2]["public_key_pem"]
                code, out, _ = gate(keys, [keys.attest(k) for k in (unlisted, revoked, moved, cockpit_only)])
                self.assertEqual(code, 1)
                self.assertIn(f"{unlisted} is not in Cockpit's signer list", out)
                self.assertIn(f"{revoked} is revoked in Cockpit's signer list", out)
                self.assertIn(f"Cockpit lists another public key for {moved}", out)
                self.assertIn(f"{cockpit_only} is not a pinned key", out)


class Revoked(unittest.TestCase):
    def test_revoked_key_and_a_keyid_written_twice_are_refused(self):
        with self.subTest("ST-ASR-UC02-R10-T10 a revoked key is refused whatever the time, and a keyid with a revoked"
                          " entry can't be revived by another"):
            with tempfile.TemporaryDirectory() as folder:
                keys = Keys(folder)
                keyid = keys.key(revoked=True, valid_from="2026-12-01T00:00:00Z", valid_to="2026-12-31T00:00:00Z")
                code, out, _ = gate(keys, [keys.attest(keyid)])
                self.assertEqual(code, 1)
                self.assertIn(f"{keyid} is revoked in the pinned list", out)
                good = keys.pinned[keyid]["public_key_pem"]
                pinned = keys.folder / "signers.pinned.json"
                text = ('{"keys": {"%s": {"public_key_pem": %s, "revoked": true}, "%s": %s}}'
                        % (keyid, json.dumps("not a key"), keyid, json.dumps(good)))
                with self.assertRaises(verifier.Refused) as refused:
                    verifier.read_pinned(text)
                self.assertIn("names a key twice", str(refused.exception))
                keys.pinned_file = lambda: (pinned.write_text(text), pinned)[1]
                code, out, seen = gate(keys, [keys.attest(keyid)])
                self.assertEqual(code, 1)
                self.assertIn("the pinned key list names a key twice", out)
                self.assertEqual(seen, [])


class SignerOfWhereChecksRan(unittest.TestCase):
    def test_signer_follows_checks_run_in_by_scope(self):
        with self.subTest("ST-ASR-UC02-R10-T11 the signer must match where the checks ran, by scope"):
            with tempfile.TemporaryDirectory() as folder:
                keys = Keys(folder)
                batch = keys.key()
                gateway = keys.key("sdlc-gateway")
                code, out, _ = gate(keys, [keys.attest(batch, checks_run_in="workspace"),
                                           keys.attest(batch, checks_run_in=...)])
                self.assertEqual(code, 1)
                self.assertEqual(out.count("item-scope pass for this repo needs 'cluster'"), 2, out)
                workspace = SETTINGS.replace(b"checks_run_in: cluster", b"checks_run_in: workspace")
                digest = "sha256:" + hashlib.sha256(workspace).hexdigest()
                item = keys.attest(gateway, signer=GATEWAY, checks_run_in="workspace", settings_digest=digest)
                self.assertEqual(gate(keys, [item], settings=workspace)[0], 0)
                wrong = keys.attest(batch, checks_run_in="workspace", settings_digest=digest)
                code, out, _ = gate(keys, [wrong], settings=workspace)
                self.assertIn(f"{batch} does not sign item-scope checks run in the workspace", out)
                batch_pass = keys.attest(batch, scope="batch", base="a" * 40, commits=[HEAD], settings_digest=digest)
                self.assertEqual(gate(keys, [batch_pass], settings=workspace)[0], 0)


PINNED = re.compile(r"^[^@\s]+@[0-9a-f]{40}$")


def workflow():
    return yaml.safe_load((ROOT / ".github/workflows/sdlc-signed-pass.yml").read_text(encoding="utf-8"))


def step(name):
    return next(s for s in workflow()["jobs"]["signed-pass"]["steps"] if s.get("name") == name)


def run_step(name, folder, environ):
    env = {"PATH": os.pathsep.join([str(Path(sys.executable).parent), "/usr/bin", "/bin"]), **GIT_ENV, **environ}
    return subprocess.run(["bash", "-e", "-c", step(name)["run"]], cwd=folder, env=env, capture_output=True,
                          text=True, timeout=120)


class Workflow(unittest.TestCase):
    def test_signed_pass_workflow_shape(self):
        with self.subTest("ST-ASR-UC02-R10-T08 the signed-pass workflow runs the default branch's verifier with an"
                          " OIDC token and no secret"):
            text = (ROOT / ".github/workflows/sdlc-signed-pass.yml").read_text(encoding="utf-8")
            flow = workflow()
            self.assertEqual(flow[True], {"pull_request_target": {"types": [
                "opened", "synchronize", "reopened", "ready_for_review", "edited"]}})
            self.assertEqual(flow["permissions"], {"contents": "read"})
            self.assertEqual(list(flow["jobs"]), ["signed-pass"])
            job = flow["jobs"]["signed-pass"]
            self.assertEqual(job["name"], "signed-pass")
            self.assertNotIn("if", job)
            self.assertEqual(job["permissions"], {"contents": "read", "id-token": "write"})
            self.assertNotIn("secrets.", text)
            self.assertIn("NOT YET A REQUIRED CHECK", text)
            checkouts = [s for s in job["steps"] if "uses" in s]
            for s in checkouts:
                self.assertRegex(s["uses"], PINNED)
                self.assertEqual(s["with"]["persist-credentials"], False)
            self.assertEqual(checkouts[0]["with"]["ref"], "${{ github.event.repository.default_branch }}")
            self.assertEqual(checkouts[0]["with"]["path"], "trusted")
            self.assertEqual(checkouts[1]["with"]["ref"], "${{ github.event.pull_request.head.sha }}")
            self.assertEqual(checkouts[1]["with"]["sparse-checkout"], "sdlc.yaml")
            run = "\n".join(str(s.get("run", "")) for s in job["steps"])
            self.assertEqual(re.findall(r"/usr/bin/python3 -I (\S+)", run), ["trusted/scripts/sdlc/verify_signed_pass.py",
                                                                    "trusted/scripts/check-work-item-ids.py"])
            verify = step("Verify the signed pass of the head's tree against the pinned keys")
            self.assertEqual(verify["env"]["SDLC_PINNED_SIGNERS_FILE"], "trusted/scripts/sdlc/signers.pinned.json")
            for name in ["sdlc-signed-pass.yml", "sdlc-nightly.yml", "sdlc-pass.yml"]:
                self.assertNotIn("SDLC_PINNED_SIGNERS:", (ROOT / ".github/workflows" / name).read_text())
            self.assertEqual(verify["env"]["SDLC_SHA"], "${{ github.event.pull_request.head.sha }}")

    def test_every_python_step_runs_the_system_python_isolated(self):
        with self.subTest("ST-ASR-UC02-R10-T08 the signed-pass workflow runs the default branch's verifier with an"
                          " OIDC token and no secret: every Python step calls /usr/bin/python3 -I"):
            calls = 0
            for name in ["sdlc-signed-pass.yml", "sdlc-nightly.yml", "sdlc-pass.yml"]:
                flow = yaml.safe_load((ROOT / ".github/workflows" / name).read_text(encoding="utf-8"))
                for job in flow["jobs"].values():
                    for each in job["steps"]:
                        run = str(each.get("run", ""))
                        for found in re.finditer(r"(\S*)python3?(?:\.[0-9]+)?\b(\s+\S+)?", run):
                            self.assertEqual((found.group(1), (found.group(2) or "").strip()), ("/usr/bin/", "-I"),
                                             f"{name}: {run}")
                            calls += 1
            self.assertEqual(calls, 8)

    def test_vendored_verifier_is_unchanged(self):
        with self.subTest("ST-ASR-UC02-R10-T08 the signed-pass workflow runs the default branch's verifier with an"
                          " OIDC token and no secret: the vendored files match their recorded digests"):
            vendored = (VENDORED / "VENDORED.md").read_text(encoding="utf-8")
            names = sorted(p.name for p in VENDORED.iterdir() if p.is_file() and p.name != "VENDORED.md")
            self.assertEqual(names, ["env_guard.sh", "first_parent_drift.py", "first_parent_drift_test.py",
                                     "publish_settings.py", "publish_settings_test.py", "signers.pinned.json",
                                     "verify_signed_pass.py", "verify_signed_pass_test.py"])
            for name in names:
                digest = hashlib.sha256((VENDORED / name).read_bytes()).hexdigest()
                self.assertIn(f"| `{name}` | `{digest}` |", vendored, name)


class OnlyTheDefaultBranchDecides(unittest.TestCase):
    def test_base_and_head_cannot_change_the_gate(self):
        with self.subTest("ST-ASR-UC02-R10-T12 a change to the verifier or the pinned keys, in the head or in another"
                          " base branch, has no effect on the gate"):
            with tempfile.TemporaryDirectory() as folder:
                folder = Path(folder)
                guard = "Only a pull request into the default branch is gated"
                result = run_step(guard, folder, {"BASE_REF": "evil", "DEFAULT_BRANCH": "main"})
                self.assertEqual(result.returncode, 1)
                self.assertIn("goes into evil, not main", result.stdout)
                self.assertEqual(run_step(guard, folder, {"BASE_REF": "main", "DEFAULT_BRANCH": "main"}).returncode, 0)
                trusted = folder / "trusted"
                (trusted / "scripts").mkdir(parents=True)
                subprocess.run(["cp", "-r", str(ROOT / "scripts" / "sdlc"), str(trusted / "scripts")], check=True)
                # The head (and any other branch) replaces the verifier with one that passes everything and pins a
                # key of its own. The default branch's pinned list is the vendored one: empty until keys exist.
                change = folder / "change"
                (change / "scripts" / "sdlc").mkdir(parents=True)
                (change / "scripts" / "sdlc" / "verify_signed_pass.py").write_text("import sys\nsys.exit(0)\n")
                own = Keys(folder / "change")
                own.key(version=9)
                (change / "scripts" / "sdlc" / "signers.pinned.json").write_text(json.dumps({"keys": own.pinned}))
                subprocess.run(["git", "init", "-q", str(trusted)], check=True, env={**os.environ, **GIT_ENV})
                subprocess.run(["git", "-C", str(trusted), "commit", "-q", "--allow-empty", "-m", "main"],
                               check=True, env={**os.environ, **GIT_ENV})
                verify = "Verify the signed pass of the head's tree against the pinned keys"
                # The real tracker's URL, as the repository variable holds it: the pin passes, and the empty
                # pinned list ends the run before any request (the post-merge check's expected end).
                environ = {**step(verify)["env"], "SDLC_COCKPIT": PINNED_COCKPIT, "SDLC_SHA": HEAD, "SDLC_REPO": REPO,
                           "GITHUB_TOKEN": "t", "DEFAULT_BRANCH": "main",
                           "ACTIONS_ID_TOKEN_REQUEST_URL": "https://token.invalid/?a=1",
                           "ACTIONS_ID_TOKEN_REQUEST_TOKEN": "request-token", "GITHUB_API_URL": "https://api.invalid"}
                result = run_step(verify, folder, environ)
                self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
                self.assertIn("::error::No signed pass: no signer keys are pinned yet", result.stdout)
                self.assertIn("Verifier and keys: main at", result.stdout)

class DraftFails(unittest.TestCase):
    def test_draft_run_fails_instead_of_skipping(self):
        with self.subTest("ST-ASR-UC02-R10-T13 a draft's run fails signed-pass, so it never leaves a pass on its head"):
            draft = step("A draft has no signed pass")
            self.assertEqual(draft["if"], "github.event.pull_request.draft")
            self.assertEqual(workflow()["jobs"]["signed-pass"]["steps"][0]["name"], "A draft has no signed pass")
            with tempfile.TemporaryDirectory() as folder:
                result = run_step("A draft has no signed pass", folder, {})
                self.assertEqual(result.returncode, 1)
                self.assertIn("::error::A draft pull request fails signed-pass", result.stdout)


class UpstreamTests(unittest.TestCase):
    def test_upstream_tests_pass_on_the_vendored_copies(self):
        with self.subTest("ST-ASR-UC02-R10-T14 the shared verifier's own tests pass on the vendored copies"):
            for name in ["verify_signed_pass_test.py", "first_parent_drift_test.py", "publish_settings_test.py"]:
                result = subprocess.run([sys.executable, "-B", str(VENDORED / name)], cwd=VENDORED,
                                        capture_output=True, text=True, timeout=240,
                                        env={**os.environ, "PYTHONDONTWRITEBYTECODE": "1", **GIT_ENV})
                self.assertEqual(result.returncode, 0, name + result.stdout[-2000:] + result.stderr[-2000:])
                self.assertRegex(result.stderr, r"Ran [1-9][0-9]* tests?")
                self.assertIn("\nOK", result.stderr)


class SettingsPublish(unittest.TestCase):
    def test_sdlc_yaml_is_published_from_sdlc_pass_yml(self):
        with self.subTest("ST-ASR-UC02-R10-T15 main's sdlc.yaml is published to Cockpit from sdlc-pass.yml on every"
                          " push to main and daily, never on a pull request, with no secret"):
            text = (ROOT / ".github/workflows/sdlc-pass.yml").read_text(encoding="utf-8")
            flow = yaml.safe_load(text)
            self.assertEqual(flow[True]["push"], {"branches": ["main"]})
            self.assertEqual(len(flow[True]["schedule"]), 1)
            self.assertEqual(set(flow[True]), {"push", "pull_request", "schedule"})
            self.assertEqual(flow["permissions"], {"contents": "read"})
            self.assertNotIn("secrets.", text)
            self.assertEqual(flow["concurrency"], {
                "group": "sdlc-publish-settings-${{ github.repository }}-${{ github.event_name }}-${{ github.ref }}",
                "cancel-in-progress": False})
            self.assertEqual(list(flow["jobs"]), ["publish-settings"])
            job = flow["jobs"]["publish-settings"]
            # A pull request's run skips the job; only a push to main or the schedule on main publishes.
            self.assertEqual(job["if"], "github.event_name != 'pull_request' && github.ref == 'refs/heads/main'")
            self.assertEqual(job["runs-on"], "910-homelab-light")
            self.assertEqual(job["permissions"], {"contents": "read", "id-token": "write"})
            checkout, guard, publish = job["steps"]
            self.assertRegex(checkout["uses"], PINNED)
            self.assertEqual(checkout["with"], {"ref": "refs/heads/main", "persist-credentials": False,
                                                "sparse-checkout": "/scripts/sdlc/\n",
                                                "sparse-checkout-cone-mode": False})
            self.assertEqual(guard["run"], ". scripts/sdlc/env_guard.sh")
            self.assertEqual(guard["shell"], "/usr/bin/bash --noprofile --norc -euo pipefail {0}")
            self.assertNotIn("if", guard)
            self.assertEqual(publish["run"], "/usr/bin/python3 -I scripts/sdlc/publish_settings.py")
            self.assertEqual(publish["env"]["SDLC_SHA"], "${{ github.event.after || github.sha }}")
            self.assertEqual(publish["env"]["SDLC_COCKPIT"], "${{ vars.SDLC_COCKPIT }}")

    def test_guard_step_fails_on_cache_before_python(self):
        with self.subTest("ST-ASR-UC02-R10-T15 main's sdlc.yaml is published to Cockpit from sdlc-pass.yml on every"
                          " push to main and daily, never on a pull request, with no secret: the guard step refuses"
                          " /cache before any Python"):
            guard = yaml.safe_load((ROOT / ".github/workflows/sdlc-pass.yml").read_text())["jobs"]["publish-settings"][
                "steps"][1]
            with tempfile.TemporaryDirectory() as folder:
                runner_temp = Path(folder) / "runner-temp"
                runner_temp.mkdir()
                (Path(folder) / "real" / "cache").mkdir(parents=True)
                (Path(folder) / "innocent").symlink_to(Path(folder) / "real" / "cache")
                base = {"PATH": "/usr/bin:/bin", "HOME": folder, "RUNNER_TEMP": str(runner_temp)}

                def run(extra):
                    return subprocess.run(["/usr/bin/bash", "--noprofile", "--norc", "-euo", "pipefail", "-c",
                                           guard["run"]], cwd=ROOT, env={**base, **extra}, capture_output=True,
                                          text=True, timeout=30)
                self.assertEqual(run({}).returncode, 0, run({}).stdout + run({}).stderr)
                for extra in [{"LD_PRELOAD": "/cache/evil.so"}, {"PYTHONPATH": str(Path(folder) / "innocent")},
                              {"TMPDIR": "/cache/tmp"}, {"PATH": "bin:/usr/bin"},
                              {"GIT_CONFIG_PARAMETERS": "'core.fsmonitor'='evil'"},
                              {"RUNNER_TEMP": str(Path(folder) / "innocent")}]:
                    result = run(extra)
                    self.assertEqual(result.returncode, 2, f"{extra}: {result.stdout}{result.stderr}")
                    self.assertIn("refusing to run", result.stdout, extra)

class CockpitAddress(unittest.TestCase):
    def test_cockpit_address_comes_only_from_the_repository_variable(self):
        with self.subTest("ST-ASR-UC02-R10-T16 the Cockpit address comes only from the repository variable, through"
                          " env, and an empty one fails closed"):
            uses = 0
            for name in ["sdlc-signed-pass.yml", "sdlc-nightly.yml", "sdlc-pass.yml"]:
                text = (ROOT / ".github/workflows" / name).read_text(encoding="utf-8")
                self.assertNotIn("cockpit.jsksell.com", text, name)
                flow = yaml.safe_load(text)
                self.assertNotIn("env", flow, name)
                for job in flow["jobs"].values():
                    for each in job["steps"]:
                        self.assertNotIn("vars.", str(each.get("run", "")), name)
                        self.assertNotIn("COCKPIT", str(each.get("run", "")), name)
                        if "SDLC_COCKPIT" in each.get("env", {}):
                            self.assertEqual(each["env"]["SDLC_COCKPIT"], "${{ vars.SDLC_COCKPIT }}", name)
                            uses += 1
            self.assertEqual(uses, 4)
            with tempfile.TemporaryDirectory() as folder:
                keys = Keys(Path(folder))
                keys.key()
                environ = {"SDLC_REPO": REPO, "SDLC_SHA": HEAD, "SDLC_COCKPIT": "", "GITHUB_TOKEN": "t",
                           "SDLC_PINNED_SIGNERS_FILE": str(keys.pinned_file()), "SDLC_REF": "HEAD",
                           "ACTIONS_ID_TOKEN_REQUEST_URL": "https://token.invalid/?a=1",
                           "ACTIONS_ID_TOKEN_REQUEST_TOKEN": "request-token"}
                repository = Repository(Path(folder) / "repo")
                repository.commit("one")
                scripts = [VENDORED / "verify_signed_pass.py", VENDORED / "first_parent_drift.py",
                           VENDORED / "publish_settings.py", ROOT / "scripts/sdlc-signed-pass.py"]
                report = Path(folder) / "report.json"
                verdict_args = ["verdict", "--report", str(report)]
                with server() as base:
                    Stand_in.world = {"cockpit": keys.cockpit, "attestations": []}
                    Stand_in.seen = []
                    stand_in = {"ACTIONS_ID_TOKEN_REQUEST_URL": f"{base}/token?api-version=2.0",
                                "GITHUB_API_URL": base}
                    for cockpit, said in [("", "::error::SDLC_COCKPIT is not set"),
                                          (PINNED_COCKPIT + "/", "is not the pinned tracker"),
                                          ("http://cockpit.jsksell.com", "is not the pinned tracker"),
                                          ("https://cockpit.jsksell.com.evil.example", "is not the pinned tracker"),
                                          (base, "is not the pinned tracker")]:
                        for script in scripts:
                            args = verdict_args if script.name == "sdlc-signed-pass.py" else []
                            code, out = python(script, {**environ, **stand_in, "SDLC_COCKPIT": cockpit,
                                                        "_ARGS": args}, cwd=repository.folder)
                            self.assertEqual(code, 2, f"{script.name} {cockpit!r}: {out}")
                            self.assertIn(said, out, f"{script.name} {cockpit!r}")
                    self.assertEqual(Stand_in.seen, [], "no token request and no call before the pin")
                self.assertFalse(report.exists())

class Repository:
    """A main branch whose first-parent commits carry sdlc.yaml, for the nightly first-parent check."""

    def __init__(self, folder):
        self.folder = Path(folder)
        self.folder.mkdir(parents=True, exist_ok=True)
        self.git("init", "-q", "-b", "main")
        (self.folder / "sdlc.yaml").write_bytes(SETTINGS)

    def git(self, *arguments):
        return subprocess.run(["git", "-C", str(self.folder), *arguments], check=True, capture_output=True,
                              text=True, env={**os.environ, **GIT_ENV}, timeout=30).stdout.strip()

    def commit(self, name):
        (self.folder / f"{name}.txt").write_text(name)
        self.git("add", "-A")
        self.git("commit", "-q", "-m", name)
        return self.git("rev-parse", "HEAD"), self.git("rev-parse", "HEAD^{tree}")


def drift(repository, keys, attestations, since=""):
    with server() as base:
        Stand_in.world = {"cockpit": keys.cockpit, "attestations": attestations}
        environ = {"SDLC_REPO": REPO, "SDLC_COCKPIT": base, "SDLC_SINCE_SHA": since, "SDLC_REF": "HEAD",
                   "SDLC_PINNED_SIGNERS_FILE": str(keys.pinned_file()),
                   "ACTIONS_ID_TOKEN_REQUEST_URL": f"{base}/token?api-version=2.0",
                   "ACTIONS_ID_TOKEN_REQUEST_TOKEN": "request-token"}
        return run_vendored("first_parent_drift", environ, cwd=repository.folder)

class FirstParentCheck(unittest.TestCase):
    def test_every_first_parent_commit_in_the_window_needs_a_pass(self):
        with self.subTest("ST-ASR-UC02-R11-T03 every first-parent commit on main in the nightly's window needs a"
                          " valid signed pass"):
            with tempfile.TemporaryDirectory() as folder:
                keys = Keys(Path(folder))
                keyid = keys.key()
                repository = Repository(Path(folder) / "repo")
                first, _ = repository.commit("one")
                second, second_tree = repository.commit("two")
                third, third_tree = repository.commit("three")
                passes = [keys.attest(keyid, tree=second_tree)]
                code, out = drift(repository, keys, passes, since=first)
                self.assertEqual(code, 1, out)
                self.assertIn(third[:12], out)
                self.assertIn("1 of 2 first-parent commits", out)
                passes.append(keys.attest(keyid, tree=third_tree))
                code, out = drift(repository, keys, passes, since=first)
                self.assertEqual(code, 0, out)
                self.assertIn("No gaps: 2 first-parent commits", out)
                code, out = drift(repository, keys, passes)
                self.assertEqual(code, 1, out)
                self.assertIn("in the last 7 days", out)

    def test_verdict_reports_the_pass_of_main_s_tree(self):
        with self.subTest("ST-ASR-UC02-R11-T03 every first-parent commit on main in the nightly's window needs a"
                          " valid signed pass: the verdict of main's tree for the comparison"):
            with tempfile.TemporaryDirectory() as folder:
                keys = Keys(Path(folder))
                keyid = keys.key()
                repository = Repository(Path(folder) / "repo")
                _, tree = repository.commit("one")
                report = Path(folder) / "report.json"
                for attestations, signed in [([], False), ([keys.attest(keyid, tree=tree)], True)]:
                    with server() as base:
                        Stand_in.world = {"cockpit": keys.cockpit, "attestations": attestations}
                        environ = {"SDLC_REPO": REPO, "SDLC_COCKPIT": base,
                                   "SDLC_PINNED_SIGNERS_FILE": str(keys.pinned_file()),
                                   "ACTIONS_ID_TOKEN_REQUEST_URL": f"{base}/token?api-version=2.0",
                                   "ACTIONS_ID_TOKEN_REQUEST_TOKEN": "request-token"}
                        pin = hashlib.sha256(base.encode()).hexdigest()
                        cwd = os.getcwd()
                        try:
                            os.chdir(repository.folder)
                            # Only the job's variables: the guard refuses this machine's GIT_CONFIG_* settings.
                            with mock.patch.dict(os.environ, {**CLEAN_ENV, **TEST_HTTP, **environ}, clear=True), \
                                    mock.patch.object(verifier, "COCKPIT_SHA256", pin), \
                                    contextlib.redirect_stdout(io.StringIO()):
                                code = signedpass.main(["verdict", "--report", str(report)])
                        finally:
                            os.chdir(cwd)
                    self.assertEqual(code, 0)
                    verdict = json.loads(report.read_text())
                    self.assertEqual((verdict["tree"], verdict["signed_pass"]), (tree, signed), verdict)
                for poisoned in [{"PATH": "relative/bin:/usr/bin:/bin"}, {"LD_PRELOAD": "/cache/evil.so"}]:
                    out = io.StringIO()
                    with mock.patch.dict(os.environ, {**CLEAN_ENV, **TEST_HTTP, **poisoned}, clear=True), \
                            contextlib.redirect_stdout(out), \
                            self.assertRaises(SystemExit) as stopped:
                        signedpass.main(["verdict", "--report", str(report)])
                    self.assertEqual(stopped.exception.code, 2, poisoned)
                    self.assertIn("refusing to run", out.getvalue())


if __name__ == "__main__":
    unittest.main()
