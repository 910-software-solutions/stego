#!/usr/bin/env python3
"""Tests for verify_signed_pass.py: python3 .github/sdlc/verify_signed_pass_test.py
Throwaway ed25519 keys made with openssl; no network."""
import base64
import contextlib
import copy
import hashlib
import http.server
import io
import json
import os
import subprocess
import sys
import tempfile
import threading
import unittest
import urllib.error
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import verify_signed_pass as v  # noqa: E402

REPO, TREE = "910-software-solutions/cockpit", "a1b2c3d4e5f60718293a4b5c6d7e8f9012345678"
GW, CB = "openbao:transit/sdlc-gateway:v1", "openbao:transit/sdlc-conveyor-batch:v1"
SETTINGS = b"""schema: sdlc.settings/1
repo: 910-software-solutions/cockpit
checks_run_in: workspace   # decision 13
checks:
  - id: typecheck
    run: pnpm -r typecheck
  - id: go-test
    run: |
      - id: not-a-check
      go test ./...
    needs: [postgres]
  - id: design
    run: make design-check
    optional: true
e2e:
  - id: browser
    workflow: .github/workflows/e2e-release.yml
"""


class Key:
    def __init__(self):
        self.dir = tempfile.mkdtemp()
        subprocess.run(["openssl", "genpkey", "-algorithm", "ed25519", "-out", f"{self.dir}/k"], check=True, capture_output=True)
        self.pem = subprocess.run(["openssl", "pkey", "-in", f"{self.dir}/k", "-pubout"], check=True, capture_output=True).stdout.decode()

    def sign(self, message):
        with open(f"{self.dir}/m", "wb") as f:
            f.write(message)
        return subprocess.run(["openssl", "pkeyutl", "-sign", "-inkey", f"{self.dir}/k", "-rawin", "-in", f"{self.dir}/m"],
                              check=True, capture_output=True).stdout


GATEWAY, BATCH, OTHER = Key(), Key(), Key()


def signer(keyid, name, key, **more):
    return dict({"keyid": keyid, "signer": name, "alg": "ed25519", "public_key_pem": key.pem,
                 "valid_from": "2026-12-04T00:00:00Z", "valid_to": None, "revoked": False}, **more)


def pinned():
    """Cockpit's /v1/sdlc/signers answer."""
    return {"signers": [signer(GW, "gateway", GATEWAY), signer(CB, "conveyor-batch", BATCH)]}


def pins():
    """The pinned file: keyid -> public key. One entry in each allowed form."""
    return {"keys": {GW: GATEWAY.pem,
                     CB: {"public_key_pem": BATCH.pem, "valid_from": "2026-12-04T00:00:00Z", "valid_to": None, "revoked": False}}}


HERE = os.path.dirname(os.path.abspath(__file__))
# Cockpit keeps the pinned list in sdlc/; the shared verifier's repo keeps it beside this file.
REPO_PINS = next(p for p in (os.path.join(HERE, "signers.pinned.json"), os.path.join(HERE, "..", "..", "sdlc", "signers.pinned.json"))
                 if os.path.exists(p))


def repo_pins():
    with open(REPO_PINS) as f:
        return v.read_pinned(f.read())


def statement(**more):
    st = {"schema": "sdlc.attestation/1", "repo": REPO, "tree": TREE, "commit": "9" * 40, "scope": "item", "batch": None,
          "work_items": ["01a23f4b-a5c6-7bcc-96b3-3ba4ad1b824a"], "agent": "cockpit-engineer:subagent:x",
          "signer": "gateway", "checks_run_in": "workspace",
          "settings_digest": "sha256:" + hashlib.sha256(SETTINGS).hexdigest(),
          "checks": [{"id": "typecheck", "result": "pass"}, {"id": "go-test", "result": "pass"}],
          "skipped": [{"id": "design", "reason": "needs docker"}],
          "outcome": "pass", "finished_at": "2026-12-04T05:20:44Z"}
    st.update(more)
    return st


def envelope(st, key=GATEWAY, keyid=GW):
    body = json.dumps(st).encode()
    return {"envelope": {"payloadType": v.PAYLOAD_TYPE, "payload": base64.b64encode(body).decode(),
                         "signatures": [{"keyid": keyid, "sig": base64.b64encode(key.sign(v.pae(v.PAYLOAD_TYPE, body))).decode()}]}}


def run(atts, pinned_keys=None, cockpit=None, settings=SETTINGS, tree=TREE, pushed=None):
    return v.decide(REPO, tree, settings, pins() if pinned_keys is None else pinned_keys, cockpit if cockpit is not None else pinned(),
                    {"attestations": atts}, pushed)


class Verify(unittest.TestCase):
    def refused(self, text, *a, **kw):
        ok, why = run(*a, **kw)
        self.assertFalse(ok, why)
        self.assertTrue(any(text in w for w in why), why)

    def test_good(self):
        ok, lines = run([envelope(statement())])
        self.assertTrue(ok, lines)
        self.assertIn(GW, lines[0])

    def test_none(self):
        self.assertEqual(run([]), (False, []))

    def test_statement_facts(self):
        for text, more in [("another tree", {"tree": "b" * 40}), ("another repo", {"repo": "910-software-solutions/jig"}),
                           ("not a pass", {"outcome": "fail"}), ("other sdlc.yaml", {"settings_digest": "sha256:00"}),
                           ("missing checks: go-test", {"checks": [{"id": "typecheck", "result": "pass"}]}),
                           ("missing checks: design", {"skipped": []}),
                           ("names no agent", {"agent": ""}), ("names no work item", {"work_items": []}),
                           ("another scope", {"scope": "nightly"}), ("another scope", {"scope": "local"}),
                           ("another schema", {"schema": "sdlc.attestation/2"})]:
            with self.subTest(text):
                self.refused(text, [envelope(statement(**more))])

    def test_required_check_cannot_be_skipped(self):
        st = statement(checks=[{"id": "typecheck", "result": "pass"}], skipped=[{"id": "go-test", "reason": "x"}, {"id": "design", "reason": "x"}])
        self.refused("missing checks: go-test", [envelope(st)])

    def test_tampered_payload(self):
        e = envelope(statement())
        e["envelope"]["payload"] = base64.b64encode(json.dumps(statement(agent="someone-else")).encode()).decode()
        self.refused("bad signature", [e])

    def test_a2_cockpit_cannot_add_a_key(self):
        # Cockpit lists a third key and serves a pass signed by it: not pinned, not trusted.
        rogue = "openbao:transit/sdlc-gateway:v2"
        cockpit = pinned()
        cockpit["signers"].append(signer(rogue, "gateway", OTHER))
        self.refused("not a pinned key", [envelope(statement(), OTHER, rogue)], cockpit=cockpit)

    def test_a2_cockpit_cannot_swap_a_key(self):
        cockpit = {"signers": [signer(GW, "gateway", OTHER), signer(CB, "conveyor-batch", BATCH)]}
        self.refused("another public key", [envelope(statement(), OTHER)], cockpit=cockpit)
        self.refused("another public key", [envelope(statement())], cockpit=cockpit)

    def test_a2_revoked_whatever_finished_at(self):
        old = statement(finished_at="2026-12-04T00:00:01Z")
        cockpit = pinned()
        cockpit["signers"][0]["revoked"] = True
        self.refused("revoked in Cockpit", [envelope(old)], cockpit=cockpit)
        p = pins()
        p["keys"][GW] = {"public_key_pem": GATEWAY.pem, "revoked": True}
        self.refused("revoked in the pinned list", [envelope(old)], pinned_keys=p)

    def test_a2_revoked_must_be_stated(self):
        cockpit = pinned()
        del cockpit["signers"][0]["revoked"]
        self.refused("revoked in Cockpit", [envelope(statement())], cockpit=cockpit)

    def test_a2_key_missing_from_cockpit(self):
        self.refused("not in Cockpit's signer list", [envelope(statement())], cockpit={"signers": []})

    def test_a2_empty_pins_refuse_everything(self):
        for doc in ({"keys": {}}, repo_pins()):
            with self.assertRaises(v.Refused) as e:
                run([envelope(statement())], pinned_keys=doc)
            self.assertIn("no signer keys are pinned yet", str(e.exception))

    def test_repo_pinned_file_is_empty_for_now(self):
        # Change this test in the same reviewed change that pins the real keys.
        self.assertEqual(repo_pins()["keys"], {})

    def test_key_window(self):
        p = pins()
        p["keys"][GW] = {"public_key_pem": GATEWAY.pem, "valid_to": "2026-12-04T01:00:00Z"}
        self.refused("was not current", [envelope(statement())], pinned_keys=p)
        p["keys"][GW] = {"public_key_pem": GATEWAY.pem, "valid_from": "2026-12-05T00:00:00Z"}
        self.refused("was not current", [envelope(statement())], pinned_keys=p)

    def test_a3_workspace_item_needs_the_gateway_key(self):
        for scope in ("item",):
            with self.subTest(scope):
                st = statement(scope=scope, signer="conveyor-batch")
                self.refused("does not sign item-scope checks run in the workspace".replace("item", scope),
                             [envelope(st, BATCH, CB)])
                # The batch key even with the cluster pairing: refused for item scope in a workspace repo.
                st = statement(scope=scope, signer="conveyor-batch", checks_run_in="cluster")
                self.refused("needs 'workspace'", [envelope(st, BATCH, CB)])
                self.assertTrue(run([envelope(statement(scope=scope))])[0])

    def test_a3_cluster_item_needs_the_batch_key(self):
        cluster = SETTINGS.replace(b"checks_run_in: workspace", b"checks_run_in: cluster")
        digest = "sha256:" + hashlib.sha256(cluster).hexdigest()
        self.refused("does not sign item-scope checks run in the cluster",
                     [envelope(statement(scope="item", checks_run_in="cluster", settings_digest=digest))], settings=cluster)
        ok, lines = run([envelope(statement(scope="item", checks_run_in="cluster", settings_digest=digest,
                                            signer="conveyor-batch"), BATCH, CB)], settings=cluster)
        self.assertTrue(ok, lines)

    def test_a3_batch_scope_is_always_cluster_and_the_batch_key(self):
        # Contract update #12: whatever sdlc.yaml says, a batch is checked in Conveyor's Job.
        cluster = SETTINGS.replace(b"checks_run_in: workspace", b"checks_run_in: cluster")
        for name, settings in (("workspace repo", SETTINGS), ("cluster repo", cluster)):
            digest = "sha256:" + hashlib.sha256(settings).hexdigest()
            with self.subTest(name):
                good = statement(scope="batch", batch="cockpit-2026-12-04-01", checks_run_in="cluster",
                                 signer="conveyor-batch", settings_digest=digest, base="a" * 40, commits=["b" * 40])
                ok, lines = run([envelope(good, BATCH, CB)], settings=settings)
                self.assertTrue(ok, lines)
                # A batch pass signed by the gateway key is refused, so is one that says workspace.
                gw = dict(good, signer="gateway")
                self.refused("does not sign batch-scope checks run in the cluster", [envelope(gw)], settings=settings)
                ws = dict(good, checks_run_in="workspace")
                self.refused("a batch-scope pass for this repo needs 'cluster'", [envelope(ws, BATCH, CB)], settings=settings)

    def test_batch_needs_base_and_commits(self):
        # Batch fields (attestation.md, 4:20 AM ET 4 Dec): signed base + commits, or no pass.
        cluster = SETTINGS.replace(b"checks_run_in: workspace", b"checks_run_in: cluster")
        digest = "sha256:" + hashlib.sha256(cluster).hexdigest()
        good = statement(scope="batch", batch="cockpit-2026-12-04-01", checks_run_in="cluster", signer="conveyor-batch",
                         settings_digest=digest, base="a" * 40, commits=["b" * 40, "c" * 40])
        ok, lines = run([envelope(good, BATCH, CB)], settings=cluster)
        self.assertTrue(ok, lines)
        bad = []
        for field in ("base", "commits"):
            st = dict(good)
            del st[field]
            bad.append((f"no {field}", st))
        bad += [("empty commits", dict(good, commits=[])), ("short sha", dict(good, commits=["b" * 12])),
                ("commits not a list", dict(good, commits="b" * 40)), ("null base", dict(good, base=None)),
                ("repeated commit", dict(good, commits=["b" * 40, "b" * 40])),
                ("base listed", dict(good, commits=["a" * 40, "b" * 40])), ("upper case", dict(good, base="A" * 40))]
        for name, st in bad:
            with self.subTest(name):
                self.refused("a batch-scope pass needs base and commits", [envelope(st, BATCH, CB)], settings=cluster)
        # An item pass needs neither.
        ok, lines = run([envelope(statement())])
        self.assertTrue(ok, lines)

    def test_batch_push_needs_the_pushed_sha_last(self):
        # Batch push check (attestation.md, 4:50 AM ET 4 Dec).
        cluster = SETTINGS.replace(b"checks_run_in: workspace", b"checks_run_in: cluster")
        digest = "sha256:" + hashlib.sha256(cluster).hexdigest()
        head = "9" * 40
        good = statement(scope="batch", batch="cockpit-2026-12-04-01", checks_run_in="cluster", signer="conveyor-batch",
                         settings_digest=digest, base="a" * 40, commits=["b" * 40, head])
        ok, lines = run([envelope(good, BATCH, CB)], settings=cluster, pushed=head)
        self.assertTrue(ok, lines)
        text = f"a push to a batch branch needs a batch pass whose last listed commit is {head}"
        # Same tree, but the pass names another head: a stale or another batch's pass.
        self.refused(text, [envelope(dict(good, commits=[head, "b" * 40]), BATCH, CB)], settings=cluster, pushed=head)
        self.refused(text, [envelope(dict(good, commits=["b" * 40]), BATCH, CB)], settings=cluster, pushed=head)
        # An item pass on the same tree never counts for a batch push.
        item = statement(scope="item", checks_run_in="cluster", signer="conveyor-batch", settings_digest=digest)
        self.refused(text, [envelope(item, BATCH, CB)], settings=cluster, pushed=head)
        ok, _ = run([envelope(item, BATCH, CB)], settings=cluster)
        self.assertTrue(ok)
        # Outside a batch push (pull request, nightly) the head isn't compared.
        ok, _ = run([envelope(dict(good, commits=["b" * 40]), BATCH, CB)], settings=cluster)
        self.assertTrue(ok)
        # A good pass among bad ones still counts.
        ok, _ = run([envelope(dict(good, commits=["b" * 40]), BATCH, CB), envelope(good, BATCH, CB)], settings=cluster, pushed=head)
        self.assertTrue(ok)

    def test_a3_statement_and_settings_must_agree(self):
        self.refused("needs 'workspace'", [envelope(statement(checks_run_in="cluster"))])
        st = statement()
        del st["checks_run_in"]
        self.refused("needs 'workspace'", [envelope(st)])

    def test_signer_name_must_match_the_key(self):
        self.refused("signer and key differ", [envelope(statement(signer="conveyor-batch"))])

    def test_signer_ids_are_only_gateway_and_conveyor_batch(self):
        # The OpenBao key names are never signer ids, in a statement or in Cockpit's list.
        for name in ("sdlc-gateway", "Gateway", "gateway ", "conveyor_batch"):
            with self.subTest(name):
                self.refused("signer and key differ", [envelope(statement(signer=name))])
        batch = statement(scope="batch", batch="cockpit-2026-12-04-01", checks_run_in="cluster",
                          signer="sdlc-conveyor-batch")
        self.refused("signer and key differ", [envelope(batch, BATCH, CB)])
        listed = {"signers": [signer(GW, "sdlc-gateway", GATEWAY), signer(CB, "conveyor-batch", BATCH)]}
        self.refused("for signer 'sdlc-gateway', not 'gateway'", [envelope(statement())], cockpit=listed)

    def test_second_attestation_can_pass(self):
        ok, _ = run([envelope(statement(outcome="fail")), {"envelope": "junk"}, envelope(statement())])
        self.assertTrue(ok)

    def test_settings_reader(self):
        self.assertEqual(v.settings(SETTINGS.decode()), ("workspace", {"typecheck": False, "go-test": False, "design": True}))
        for bad in ["checks_run_in: workspace\nchecks: [{id: a}]\n", "checks:\n  - id: a\n", "checks_run_in: laptop\nchecks:\n  - id: a\n",
                    "checks_run_in: cluster\nchecks:\n", "checks_run_in: cluster\nchecks:\n  - id: a\n  - id: a\n",
                    "checks_run_in: cluster\nchecks_run_in: workspace\nchecks:\n  - id: a\n"]:
            with self.subTest(bad):
                self.assertRaises(v.Refused, v.settings, bad)

    def test_malformed_pinned_list(self):
        for bad in ({"keys": {"openbao:transit/other:v1": GATEWAY.pem}}, {"keys": {GW: "not a key"}}, {"keys": {GW: 7}},
                    {"keys": {GW: {"public_key_pem": GATEWAY.pem, "revoked": "no"}}},
                    {"keys": {GW: {"public_key_pem": GATEWAY.pem, "valid_to": "soon"}}},
                    {"keys": [GATEWAY.pem]}, {"signers": pinned()["signers"]}, []):
            with self.subTest(str(bad)[:40]):
                self.assertRaises(v.Refused, run, [envelope(statement())], pinned_keys=bad)
        self.assertRaises(v.Refused, v.read_pinned, '{"keys": {"a": "x", "a": "y"}}')
        self.assertRaises(v.Refused, v.read_pinned, "{")


class Main(unittest.TestCase):
    """main() against a local stand-in for GitHub's API, the OIDC endpoint and Cockpit."""

    def serve(self, routes):
        seen = []

        class H(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                seen.append((self.path, self.headers.get("Authorization")))
                body = next((b for prefix, b in routes.items() if self.path.startswith(prefix)), None)
                self.send_response(200 if body is not None else 404)
                self.end_headers()
                self.wfile.write(body or b"")

            def log_message(self, *a):
                pass

        srv = http.server.HTTPServer(("127.0.0.1", 0), H)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        self.addCleanup(srv.shutdown)
        return f"http://127.0.0.1:{srv.server_port}", seen

    def pins_file(self, doc):
        fd, path = tempfile.mkstemp(suffix=".json")
        with os.fdopen(fd, "w") as f:
            json.dump(doc, f)
        self.addCleanup(os.unlink, path)
        return path

    def run_main(self, routes, pinned_keys, **more):
        base, seen = self.serve(routes)
        env = {"SDLC_PINNED_SIGNERS_FILE": self.pins_file(pinned_keys), **more,
               "SDLC_REPO": REPO, "SDLC_SHA": "9" * 40, "SDLC_COCKPIT": base + "/cockpit", "GITHUB_API_URL": base + "/gh",
               "GITHUB_TOKEN": "gh-token", "SDLC_TEST_ALLOW_HTTP": "1",
               "ACTIONS_ID_TOKEN_REQUEST_URL": base + "/oidc?v=1", "ACTIONS_ID_TOKEN_REQUEST_TOKEN": "req-token"}
        out = io.StringIO()
        with mock.patch.dict(os.environ, env, clear=True), contextlib.redirect_stdout(out):
            code = v.main()
        return code, out.getvalue(), seen

    def routes(self, atts):
        return {f"/gh/repos/{REPO}/git/commits/{'9' * 40}": json.dumps({"tree": {"sha": TREE}}).encode(),
                f"/gh/repos/{REPO}/contents/sdlc.yaml?ref={'9' * 40}": SETTINGS,
                "/oidc?v=1&audience=cockpit-sdlc": b'{"value": "oidc-token"}',
                "/cockpit/v1/sdlc/signers": json.dumps(pinned()).encode(),
                "/cockpit/v1/sdlc/attestations?": json.dumps({"attestations": atts}).encode()}

    def test_pass_and_where_each_token_goes(self):
        code, out, seen = self.run_main(self.routes([envelope(statement())]), pins())
        self.assertEqual(code, 0, out)
        self.assertIn("Signed pass", out)
        auth = dict(seen)
        self.assertEqual(auth["/cockpit/v1/sdlc/signers"], None)
        att = [p for p in auth if p.startswith("/cockpit/v1/sdlc/attestations?")][0]
        self.assertIn(f"tree={TREE}", att)
        self.assertEqual(auth[att], "Bearer oidc-token")
        self.assertNotIn("gh-token", " ".join(str(a) for p, a in seen if p.startswith("/cockpit")))
        self.assertNotIn("token", out.replace("Signed pass", ""))

    def test_batch_push(self):
        cluster = SETTINGS.replace(b"checks_run_in: workspace", b"checks_run_in: cluster")
        digest = "sha256:" + hashlib.sha256(cluster).hexdigest()
        good = statement(scope="batch", batch="cockpit-2026-12-04-01", checks_run_in="cluster", signer="conveyor-batch",
                         settings_digest=digest, base="a" * 40, commits=["b" * 40, "9" * 40])
        routes = self.routes([envelope(good, BATCH, CB)])
        routes[f"/gh/repos/{REPO}/contents/sdlc.yaml?ref={'9' * 40}"] = cluster
        code, out, _ = self.run_main(routes, pins(), SDLC_PUSH_REF="refs/heads/conveyor/batch-12")
        self.assertEqual(code, 0, out)
        routes = self.routes([envelope(dict(good, commits=["9" * 40, "b" * 40]), BATCH, CB)])
        routes[f"/gh/repos/{REPO}/contents/sdlc.yaml?ref={'9' * 40}"] = cluster
        code, out, _ = self.run_main(routes, pins(), SDLC_PUSH_REF="refs/heads/conveyor/batch-12")
        self.assertEqual(code, 1, out)
        self.assertIn("last listed commit is " + "9" * 40, out)
        # A push to any other branch is refused before anything is fetched.
        for ref in ("refs/heads/batch/12", "refs/heads/conveyor-build/12", "refs/heads/feat/x", "refs/tags/conveyor/batch-1"):
            with self.subTest(ref), self.assertRaises(v.Refused):
                self.run_main(routes, pins(), SDLC_PUSH_REF=ref)

    def test_no_attestation(self):
        code, out, _ = self.run_main(self.routes([]), pins())
        self.assertEqual(code, 1)
        self.assertIn(f"No valid signed pass for tree {TREE}", out)

    def test_empty_pins_fail_before_any_request(self):
        base, seen = self.serve(self.routes([envelope(statement())]))
        env = {"SDLC_REPO": REPO, "SDLC_SHA": "9" * 40, "SDLC_COCKPIT": base + "/cockpit", "GITHUB_API_URL": base + "/gh",
               "GITHUB_TOKEN": "gh-token", "SDLC_PINNED_SIGNERS_FILE": REPO_PINS,
               "ACTIONS_ID_TOKEN_REQUEST_URL": base + "/oidc?v=1", "ACTIONS_ID_TOKEN_REQUEST_TOKEN": "req-token"}
        with mock.patch.dict(os.environ, env, clear=True):
            with self.assertRaises(v.Refused) as e:
                v.main()
        self.assertIn("no signer keys are pinned yet", str(e.exception))
        self.assertEqual(seen, [])

    def test_only_the_pinned_file_counts(self):
        # An SDLC_PINNED_SIGNERS variable naming good keys can't stand in for an empty file.
        with self.assertRaises(v.Refused) as e:
            self.run_main(self.routes([envelope(statement())]), pins(),
                          SDLC_PINNED_SIGNERS=json.dumps(pins()), SDLC_PINNED_SIGNERS_FILE=self.pins_file({"keys": {}}))
        self.assertIn("no signer keys are pinned yet", str(e.exception))

    def stub(self, handler):
        srv = http.server.HTTPServer(("127.0.0.1", 0), handler)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        self.addCleanup(srv.shutdown)
        return f"http://127.0.0.1:{srv.server_port}"

    def test_a_redirect_is_refused(self):
        seen = []

        class H(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                seen.append((self.path, self.headers.get("Authorization")))
                self.send_response(302 if self.path == "/from" else 200)
                if self.path == "/from":
                    self.send_header("Location", "/to")
                self.end_headers()

            def log_message(self, *a):
                pass

        base = self.stub(H)
        with mock.patch.dict(os.environ, {"SDLC_TEST_ALLOW_HTTP": "1"}, clear=True):
            with self.assertRaises(urllib.error.HTTPError) as e:
                v.fetch(base + "/from", {"Authorization": "Bearer secret"})
        self.assertEqual(e.exception.code, 302)
        self.assertEqual(seen, [("/from", "Bearer secret")])  # never followed

    def test_http_is_refused(self):
        for env in ({}, {"SDLC_TEST_ALLOW_HTTP": "0"}, {"SDLC_TEST_ALLOW_HTTP": "1", "GITHUB_ACTIONS": "true"}):
            with self.subTest(env=env), mock.patch.dict(os.environ, env, clear=True), self.assertRaises(v.Refused):
                v.fetch("http://127.0.0.1:9/x", {"Authorization": "Bearer secret"})
        for url in ("ftp://example.com/x", "file:///etc/passwd", "example.com/x"):
            with self.subTest(url=url), mock.patch.dict(os.environ, {"SDLC_TEST_ALLOW_HTTP": "1"}, clear=True), \
                    self.assertRaises(v.Refused):
                v.fetch(url)

    def test_an_oversize_body_is_refused(self):
        class H(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                n = v.MAX_BODY + (1 if self.path == "/big" else 0)
                self.send_response(200)
                self.send_header("Content-Length", str(n))
                self.end_headers()
                self.wfile.write(b"x" * n)

            def log_message(self, *a):
                pass

        base = self.stub(H)
        with mock.patch.dict(os.environ, {"SDLC_TEST_ALLOW_HTTP": "1"}, clear=True):
            self.assertEqual(len(v.fetch(base + "/max")), v.MAX_BODY)
            with self.assertRaises(v.Refused) as e:
                v.fetch(base + "/big")
        self.assertIn("over 8 MiB", str(e.exception))

    def test_cockpit_down_fails(self):
        routes = self.routes([envelope(statement())])
        del routes["/cockpit/v1/sdlc/signers"]
        self.assertRaises(Exception, self.run_main, routes, pins())


class NoCockpit(unittest.TestCase):
    """SDLC_COCKPIT has no default: unset or empty, the script says so and exits 2."""

    def test_unset_or_empty_exits_2(self):
        script = os.path.join(os.path.dirname(os.path.abspath(__file__)), "verify_signed_pass.py")
        base = {"PATH": os.environ.get("PATH", ""), "SDLC_REPO": REPO, "SDLC_SHA": "9" * 40, "SDLC_PINNED_SIGNERS_FILE": REPO_PINS}
        for env in (base, dict(base, SDLC_COCKPIT="")):
            with self.subTest(set="SDLC_COCKPIT" in env):
                r = subprocess.run([sys.executable, script], env=env, capture_output=True, text=True, timeout=30)
                self.assertEqual(r.returncode, 2, r.stdout + r.stderr)
                self.assertEqual(r.stdout.strip(), "::error::SDLC_COCKPIT is not set")


if __name__ == "__main__":
    unittest.main()
