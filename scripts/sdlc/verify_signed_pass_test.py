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
import re
import subprocess
import sys
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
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

    def test_runs_in_batch_check_may_be_skipped(self):
        # Request 01a26345: a runs_in: batch check runs only in batch-test; a pass that skips it covers it,
        # listed apart (Conveyor's Job) or inline (the gateway's checker). An anywhere check still can't be.
        batch = SETTINGS.replace(b"    needs: [postgres]\n", b"    needs: [postgres]\n    runs_in: batch\n    runs_in_reason: no pgvector Postgres here\n")
        self.assertNotEqual(batch, SETTINGS)
        digest = "sha256:" + hashlib.sha256(batch).hexdigest()
        apart = statement(settings_digest=digest, checks=[{"id": "typecheck", "result": "pass"}],
                          skipped=[{"id": "go-test", "reason": "runs in batch-test: x"}, {"id": "design", "reason": "x"}])
        inline = statement(settings_digest=digest, skipped=[], checks=[
            {"id": "typecheck", "result": "pass"}, {"id": "go-test", "result": "skipped", "reason": "runs in batch-test: x"},
            {"id": "design", "result": "skipped", "reason": "x"}])
        for st in (apart, inline):
            ok, why = run([envelope(st)], settings=batch)
            self.assertTrue(ok, why)
        no_type = statement(settings_digest=digest, checks=[], skipped=[{"id": "typecheck", "reason": "x"},
                                                                       {"id": "go-test", "reason": "x"}, {"id": "design", "reason": "x"}])
        self.refused("missing checks: typecheck", [envelope(no_type)], settings=batch)
        with self.assertRaises(v.Refused):
            v.settings(batch.replace(b"runs_in: batch", b"runs_in: cluster").decode())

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
        for doc in ({"keys": {}}, {"comment": "x", "keys": {}}):
            with self.assertRaises(v.Refused) as e:
                run([envelope(statement())], pinned_keys=doc)
            self.assertIn("no signer keys are pinned yet", str(e.exception))

    def test_repo_pinned_file_is_empty_for_now(self):
        # Change this test in the same reviewed change that pins the real keys.
        self.assertEqual(sorted(repo_pins()["keys"]), ["openbao:transit/sdlc-agent-runner-aws:v1", "openbao:transit/sdlc-agent-runner-mac:v1",
                                                       "openbao:transit/sdlc-conveyor-batch-aws:v1", "openbao:transit/sdlc-conveyor-batch:v1",
                                                       "openbao:transit/sdlc-gateway:v1"])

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
        text = f"a push to a batch branch needs a batch pass whose last listed commit is {head}, or a full item pass"
        # Same tree, but the pass names another head: a stale or another batch's pass.
        self.refused(text, [envelope(dict(good, commits=[head, "b" * 40]), BATCH, CB)], settings=cluster, pushed=head)
        self.refused(text, [envelope(dict(good, commits=["b" * 40]), BATCH, CB)], settings=cluster, pushed=head)
        # A conveyor-batch item pass on the same tree never counts for a batch push.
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

    def test_batch_push_takes_a_full_one_item_gateway_pass(self):
        # A one-item batch current with main has the item's own tree: the gateway's full item pass for it counts.
        head = "9" * 40
        text = f"a push to a batch branch needs a batch pass whose last listed commit is {head}, or a full item pass"
        full = statement(checks=[{"id": "typecheck", "result": "pass"}, {"id": "go-test", "result": "pass"},
                                 {"id": "design", "result": "pass"}], skipped=[])
        ok, lines = run([envelope(full)], pushed=head)
        self.assertTrue(ok, lines)
        # An optional check skipped (a missing need): not full, so the batch Job runs.
        self.refused(text, [envelope(statement())], pushed=head)
        # Two work items: that combined tree was never checked as such.
        st = dict(full)
        st["work_items"] = st["work_items"] + ["01a23f4b-a5c6-7bcc-96b3-000000000002"]
        self.refused(text, [envelope(st)], pushed=head)
        # A pass that skipped a runs_in: batch check (inline, as the gateway's checker writes it).
        skip = dict(full)
        skip["checks"] = [dict(c) for c in full["checks"]] + [{"id": "e2e", "result": "skipped", "reason": "runs in batch-test: x",
                                                                "duration_ms": 0, "tests": 0}]
        batch_only = SETTINGS.replace(b"    optional: true\n", b"    optional: true\n  - id: e2e\n    run: x\n    runs_in: batch\n"
                                                             b"    runs_in_reason: x\n")
        digest = "sha256:" + hashlib.sha256(batch_only).hexdigest()
        skip["settings_digest"] = digest
        ok, lines = run([envelope(skip)], settings=batch_only)  # outside a batch push it is a fine item pass
        self.assertTrue(ok, lines)
        self.refused(text, [envelope(skip)], settings=batch_only, pushed=head)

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
                    {"keys": {GW: {"public_key_pem": GATEWAY.pem, "revoked": 1}}},
                    {"keys": {GW: {"public_key_pem": GATEWAY.pem, "revoked": 0}}},
                    {"keys": {GW: {"public_key_pem": GATEWAY.pem, "revoke": True}}},
                    {"keys": {GW: {"public_key_pem": GATEWAY.pem, "valid_to": "soon"}}},
                    {"keys": [GATEWAY.pem]}, {"signers": pinned()["signers"]}, []):
            with self.subTest(str(bad)[:40]):
                self.assertRaises(v.Refused, run, [envelope(statement())], pinned_keys=bad)
        self.assertRaises(v.Refused, v.read_pinned, '{"keys": {"a": "x", "a": "y"}}')
        self.assertRaises(v.Refused, v.read_pinned, "{")


def pin_tracker(env):
    """Pins the test's stub tracker URL, as COCKPIT_SHA256 pins the real one."""
    return mock.patch.object(v, "COCKPIT_SHA256", hashlib.sha256(env["SDLC_COCKPIT"].encode()).hexdigest())


class Clock:
    """A stand-in for time.monotonic and time.sleep: sleeping moves it on, and each sleep is kept."""

    def __init__(self):
        self.t, self.slept = 1000.0, []

    def now(self):
        return self.t

    def sleep(self, s):
        self.slept.append(s)
        self.t += s


class Main(unittest.TestCase):
    """main() against a local stand-in for GitHub's API, the OIDC endpoint and Cockpit."""

    def serve(self, routes):
        seen = []

        class H(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                seen.append((self.path, self.headers.get("Authorization")))
                body = next((b for prefix, b in routes.items() if self.path.startswith(prefix)), None)
                body = body(self.path) if callable(body) else body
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

    def run_main(self, routes, pinned_keys, clock=None, **more):
        base, seen = self.serve(routes)
        clock = clock or Clock()
        env = {"SDLC_PINNED_SIGNERS_FILE": self.pins_file(pinned_keys), **more,
               "SDLC_REPO": REPO, "SDLC_SHA": "9" * 40, "SDLC_COCKPIT": base + "/cockpit", "GITHUB_API_URL": base + "/gh",
               "GITHUB_TOKEN": "gh-token", "SDLC_TEST_ALLOW_HTTP": "1",
               "ACTIONS_ID_TOKEN_REQUEST_URL": base + "/oidc?v=1", "ACTIONS_ID_TOKEN_REQUEST_TOKEN": "req-token"}
        out = io.StringIO()
        with mock.patch.dict(os.environ, env, clear=True), contextlib.redirect_stdout(out), pin_tracker(env):
            code = v.main(sleep=clock.sleep, clock=clock.now)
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

    def batch_routes(self, passes, fails=(), between=None):
        """Routes for a batch push: passes/fails are lists of attestations, or a list of lists answered in turn
        (the last answer repeats). between: an HTTP status a look answers with instead, by look number."""
        cluster = SETTINGS.replace(b"checks_run_in: workspace", b"checks_run_in: cluster")
        routes = self.routes([])
        routes[f"/gh/repos/{REPO}/contents/sdlc.yaml?ref={'9' * 40}"] = cluster
        looks = {"pass": 0, "fail": 0}

        def answer(path):
            outcome = "fail" if "outcome=fail" in path else "pass"
            looks[outcome] += 1
            turns = passes if outcome == "pass" else fails
            if turns and isinstance(turns[0], list):
                turns = turns[min(looks[outcome], len(turns)) - 1]
            return json.dumps({"attestations": list(turns)}).encode()
        routes["/cockpit/v1/sdlc/attestations?"] = answer
        self.looks = looks
        return routes

    def batch_statement(self, **more):
        cluster = SETTINGS.replace(b"checks_run_in: workspace", b"checks_run_in: cluster")
        return statement(**dict(dict(scope="batch", batch="cockpit-2026-12-12-01", checks_run_in="cluster",
                                     signer="conveyor-batch", settings_digest="sha256:" + hashlib.sha256(cluster).hexdigest(),
                                     base="a" * 40, commits=["b" * 40, "9" * 40]), **more))

    def batch_fail(self, **more):
        return self.batch_statement(**dict(dict(outcome="fail", checks=[{"id": "typecheck", "result": "pass"},
                                                                        {"id": "go-test", "result": "fail"}]), **more))

    BATCH_PUSH = {"SDLC_PUSH_REF": "refs/heads/conveyor/batch-12"}

    def test_a_batch_push_waits_for_the_jobs_pass(self):
        # Conveyor publishes the branch at combine: the pass comes later, and the check waits for it.
        good = envelope(self.batch_statement(), BATCH, CB)
        clock = Clock()
        code, out, seen = self.run_main(self.batch_routes([[], [], [], [good]]), pins(), clock=clock, **self.BATCH_PUSH)
        self.assertEqual(code, 0, out)
        self.assertIn("Signed pass", out)
        self.assertEqual(clock.slept, [15, 30, 60])  # backoff, doubling
        self.assertEqual(self.looks, {"pass": 4, "fail": 3})
        self.assertEqual(out.count("No signed pass yet for batch head " + "9" * 40), 3)
        # A fresh OIDC token for every look, never Cockpit's or GitHub's token on another host.
        self.assertEqual(sum(1 for p, _ in seen if p.startswith("/oidc")), 7)
        self.assertNotIn("::error::", out)

    def test_a_batch_push_fails_when_the_job_signs_a_fail(self):
        fail = envelope(self.batch_fail(), BATCH, CB)
        clock = Clock()
        code, out, _ = self.run_main(self.batch_routes([], [[], [fail]]), pins(), clock=clock, **self.BATCH_PUSH)
        self.assertEqual(code, 1, out)
        self.assertEqual(clock.slept, [15])  # no waiting on once the Job has said fail
        self.assertIn("::error::The batch Job recorded a failure: " + CB + " signed a fail for batch cockpit-2026-12-12-01, "
                      "head " + "9" * 40 + f", tree {TREE}: go-test failed.", out)

    def test_a_pass_wins_over_a_fail(self):
        # Seen in the same look (a Job rerun on the same head that passed): the pass counts.
        good, fail = envelope(self.batch_statement(), BATCH, CB), envelope(self.batch_fail(), BATCH, CB)
        code, out, _ = self.run_main(self.batch_routes([good], [fail]), pins(), **self.BATCH_PUSH)
        self.assertEqual(code, 0, out)

    def test_only_a_proven_fail_for_this_head_ends_the_wait(self):
        # Cockpit's word alone never ends the wait: each of these only keeps it waiting, to the end.
        cases = {
            "another head": envelope(self.batch_fail(commits=["9" * 40, "b" * 40]), BATCH, CB),
            "an item fail": envelope(self.batch_fail(scope="item", base=None, commits=None, batch=None), BATCH, CB),
            "the gateway's key": envelope(self.batch_fail(), GATEWAY, GW),
            "an unpinned key": envelope(self.batch_fail(), OTHER, CB),
            "another tree": envelope(self.batch_fail(tree="c" * 40), BATCH, CB),
            "another repo": envelope(self.batch_fail(repo="910-software-solutions/jig"), BATCH, CB),
            "a pass in the fail list": envelope(self.batch_statement(commits=["b" * 40, "8" * 40]), BATCH, CB),
            "before the key": envelope(self.batch_fail(finished_at="2026-12-01T00:00:00Z"), BATCH, CB),
            "unreadable": {"envelope": {"payloadType": v.PAYLOAD_TYPE, "payload": "!!", "signatures": []}},
        }
        for name, fail in cases.items():
            with self.subTest(name):
                clock = Clock()
                code, out, _ = self.run_main(self.batch_routes([], [fail]), pins(), clock=clock, **self.BATCH_PUSH)
                self.assertEqual(code, 1, out)
                self.assertNotIn("recorded a failure:", out)
                self.assertEqual(sum(clock.slept), v.WAIT_SECONDS)
                self.assertIn(f"::error::No signed pass for batch head {'9' * 40} (tree {TREE}) after waiting 60 min, "
                              "and the batch Job recorded no failure for it.", out)

    def test_the_wait_is_bounded(self):
        clock = Clock()
        stale = envelope(self.batch_statement(commits=["9" * 40, "b" * 40]), BATCH, CB)  # another batch's pass
        code, out, _ = self.run_main(self.batch_routes([stale]), pins(), clock=clock, **self.BATCH_PUSH)
        self.assertEqual(code, 1, out)
        self.assertEqual(v.WAIT_SECONDS, 3600)  # the Job's worst case
        self.assertEqual(sum(clock.slept), 3600)
        self.assertEqual(max(clock.slept), v.MOST_BETWEEN)
        self.assertEqual(clock.slept[:6], [15, 30, 60, 120, 240, 300])
        self.assertLess(len(clock.slept), 20)
        self.assertIn("::notice::Not counted: a push to a batch branch needs a batch pass whose last listed commit is", out)

    def test_a_pull_request_looks_once(self):
        # Every trigger but a batch push: the pass must already be there. No wait, no fail lookup.
        clock = Clock()
        code, out, seen = self.run_main(self.routes([]), pins(), clock=clock)
        self.assertEqual(code, 1, out)
        self.assertEqual(clock.slept, [])
        self.assertFalse(any("outcome=fail" in p for p, _ in seen))
        self.assertIn(f"::error::No valid signed pass for tree {TREE}.", out)
        self.assertNotIn("No signed pass yet", out)

    def test_a_passing_outage_keeps_a_batch_push_waiting(self):
        good = envelope(self.batch_statement(), BATCH, CB)
        routes = self.batch_routes([good])
        down = {"n": 0}
        real = routes["/cockpit/v1/sdlc/signers"]

        class Down(Exception):
            pass

        def signers(path):
            down["n"] += 1
            if down["n"] <= 2:
                raise Down()  # the stub drops the connection with no answer
            return real
        routes["/cockpit/v1/sdlc/signers"] = signers
        clock = Clock()
        code, out, _ = self.run_main(routes, pins(), clock=clock, **self.BATCH_PUSH)
        self.assertEqual(code, 0, out)
        self.assertEqual(clock.slept, [15, 30])
        self.assertIn("the last look failed (", out)

    def test_an_outage_to_the_end_fails_closed(self):
        routes = self.batch_routes([])
        for status, waits in ((503, True), (429, True), (404, False), (401, False)):
            with self.subTest(status):
                with mock.patch.object(v, "fetch", side_effect=self.fetch_failing_cockpit(status)):
                    clock = Clock()
                    if waits:
                        code, out, _ = self.run_main(routes, pins(), clock=clock, **self.BATCH_PUSH)
                        self.assertEqual(code, 1, out)
                        self.assertEqual(sum(clock.slept), v.WAIT_SECONDS)
                        self.assertIn("after waiting 60 min; the last look could not verify (HTTPError).", out)
                    else:
                        with self.assertRaises(urllib.error.HTTPError):
                            self.run_main(routes, pins(), clock=clock, **self.BATCH_PUSH)
                        self.assertEqual(clock.slept, [])

    def fetch_failing_cockpit(self, status):
        real = v.fetch

        def fetch(url, headers=None, timeout=20):
            if "/cockpit/v1/" in url:
                raise urllib.error.HTTPError(url, status, "x", {}, None)
            return real(url, headers, timeout)
        return fetch

    def test_unsigned_text_starts_no_workflow_command(self):
        # A keyid from the unsigned envelope must not inject ::error:: or ::add-mask:: lines.
        bad = envelope(statement(), keyid="x\n::add-mask::secret\r\n::error::forged")
        code, out, _ = self.run_main(self.routes([bad]), pins())
        self.assertEqual(code, 1)
        self.assertIn("an unknown key id is not pinned", out)
        self.assertNotIn("forged", out)
        for line in out.splitlines():
            self.assertTrue(line.startswith(("::notice::Not counted:", "::error::No valid signed pass")) or "::" not in line, line)

    def test_no_attestation(self):
        code, out, _ = self.run_main(self.routes([]), pins())
        self.assertEqual(code, 1)
        self.assertIn(f"No valid signed pass for tree {TREE}", out)

    def test_empty_pins_fail_before_any_request(self):
        base, seen = self.serve(self.routes([envelope(statement())]))
        env = {"SDLC_REPO": REPO, "SDLC_SHA": "9" * 40, "SDLC_COCKPIT": base + "/cockpit", "GITHUB_API_URL": base + "/gh",
               "GITHUB_TOKEN": "gh-token", "SDLC_PINNED_SIGNERS_FILE": self.pins_file({"keys": {}}),
               "ACTIONS_ID_TOKEN_REQUEST_URL": base + "/oidc?v=1", "ACTIONS_ID_TOKEN_REQUEST_TOKEN": "req-token"}
        with mock.patch.dict(os.environ, env, clear=True), pin_tracker(env):
            with self.assertRaises(v.Refused) as e:
                v.main()
        self.assertIn("no signer keys are pinned yet", str(e.exception))
        self.assertEqual(seen, [])

    def test_another_tracker_exits_2_before_any_request(self):
        # Review dotgithub-4 S1: a repo-level SDLC_COCKPIT can't point the verifier, or its token, elsewhere.
        good = pins()
        for url in ("{base}/cockpit", "https://cockpit.example", "{base}/cockpit/"):
            with self.subTest(url=url):
                base, seen = self.serve(self.routes([envelope(statement())]))
                out = io.StringIO()
                env = {"SDLC_PINNED_SIGNERS_FILE": self.pins_file(good), "SDLC_REPO": REPO, "SDLC_SHA": "9" * 40,
                       "SDLC_COCKPIT": url.format(base=base), "GITHUB_API_URL": base + "/gh", "GITHUB_TOKEN": "gh-token",
                       "SDLC_TEST_ALLOW_HTTP": "1", "ACTIONS_ID_TOKEN_REQUEST_URL": base + "/oidc?v=1",
                       "ACTIONS_ID_TOKEN_REQUEST_TOKEN": "req-token"}
                with mock.patch.dict(os.environ, env, clear=True), contextlib.redirect_stdout(out), \
                        mock.patch.object(v, "COCKPIT_SHA256", hashlib.sha256(b"https://cockpit.example.org").hexdigest()), \
                        self.assertRaises(SystemExit) as e:
                    v.main()
                self.assertEqual(e.exception.code, 2)
                self.assertEqual(out.getvalue().strip(), "::error::SDLC_COCKPIT is not the pinned tracker (its sha256 is not COCKPIT_SHA256)")
                self.assertEqual(seen, [])

    def test_the_pinned_tracker_digest(self):
        self.assertRegex(v.COCKPIT_SHA256, r"^[0-9a-f]{64}$")
        with mock.patch.dict(os.environ, {"SDLC_COCKPIT": "https://cockpit.example"}), \
                mock.patch.object(v, "COCKPIT_SHA256", hashlib.sha256(b"https://cockpit.example").hexdigest()):
            self.assertEqual(v.cockpit_url(), "https://cockpit.example")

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

    def test_auth_headers_are_unredirected(self):
        # Redirects are refused, but the header must not be one a redirect could carry:
        # urllib copies only req.headers to the next request, never unredirected_hdrs.
        cap = Capture(lambda: EndlessAnswer(self))
        with mock.patch.object(v, "OPENER", cap), mock.patch.object(v, "MAX_BODY", 16), self.assertRaises(v.Refused):
            v.fetch("https://cockpit.example/x", {"Authorization": "Bearer secret"})
        req = cap.reqs[0]
        self.assertEqual(req.unredirected_hdrs.get("Authorization"), "Bearer secret")
        self.assertNotIn("Authorization", req.headers)
        nxt = urllib.request.HTTPRedirectHandler().redirect_request(req, None, 302, "Found", {}, "https://elsewhere.example/y")
        self.assertNotIn("Authorization", dict(nxt.header_items()))
        self.assertNotIn("Bearer secret", repr(nxt.header_items()))

    def test_an_endless_body_is_refused_without_reading_it_all(self):
        answer = EndlessAnswer(self)
        with mock.patch.object(v, "OPENER", Capture(lambda: answer)), self.assertRaises(v.Refused) as e:
            v.fetch("https://cockpit.example/x")
        self.assertIn("over 8 MiB", str(e.exception))
        self.assertLessEqual(answer.given, v.MAX_BODY + 1)

    def test_the_auth_header_never_reaches_a_redirect_target(self):
        # P12/F4 (STEGO), on real sockets: server A redirects to server B on another port.
        a_seen, b_seen = redirect_pair(self)
        with mock.patch.dict(os.environ, {"SDLC_TEST_ALLOW_HTTP": "1"}, clear=True):
            with self.assertRaises(urllib.error.HTTPError) as e:
                v.fetch(a_seen.url + "/from", {"Authorization": "Bearer secret"})
            self.assertEqual(e.exception.code, 302)
            self.assertEqual(b_seen, [])  # the redirect is never followed
            # Even if it were (urllib's stock redirect handler), B would get no Authorization header.
            with mock.patch.object(v, "OPENER", urllib.request.build_opener()):
                self.assertEqual(v.fetch(a_seen.url + "/from", {"Authorization": "Bearer secret"}), b"ok")
        self.assertEqual(a_seen, [("/from", "Bearer secret")] * 2)
        self.assertEqual(b_seen, [("/to", None)])

    def test_an_endless_answer_on_a_real_socket_is_cut_off(self):
        # P14/F1 (STEGO): a server that never stops sending; at most MAX_BODY + 1 bytes are read.
        base, sent, reads, opener = endless_server(self, v.OPENER)
        with mock.patch.dict(os.environ, {"SDLC_TEST_ALLOW_HTTP": "1"}, clear=True), \
                mock.patch.object(v, "MAX_BODY", 1 << 20), mock.patch.object(v, "OPENER", opener), \
                self.assertRaises(v.Refused):
            v.fetch(base + "/endless")
        self.assertLessEqual(sum(reads), (1 << 20) + 1)
        self.assertTrue(sent.wait(20), "the server never saw the client hang up")
        self.assertLess(sent.n, ENDLESS_LIMIT)  # it stopped because the client closed, not at the end


ENDLESS_LIMIT = 256 << 20


def stub_server(test, handler):
    srv = http.server.HTTPServer(("127.0.0.1", 0), handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    test.addCleanup(srv.server_close)
    test.addCleanup(srv.shutdown)
    return f"http://127.0.0.1:{srv.server_port}"


class Seen(list):
    """The (path, Authorization) pairs a stub server saw, and its base URL."""
    url = None


def redirect_pair(test):
    """Two stub servers: A answers 302 to B's /to (another port, so another origin); B answers ok."""
    a_seen, b_seen = Seen(), Seen()

    class B(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            b_seen.append((self.path, self.headers.get("Authorization")))
            self.send_response(200)
            self.send_header("Content-Length", "2")
            self.end_headers()
            self.wfile.write(b"ok")

        def log_message(self, *a):
            pass

    b_seen.url = stub_server(test, B)

    class A(B):
        def do_GET(self):
            a_seen.append((self.path, self.headers.get("Authorization")))
            self.send_response(302)
            self.send_header("Location", b_seen.url + "/to")
            self.send_header("Content-Length", "0")
            self.end_headers()

    a_seen.url = stub_server(test, A)
    return a_seen, b_seen


def endless_server(test, opener):
    """A stub server whose answer has no length and never ends (up to ENDLESS_LIMIT), and an opener that
    wraps `opener` and records every read's size. sent.n is what the server wrote before the client hung up."""
    sent, reads = threading.Event(), []
    sent.n = 0

    class H(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            self.send_response(200)
            self.end_headers()
            chunk = b"x" * (64 << 10)
            try:
                while sent.n < ENDLESS_LIMIT:
                    self.wfile.write(chunk)
                    sent.n += len(chunk)
            except OSError:
                pass
            sent.set()

        def log_message(self, *a):
            pass

    class Counted:
        def __init__(self, r):
            self.r = r

        def __enter__(self):
            return self

        def __exit__(self, *a):
            self.r.close()
            return False

        def __getattr__(self, name):
            return getattr(self.r, name)

        def read(self, n=-1):
            if n is None or n < 0:
                test.fail("read() without a bound reads the whole answer")
            data = self.r.read(n)
            reads.append(len(data))
            return data

    class Opener:
        def open(self, req, timeout=None):
            return Counted(opener.open(req, timeout=timeout))

    return stub_server(test, H), sent, reads, Opener()


class EndlessAnswer:
    """A 200 whose body never ends: read(n) gives n bytes; an unbounded read() fails the test."""

    status = 200

    def __init__(self, test):
        self.test, self.given = test, 0

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False

    def read(self, n=-1):
        if n is None or n < 0:
            self.test.fail("read() without a bound reads the whole answer")
        self.given += n
        return b"x" * n


class Capture:
    """An opener that keeps the Request it was given and answers with answer()."""

    def __init__(self, answer):
        self.answer, self.reqs = answer, []

    def open(self, req, timeout=None):
        self.reqs.append(req)
        return self.answer()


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


HERE = os.path.dirname(os.path.abspath(__file__))
# Every variable the review asked for (dotgithub-2 S1-S3); both guards must cover at least these.
REQUIRED_GUARDED = {"PATH", "HOME", "PYTHONPATH", "TMPDIR", "LD_PRELOAD", "LD_LIBRARY_PATH", "BASH_ENV", "ENV",
                    "OPENSSL_CONF", "OPENSSL_MODULES", "SSL_CERT_FILE", "SSL_CERT_DIR",
                    # N3: git finds programs and config through these.
                    "GIT_EXEC_PATH", "GIT_CONFIG_GLOBAL", "GIT_CONFIG_SYSTEM"}
CLEAN = {"PATH": "/usr/bin:/bin", "HOME": "/home/runner"}
SAMPLE = {"PATH": "/usr/bin:/cache/bin", "PYTHONPATH": "/usr/lib/py:/cache/py", "LD_LIBRARY_PATH": "/usr/lib:/cache/lib",
          "LD_PRELOAD": "/usr/lib/x.so /cache/x.so", "SSL_CERT_DIR": "/etc/ssl/certs:/cache/certs"}
# Settings every guard must let through.
GUARD_OK = [{"PATH": "/usr/bin", "HOME": "/home/runner"},
            {"PATH": "/usr/bin", "PYTHONPATH": "", "LD_PRELOAD": "", "GIT_CONFIG_PARAMETERS": ""},
            {"PATH": "/usr/local/bin:/usr/bin", "LD_LIBRARY_PATH": "/usr/lib;/lib:/usr/lib64",
             "SSL_CERT_DIR": "/etc/ssl/certs:/usr/share/ca-certificates", "GIT_CONFIG_GLOBAL": "/dev/null",
             "GIT_CONFIG_NOSYSTEM": "1", "GIT_EXEC_PATH": "/usr/lib/git-core"}]


def poisonings(link):
    """(env, why) pairs every guard must refuse. `link` is a symlink whose target is under a /cache dir."""
    out = [({k: SAMPLE.get(k, "/cache/x")}, f"{k} names /cache") for k in sorted(REQUIRED_GUARDED)]
    out += [({k: SAMPLE.get(k, "/cache/x").replace("/cache/", link + "/")}, f"{k} symlink into /cache")
            for k in sorted(REQUIRED_GUARDED)]
    out += [({"PATH": "/usr/bin:/opt/x/cache/bin"}, "substring"), ({"PATH": ""}, "empty PATH"),
            ({"PATH": "/usr/bin::/bin"}, "empty PATH entry"), ({"PATH": ":/usr/bin"}, "leading empty entry"),
            ({"PATH": "/usr/bin:"}, "trailing empty entry"), ({"PATH": "/usr/bin:bin"}, "relative PATH entry"),
            ({"PATH": "/usr/bin:."}, "dot PATH entry"), ({"LD_LIBRARY_PATH": "/usr/lib::/lib"}, "empty LD entry")]
    # S1: ld.so also splits LD_LIBRARY_PATH on semicolons, and OpenSSL splits SSL_CERT_DIR on colons.
    out += [({"LD_LIBRARY_PATH": "/usr/lib;/cache/lib"}, "LD_LIBRARY_PATH ; /cache"),
            ({"LD_LIBRARY_PATH": "/usr/lib;" + link + "/bin"}, "LD_LIBRARY_PATH ; symlink into /cache"),
            ({"LD_LIBRARY_PATH": "/usr/lib;lib"}, "LD_LIBRARY_PATH ; relative"),
            ({"LD_LIBRARY_PATH": "/usr/lib;"}, "LD_LIBRARY_PATH ; empty"),
            ({"LD_LIBRARY_PATH": ";/usr/lib"}, "LD_LIBRARY_PATH leading ; empty"),
            ({"SSL_CERT_DIR": "/etc/ssl/certs:" + link}, "SSL_CERT_DIR : symlink into /cache"),
            ({"SSL_CERT_DIR": "/etc/ssl/certs:certs"}, "SSL_CERT_DIR : relative"),
            ({"SSL_CERT_DIR": "/etc/ssl/certs:"}, "SSL_CERT_DIR : empty"),
            ({"SSL_CERT_DIR": "certs"}, "SSL_CERT_DIR relative")]
    # N3: git's own paths, and any GIT_CONFIG_* that carries config itself.
    out += [({"GIT_CONFIG_GLOBAL": "gitconfig"}, "GIT_CONFIG_GLOBAL relative"),
            ({"GIT_CONFIG": link + "/gitconfig"}, "GIT_CONFIG symlink into /cache"),
            ({"GIT_CONFIG_PARAMETERS": "'core.hookspath'='/tmp/h'"}, "GIT_CONFIG_PARAMETERS set"),
            ({"GIT_CONFIG_COUNT": "1", "GIT_CONFIG_KEY_0": "core.fsmonitor", "GIT_CONFIG_VALUE_0": "/tmp/x"},
             "GIT_CONFIG_COUNT/KEY/VALUE set"),
            ({"GIT_CONFIG_KEY_3": "core.pager"}, "a lone GIT_CONFIG_KEY_n")]
    return out


def symlink_into_cache(tmp):
    """A symlink whose own name has no /cache, pointing into a directory named cache."""
    real = os.path.join(tmp, "real", "cache")
    os.makedirs(os.path.join(real, "bin"))
    link = os.path.join(tmp, "innocent")
    os.symlink(real, link)
    return link


WORKFLOW = os.path.join(HERE, "sdlc-signed-pass.yml")
# A repo may vendor sdlc/ without the workflow (or with a dangling sdlc-signed-pass.yml symlink):
# the tests that read it then skip, saying why, instead of failing.
needs_workflow = unittest.skipUnless(os.path.exists(WORKFLOW), "sdlc-signed-pass.yml is not next to this test "
                                     "(sdlc/ vendored without the workflow): workflow checks skipped")


def workflow():
    return open(WORKFLOW).read()


def run_steps():
    """Each job's (shell line, run: block dedented) from the generated workflow."""
    steps, cur, shell = [], None, None
    for line in workflow().splitlines():
        if line.strip().startswith("shell:"):
            shell = line.split("shell:", 1)[1].strip()
        elif line.strip() == "run: |":
            cur = []
            steps.append((shell, cur))
            shell = None
        elif cur is not None:
            if line and not line.startswith(" " * 10):
                cur = None
            else:
                cur.append(line[10:])
    return steps


def run_blocks():
    return [b for _, b in run_steps()]


def shell_part(block):
    """The block's shell lines before the first heredoc that is not shell (keys or Python)."""
    end = next(i for i, l in enumerate(block) if "<<'SDLC_" in l)
    return block[:end + 1]


def guard_script(block):
    """The block up to where it leaves the guard (the first line that writes or runs anything), plus a probe."""
    end = next(i for i, l in enumerate(block) if l.startswith(("/usr/bin/cat ", "/usr/bin/python3 ")))
    head = block[:end]
    assert head[0] == "set -euo pipefail" and not any("python3" in l for l in head)
    return "\n".join(head) + '\necho "guard-passed $(pwd -P) $TMPDIR"\n'


class Runner(unittest.TestCase):
    """The shared, writable /cache mount (infra, 4 Dec; review dotgithub-2 S1-S4): no tool is found on
    PATH, and a guarded variable or temp dir that names /cache or resolves into it stops the job with exit 2."""

    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(subprocess.run, ["/usr/bin/rm", "-rf", self.tmp])
        self.link = symlink_into_cache(self.tmp)
        self.runner_temp = os.path.join(self.tmp, "runner-temp")
        os.mkdir(self.runner_temp)

    def bash(self, shell, script, env):
        """Run the script the way Actions does: the step's shell line, {0} replaced by the script file."""
        path = os.path.join(self.tmp, "step.sh")
        with open(path, "w") as f:
            f.write(script)
        argv = shell.split()
        return subprocess.run([path if a == "{0}" else a for a in argv], env=env, capture_output=True, text=True,
                              timeout=30, cwd=self.tmp)

    # 1. What the guard checks

    @needs_workflow
    def test_guards_cover_the_same_variables(self):
        self.assertTrue(REQUIRED_GUARDED <= set(v.GUARDED_VARS), REQUIRED_GUARDED - set(v.GUARDED_VARS))
        for b in run_blocks():
            line = next(l for l in b if l.startswith("sdlc_vars="))
            self.assertEqual(set(line.split("=", 1)[1].strip('"').split()), set(v.GUARDED_VARS))

    def test_openssl_by_absolute_path(self):
        self.assertEqual(v.OPENSSL, "/usr/bin/openssl")
        with mock.patch.object(v.subprocess, "run", return_value=subprocess.CompletedProcess([], 0)) as run:
            self.assertTrue(v.signature_ok("-----BEGIN PUBLIC KEY-----\nAA==\n-----END PUBLIC KEY-----", b"m", b"s"))
        self.assertEqual(run.call_args.args[0][0], "/usr/bin/openssl")
        src = open(os.path.join(HERE, "verify_signed_pass.py")).read()
        self.assertNotIn('["openssl"', src)

    @needs_workflow
    def test_workflow_guard_runs_first_in_every_job(self):
        steps = run_steps()
        self.assertEqual(len(steps), 2)
        clean = dict(CLEAN, RUNNER_TEMP=self.runner_temp)
        for i, (shell, b) in enumerate(steps):
            script = guard_script(b)
            for env in [clean] + [dict(clean, **ok, TMPDIR="/var/tmp") for ok in GUARD_OK]:
                r = self.bash(shell, script, env)
                self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
                self.assertRegex(r.stdout.strip(), r"^guard-passed \S+ \S+$")
            for bad, why in poisonings(self.link):
                with self.subTest(job=i, why=why, env=bad):
                    r = self.bash(shell, script, dict(clean, **bad))
                    self.assertEqual(r.returncode, 2, r.stdout + r.stderr)
                    self.assertTrue(r.stdout.startswith("::error::"), r.stdout)
                    self.assertNotIn("guard-passed", r.stdout)

    def test_verifier_guard_exits_2_before_anything_else(self):
        script = os.path.join(HERE, "verify_signed_pass.py")
        # SDLC_COCKPIT is unset too: the guard must answer first.
        base = dict(CLEAN, SDLC_REPO=REPO, SDLC_SHA="9" * 40, TMPDIR=self.runner_temp)
        for bad, why in poisonings(self.link):
            with self.subTest(why=why, env=bad):
                r = subprocess.run(["/usr/bin/python3", "-I", script], env=dict(base, **bad), capture_output=True,
                                   text=True, timeout=30, cwd=self.tmp)
                self.assertEqual(r.returncode, 2, r.stdout + r.stderr)
                self.assertRegex(r.stdout.strip(), r"^::error::[A-Z0-9_]+ .*; refusing to run$")
        r = subprocess.run(["/usr/bin/python3", "-I", script], env=base, capture_output=True, text=True, timeout=30)
        self.assertEqual(r.stdout.strip(), "::error::SDLC_COCKPIT is not set")

    def test_env_guard(self):
        for bad, why in poisonings(self.link):
            out = io.StringIO()
            with self.subTest(why=why, env=bad), mock.patch.dict(os.environ, bad), contextlib.redirect_stdout(out), \
                    self.assertRaises(SystemExit) as e:
                v.env_guard()
            self.assertEqual(e.exception.code, 2)
        for ok in GUARD_OK:
            with self.subTest(ok=ok), mock.patch.dict(os.environ, dict(ok, TMPDIR=self.runner_temp), clear=True), \
                    mock.patch.object(v.tempfile, "tempdir", None):
                self.assertIsNone(v.env_guard())

    # 2. How it compares paths: realpath, so a symlink is followed (the poisonings above include one per variable)

    def test_env_problem_follows_symlinks_and_refuses_empty_or_relative_entries(self):
        self.assertIn("resolves into", v.env_problem("PATH", "/usr/bin:" + self.link + "/bin"))
        self.assertIn("resolves into", v.env_problem("OPENSSL_CONF", self.link + "/openssl.cnf"))
        self.assertIn("empty entry", v.env_problem("PATH", "/usr/bin::/bin"))
        self.assertIn("relative", v.env_problem("PATH", "/usr/bin:bin"))
        self.assertEqual(v.env_problem("PATH", ""), "is empty")
        self.assertIsNone(v.env_problem("PYTHONPATH", ""))
        self.assertIsNone(v.env_problem("PATH", "/usr/local/bin:/usr/bin:/bin"))
        self.assertIsNone(v.env_problem("HOME", "/home/runner/.cache/../x"))

    # 3. The temp dir

    @needs_workflow
    def test_workflow_temp_dir_is_runner_temp_checked(self):
        for i, (shell, b) in enumerate(run_steps()):
            script = guard_script(b)
            # An inherited TMPDIR is never used: the job's temp dir is under RUNNER_TEMP.
            r = self.bash(shell, script, dict(CLEAN, RUNNER_TEMP=self.runner_temp, TMPDIR="/var/tmp"))
            self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
            _, pwd, tmpdir = r.stdout.split()
            self.assertEqual(tmpdir, self.runner_temp)
            self.assertEqual(os.path.dirname(pwd), os.path.realpath(self.runner_temp))
            for env, why in ((dict(CLEAN), "RUNNER_TEMP unset"), (dict(CLEAN, RUNNER_TEMP=""), "RUNNER_TEMP empty"),
                             (dict(CLEAN, RUNNER_TEMP=self.link), "RUNNER_TEMP symlink into /cache"),
                             (dict(CLEAN, RUNNER_TEMP="tmp"), "RUNNER_TEMP relative")):
                with self.subTest(job=i, why=why):
                    r = self.bash(shell, script, env)
                    self.assertEqual(r.returncode, 2, r.stdout + r.stderr)
                    self.assertNotIn("guard-passed", r.stdout)
            # mktemp is checked once it has run, too.
            self.assertTrue(any(l.startswith('case "$(pwd -P)" in *"/cache"*)') for l in b))
            self.assertTrue(any(l == 'export TMPDIR="$RUNNER_TEMP"' for l in b))

    def test_python_temp_dir_outside_cache(self):
        out = io.StringIO()
        with mock.patch.dict(os.environ, {"PATH": "/usr/bin", "HOME": "/home/runner"}, clear=True), \
                mock.patch.object(v.tempfile, "gettempdir", return_value=self.link), \
                contextlib.redirect_stdout(out), self.assertRaises(SystemExit) as e:
            v.env_guard()
        self.assertEqual(e.exception.code, 2)
        self.assertIn("temp dir", out.getvalue())
        with mock.patch.object(v.tempfile, "tempdir", self.link + "/bin"), \
                mock.patch.object(v.subprocess, "run", return_value=subprocess.CompletedProcess([], 0)) as run:
            with self.assertRaises(v.Refused):
                v.signature_ok("-----BEGIN PUBLIC KEY-----\nAA==\n-----END PUBLIC KEY-----", b"m", b"s")
        run.assert_not_called()

    # 4. Absolute paths

    @needs_workflow
    def test_every_tool_by_absolute_path(self):
        steps = run_steps()
        self.assertEqual(len(steps), 2)
        for shell, b in steps:
            self.assertEqual(shell, "/usr/bin/bash --noprofile --norc -euo pipefail {0}")
            calls = [l for l in b if "python3 -I -" in l]
            self.assertEqual(len(calls), 1, b[:12])
            self.assertRegex(calls[0], r"(^|\s)/usr/bin/python3 -I - <<'SDLC_PY'$")
            for l in (l for l in shell_part(b) if not l.lstrip().startswith("#")):
                self.assertNotRegex(l, r"(^|[\s;|&(]|\$\()(python3?|openssl|bash|sh|mktemp|cat|realpath|tee|env)\b(?![-=])",
                                    "a bare tool name is looked up on PATH")
        keys = [l for l in run_blocks()[0] if "signers.pinned.json <<" in l]
        self.assertEqual(keys, ["/usr/bin/cat > signers.pinned.json <<'SDLC_KEYS'"])
        self.assertTrue(all(any(l.startswith("sdlc_dir=$(/usr/bin/mktemp -d)") for l in b) for b in run_blocks()))

    # 5. Docs: publish-settings can fail (the guard, a missing tool)

    @needs_workflow
    def test_publish_settings_is_not_said_never_to_fail(self):
        self.assertNotRegex(workflow(), r"Never\s+(#\s*)?fails")
        self.assertIn("guard (exit 2)", workflow())

    @unittest.skipUnless(os.path.exists(os.path.join(HERE, "README.md")), "README.md is not next to this test")
    def test_readme_does_not_say_publish_settings_never_fails(self):
        self.assertNotRegex(open(os.path.join(HERE, "README.md")).read(), r"Never\s+(#\s*)?fails")


def jobs():
    """{job id: its lines} from the generated workflow (two-space job ids under jobs:)."""
    out, cur = {}, None
    lines = workflow().splitlines()
    for line in lines[lines.index("jobs:") + 1:]:
        if line.startswith("  ") and not line.startswith("   ") and line.rstrip().endswith(":"):
            cur = out.setdefault(line.strip()[:-1], [])
        elif cur is not None:
            cur.append(line)
    return out


def concurrency(job_lines):
    """(group, cancel-in-progress) of a job's own concurrency: block, or None."""
    if "    concurrency:" not in job_lines:
        return None
    i = job_lines.index("    concurrency:")
    block = {}
    for line in job_lines[i + 1:]:
        if not line.startswith("      "):
            break
        k, val = line.strip().split(":", 1)
        block[k] = val.strip()
    return block.get("group"), block.get("cancel-in-progress")


def render(expr, ctx):
    """A concurrency group with each ${{ github.x }} replaced from ctx (only plain lookups are allowed)."""
    def one(m):
        name = m.group(1)
        if name not in ctx:
            raise AssertionError(f"group uses ${{{{ {name} }}}}, which this test does not model")
        return ctx[name]
    return re.sub(r"\$\{\{\s*github\.([a-z_]+)\s*\}\}", one, expr)


class Concurrency(unittest.TestCase):
    """STEGO: a repo-wide group let a pull request's run claim the settings-publish group and cancel the
    publish. Only a push to main may share the publish group; nothing else in the workflow may name it."""

    @needs_workflow
    def test_only_a_push_to_main_shares_the_publish_group(self):
        self.assertFalse(any(l.startswith("concurrency:") for l in workflow().splitlines()),
                         "a workflow-level group is shared by every event")
        js = jobs()
        self.assertEqual(set(js), {"signed-pass", "publish-settings"})
        group, cancel = concurrency(js["publish-settings"])
        self.assertEqual(cancel, "false", "a publish in progress is never cancelled")
        for part in ("${{ github.repository }}", "${{ github.event_name }}", "${{ github.ref }}"):
            self.assertIn(part, group)
        self.assertIsNone(concurrency(js["signed-pass"]), "signed-pass must not share or cancel a group")
        publish = {"repository": REPO, "event_name": "push", "ref": "refs/heads/main"}
        main_group = render(group, publish)
        # pull_request_target runs with the base branch's ref, so the event name is what separates it.
        others = [dict(publish, event_name=e) for e in ("pull_request_target", "pull_request", "merge_group",
                                                         "workflow_call", "workflow_dispatch", "schedule")]
        others += [dict(publish, ref=r) for r in ("refs/pull/7/merge", "refs/heads/conveyor/batch-1",
                                                  "refs/heads/gh-readonly-queue/main/pr-7-abc", "refs/heads/feat/x")]
        others += [dict(publish, repository="910-software-solutions/other")]
        for ctx in others:
            with self.subTest(ctx=ctx):
                self.assertNotEqual(render(group, ctx), main_group)


class EveryEntryPoint(unittest.TestCase):
    """STEGO: every script's main() runs the /cache guard first, not only the verifier's
    (Runner.test_verifier_guard_exits_2_before_anything_else covers verify_signed_pass.py)."""

    def test_each_script_refuses_a_poisoned_environment(self):
        tmp = tempfile.mkdtemp()
        self.addCleanup(subprocess.run, ["/usr/bin/rm", "-rf", tmp])
        link = symlink_into_cache(tmp)
        scripts = [n for n in ("publish_settings.py", "first_parent_drift.py") if os.path.exists(os.path.join(HERE, n))]
        # SDLC_COCKPIT is unset: the guard must answer before anything else, even that.
        base = dict(CLEAN, SDLC_REPO=REPO, SDLC_SHA="9" * 40, TMPDIR=tmp)
        for name in scripts:
            for bad, why in poisonings(link) + [({"SSL_CERT_FILE": "/cache/ca.pem"}, "STEGO: SSL_CERT_FILE in /cache"),
                                                ({"TMPDIR": link}, "STEGO: TMPDIR symlink into /cache")]:
                with self.subTest(script=name, why=why, env=bad):
                    r = subprocess.run(["/usr/bin/python3", "-I", os.path.join(HERE, name)], env=dict(base, **bad),
                                       capture_output=True, text=True, timeout=30, cwd=tmp)
                    self.assertEqual(r.returncode, 2, r.stdout + r.stderr)
                    self.assertRegex(r.stdout.strip(), r"^::error::.*; refusing to run$")
            with self.subTest(script=name, why="clean"):
                r = subprocess.run(["/usr/bin/python3", "-I", os.path.join(HERE, name)], env=base,
                                   capture_output=True, text=True, timeout=30, cwd=tmp)
                self.assertEqual(r.stdout.strip(), "::error::SDLC_COCKPIT is not set")

    @unittest.skipUnless(os.path.exists(os.path.join(HERE, "publish_settings.py")), "publish_settings.py is not here")
    def test_publish_settings_carries_the_same_guard(self):
        def block(name):
            text = open(os.path.join(HERE, name)).read()
            return text[text.index("# >>> env guard"):text.index("# <<< env guard")]
        self.assertEqual(block("publish_settings.py"), block("verify_signed_pass.py"))

    @unittest.skipUnless(os.path.exists(os.path.join(HERE, "env_guard.sh")), "env_guard.sh is not here")
    def test_shell_guard_names_the_same_variables(self):
        sh = open(os.path.join(HERE, "env_guard.sh")).read().splitlines()
        line = next(l for l in sh if l.startswith("sdlc_vars="))
        self.assertEqual(line.split("=", 1)[1].strip('"').split(), list(v.GUARDED_VARS))
        self.assertIn('case " $sdlc_vars ' + " ".join(v.GIT_CONFIG_ALLOWED) + ' " in', [l.strip() for l in sh])


class NoHost(unittest.TestCase):
    """The shipped files name no host: SDLC_COCKPIT comes from the Actions variable `vars.SDLC_COCKPIT`
    (org, or repo for a personal account), so a public vendor such as Lathe carries no domain."""
    # Built from parts so this file doesn't contain it either.
    HOST = "jsk" + "sell"
    ENV_LINE = "          SDLC_COCKPIT: ${{ vars.SDLC_COCKPIT }}"

    def shipped(self):
        """Every file under sdlc/ (this directory) and, when it is there, the repo's .github/."""
        roots = [HERE] + [d for d in (os.path.join(os.path.dirname(HERE), ".github"),) if os.path.isdir(d)]
        for root in roots:
            for dirpath, dirs, files in os.walk(root):
                dirs[:] = [d for d in dirs if d != "__pycache__"]
                for f in files:
                    path = os.path.join(dirpath, f)
                    if os.path.exists(path):  # a dangling symlink is not shipped content
                        yield path

    def test_no_shipped_file_names_the_host(self):
        paths = list(self.shipped())
        self.assertIn(os.path.join(HERE, "verify_signed_pass.py"), paths)
        for path in paths:
            with self.subTest(path=path):
                self.assertNotIn(self.HOST, open(path, "rb").read().decode("utf-8", "replace").lower())

    @unittest.skipUnless(os.path.exists(os.path.join(HERE, "sdlc-signed-pass.template.yml")),
                         "sdlc-signed-pass.template.yml is not next to this test (vendored without it)")
    def test_template_takes_the_url_from_the_actions_variable(self):
        lines = [l for l in open(os.path.join(HERE, "sdlc-signed-pass.template.yml")).read().splitlines()
                 if "SDLC_COCKPIT:" in l]
        self.assertEqual(lines, [self.ENV_LINE] * 2)

    @needs_workflow
    def test_workflow_takes_the_url_from_the_actions_variable(self):
        self.assertEqual([l for l in workflow().splitlines() if "SDLC_COCKPIT:" in l], [self.ENV_LINE] * 2)


AGENT_AWS, AGENT_MAC, CI_AWS = "openbao:transit/sdlc-agent-runner-aws:v1", "openbao:transit/sdlc-agent-runner-mac:v1", "openbao:transit/sdlc-conveyor-batch-aws:v1"
RUNNER_AWS, RUNNER_MAC, RUNNER_CI = Key(), Key(), Key()
IMAGE = "ghcr.io/910-software-solutions/cockpit-ci@sha256:" + "ab" * 32
CLUSTER = SETTINGS.replace(b"checks_run_in: workspace   # decision 13", b"checks_run_in: cluster").replace(
    b"  - id: typecheck\n    run: pnpm -r typecheck\n", b"  - id: typecheck\n    run: pnpm -r typecheck\n    arch: any\n")
CITED_ID, CITING_ID = "01a23f4b-0000-7000-8000-000000000001", "01a23f4b-0000-7000-8000-000000000002"


def runner_pins():
    p = pins()
    p["keys"].update({k: key.pem for k, key in ((AGENT_AWS, RUNNER_AWS), (AGENT_MAC, RUNNER_MAC), (CI_AWS, RUNNER_CI))})
    return p


def runner_listed():
    c = pinned()
    c["signers"] += [signer(AGENT_AWS, "sdlc-agent-runner", RUNNER_AWS), signer(AGENT_MAC, "sdlc-agent-runner", RUNNER_MAC),
                     signer(CI_AWS, "conveyor-batch", RUNNER_CI)]
    return c


def runner_statement(arch="amd64", **more):
    f = {"runner.class": "aws-agent" if arch == "amd64" else "mac", "runner.spoke_id": "s1", "runner.arch": arch, "runner.image": IMAGE}
    for c in ("typecheck", "go-test", "design"):
        f[f"check.{c}.arch"] = arch
    st = statement(signer="sdlc-agent-runner", checks_run_in="cluster",
                   settings_digest="sha256:" + hashlib.sha256(CLUSTER).hexdigest(), facts=f,
                   checks=[{"id": "typecheck", "result": "pass"}, {"id": "go-test", "result": "pass"},
                           {"id": "design", "result": "pass"}], skipped=[])
    st.update(more)
    return st


def cite(st, check, cited):
    st["facts"][f"check.{check}.cached_from"] = cited


def cited_run():
    """The cited run: it passed go-test, failed design, so it is no pass of its own."""
    st = runner_statement(outcome="fail")
    st["checks"][2]["result"] = "fail"
    return dict(envelope(st, RUNNER_AWS, AGENT_AWS), id=CITED_ID)


def run_runners(atts, pushed=None):
    return v.decide(REPO, TREE, CLUSTER, runner_pins(), runner_listed(), {"attestations": atts}, pushed)


WORKSPACE_RUNNERS = CLUSTER.replace(b"checks_run_in: cluster", b"checks_run_in: workspace")


class RunnerPasses(unittest.TestCase):
    """runner_passes: true (sdlc-runners.md §8): a runner-signed item pass counts in a workspace repo; off, A3 as before."""

    def decide(self, settings, atts):
        return v.decide(REPO, TREE, settings, runner_pins(), runner_listed(), {"attestations": atts})

    def st(self, settings, **more):
        return runner_statement(settings_digest="sha256:" + hashlib.sha256(settings).hexdigest(), **more)

    def test_off_refuses_a_runner_pass_in_a_workspace_repo(self):
        ok, why = self.decide(WORKSPACE_RUNNERS, [envelope(self.st(WORKSPACE_RUNNERS), RUNNER_AWS, AGENT_AWS)])
        self.assertFalse(ok, why)
        self.assertTrue(any("needs 'workspace'" in w for w in why), why)
        off = WORKSPACE_RUNNERS.replace(b"checks:", b"runner_passes: false\nchecks:", 1)
        self.assertFalse(self.decide(off, [envelope(self.st(off), RUNNER_AWS, AGENT_AWS)])[0])

    def test_on_accepts_it(self):
        on = WORKSPACE_RUNNERS.replace(b"checks:", b"runner_passes: true\nchecks:", 1)
        ok, lines = self.decide(on, [envelope(self.st(on), RUNNER_AWS, AGENT_AWS)])
        self.assertTrue(ok, lines)
        # Every other rule still holds: a check missing, or one on an arch its rule refuses.
        st = self.st(on)
        st["checks"] = st["checks"][:2]
        self.assertFalse(self.decide(on, [envelope(st, RUNNER_AWS, AGENT_AWS)])[0])
        self.assertFalse(self.decide(on, [envelope(self.st(on, arch="arm64") | {"facts": dict(self.st(on, arch="arm64")["facts"], **{"runner.class": "mac"})},
                                                   RUNNER_MAC, AGENT_MAC)])[0])

    def test_a_gateway_pass_is_never_a_runner_pass(self):
        on = WORKSPACE_RUNNERS.replace(b"checks:", b"runner_passes: true\nchecks:", 1)
        digest = "sha256:" + hashlib.sha256(on).hexdigest()
        # The gateway's key on a statement that claims cluster (or claims the runner signer): refused.
        gw = statement(checks_run_in="cluster", settings_digest=digest, skipped=[],
                       checks=[{"id": "typecheck", "result": "pass"}, {"id": "go-test", "result": "pass"}, {"id": "design", "result": "pass"}])
        self.assertFalse(self.decide(on, [envelope(gw)])[0])
        self.assertFalse(self.decide(on, [envelope(dict(gw, signer="sdlc-agent-runner"))])[0])
        # Its own workspace pass is unchanged.
        self.assertTrue(self.decide(on, [envelope(dict(gw, checks_run_in="workspace"))])[0])

    def test_batch_scope_is_unaffected(self):
        on = WORKSPACE_RUNNERS.replace(b"checks:", b"runner_passes: true\nchecks:", 1)
        st = self.st(on, scope="batch", batch="cockpit-2026-12-15-1", base="a" * 40, commits=["b" * 40])
        self.assertFalse(self.decide(on, [envelope(st, RUNNER_AWS, AGENT_AWS)])[0])

    def test_reader(self):
        self.assertFalse(v.runner_passes("checks_run_in: workspace\n"))
        self.assertTrue(v.runner_passes("runner_passes: true\n"))
        for bad in ("runner_passes: yes\n", "runner_passes: true\nrunner_passes: true\n"):
            with self.assertRaises(v.Refused):
                v.runner_passes(bad)


class Runners(unittest.TestCase):
    """docs/design/sdlc-runners.md §8, §11: the runner classes' keys, the arch rule and cached_from."""

    def refused(self, text, atts, **kw):
        ok, why = run_runners(atts, **kw)
        self.assertFalse(ok, why)
        self.assertTrue(any(text in w for w in why), why)

    def test_agent_runner_item_pass(self):
        ok, lines = run_runners([envelope(runner_statement(), RUNNER_AWS, AGENT_AWS)])
        self.assertTrue(ok, lines)
        self.assertIn(AGENT_AWS, lines[0])

    def test_conveyor_batch_aws_key(self):
        st = statement(signer="conveyor-batch", checks_run_in="cluster", settings_digest="sha256:" + hashlib.sha256(CLUSTER).hexdigest(),
                       facts={"runner.class": "aws-ci", "runner.spoke_id": "c1", "runner.arch": "amd64"})
        ok, lines = run_runners([envelope(st, RUNNER_CI, CI_AWS)])
        self.assertTrue(ok, lines)

    def test_key_class(self):
        self.refused("class aws-agent's key, not mac's", [envelope(runner_statement(**{}) | {"facts": dict(runner_statement()["facts"], **{"runner.class": "mac"})}, RUNNER_AWS, AGENT_AWS)])
        st = runner_statement()
        st["facts"]["runner.class"] = "mac"  # Mac key, amd64 run
        self.refused("signs only arm64", [envelope(st, RUNNER_MAC, AGENT_MAC)])

    def test_citation_by_envelope_digest(self):
        """Runner v0.1.0 cites sha256:<digest of the cited envelope>."""
        cited = cited_run()
        good = runner_statement(finished_at="2026-12-04T06:00:00Z")
        cite(good, "go-test", v.envelope_digest(cited["envelope"]))
        ok, lines = run_runners([envelope(good, RUNNER_AWS, AGENT_AWS), {"envelope": cited["envelope"]}])
        self.assertTrue(ok, lines)

    def test_agent_runner_key_cannot_sign_conveyor_batch_or_a_batch(self):
        st = statement(signer="conveyor-batch", checks_run_in="cluster", settings_digest="sha256:" + hashlib.sha256(CLUSTER).hexdigest())
        self.refused("signer and key differ", [envelope(st, RUNNER_AWS, AGENT_AWS)])
        b = runner_statement(scope="batch", batch="b-1", base="b" * 40, commits=["c" * 40])
        self.refused("does not sign batch-scope", [envelope(b, RUNNER_AWS, AGENT_AWS)])

    def test_arch_any_on_arm64_and_amd64_only_check(self):
        # typecheck is arch: any, go-test undeclared (amd64): an arm64 pass of both doesn't count.
        self.refused("go-test passed on arm64", [envelope(runner_statement("arm64"), RUNNER_MAC, AGENT_MAC)])
        st = runner_statement("arm64")
        # go-test and design from amd64 results (cached hits), typecheck on arm64
        for c in ("go-test", "design"):
            st["facts"][f"check.{c}.arch"] = "amd64"
            cite(st, c, CITED_ID)
        cited = runner_statement()
        cited["checks"][0]["result"], cited["outcome"] = "fail", "fail"
        a = dict(envelope(cited, RUNNER_AWS, AGENT_AWS), id=CITED_ID)
        ok, lines = run_runners([envelope(st, RUNNER_MAC, AGENT_MAC), a])
        self.assertTrue(ok, lines)

    def test_cached_from(self):
        cited = cited_run()
        good = runner_statement(finished_at="2026-12-04T06:00:00Z")
        cite(good, "go-test", CITED_ID)
        ok, lines = run_runners([dict(envelope(good, RUNNER_AWS, AGENT_AWS), id=CITING_ID), cited])
        self.assertTrue(ok, lines)
        for text, mutate in [
            ("isn't here", lambda st: cite(st, "go-test", "01a23f4b-0000-7000-8000-00000000dead")),
            ("another repo, tree, settings or image", lambda st: st["facts"].update({"runner.image": IMAGE.replace("ab", "99")})),
            ("passed it on amd64, not arm64", lambda st: st["facts"].update({"runner.arch": "arm64", "runner.class": "mac",
                                                                              **{f"check.{c}.arch": "arm64" for c in ("typecheck", "go-test", "design")}})),
        ]:
            st = copy.deepcopy(good)
            mutate(st)
            key, kid = (RUNNER_MAC, AGENT_MAC) if st["facts"]["runner.arch"] == "arm64" else (RUNNER_AWS, AGENT_AWS)
            if text.startswith("passed"):  # go-test is amd64-only: declare it any so only the citation fails
                cl = CLUSTER.replace(b"    needs: [postgres]\n", b"    needs: [postgres]\n    arch: any\n").replace(
                    b"    optional: true\n", b"    optional: true\n    arch: any\n")
                ok, why = v.decide(REPO, TREE, cl, runner_pins(), runner_listed(), {"attestations": [
                    envelope(dict(st, settings_digest="sha256:" + hashlib.sha256(cl).hexdigest()), key, kid),
                    dict(envelope(dict(runner_statement(settings_digest="sha256:" + hashlib.sha256(cl).hexdigest(), outcome="fail"),
                                       checks=[{"id": "typecheck", "result": "fail"}, {"id": "go-test", "result": "pass"}]),
                                  RUNNER_AWS, AGENT_AWS), id=CITED_ID)]})
                self.assertFalse(ok, why)
                self.assertTrue(any(text in w for w in why), why)
                continue
            self.refused(text, [envelope(st, key, kid), cited])
        # A citation of a citation, and a cited key revoked in the pins.
        hop = runner_statement(finished_at="2026-12-04T07:00:00Z")
        cite(hop, "go-test", CITING_ID)
        # (good itself is a pass here, so look at what was said of hop alone.)
        good_list, why = v.verified_statements(REPO, TREE, CLUSTER, runner_pins(), runner_listed(), {"attestations": [
            envelope(hop, RUNNER_AWS, AGENT_AWS), dict(envelope(good, RUNNER_AWS, AGENT_AWS), id=CITING_ID), cited]})
        self.assertEqual(len(good_list), 1, why)
        self.assertNotEqual(good_list[0][1]["finished_at"], hop["finished_at"])
        self.assertTrue(any("didn't itself run" in w for w in why), why)
        homelab = "openbao:transit/sdlc-agent-runner-homelab:v1"
        hl = Key()
        p, c = runner_pins(), runner_listed()
        p["keys"][homelab] = hl.pem
        p["keys"][AGENT_AWS] = {"public_key_pem": RUNNER_AWS.pem, "revoked": True}
        c["signers"].append(signer(homelab, "sdlc-agent-runner", hl))
        ok, why = v.decide(REPO, TREE, CLUSTER, p, c, {"attestations": [envelope(good, hl, homelab), cited]})
        self.assertFalse(ok, why)
        self.assertTrue(any("doesn't verify" in w for w in why), why)

    def test_fast_path_takes_a_full_agent_runner_pass(self):
        ok, lines = run_runners([envelope(runner_statement(), RUNNER_AWS, AGENT_AWS)], pushed="e" * 40)
        self.assertTrue(ok, lines)

    def test_settings_arch(self):
        self.assertEqual(v.arch_rules(CLUSTER.decode()), {"typecheck": "any", "go-test": "amd64", "design": "amd64"})
        with self.assertRaises(v.Refused):
            v.settings(CLUSTER.replace(b"arch: any", b"arch: arm64").decode())


if __name__ == "__main__":
    unittest.main()
