import contextlib
import hashlib
import http.server
import io
import json
import os
import subprocess
import sys
import threading
import unittest
import urllib.error
import urllib.request
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import publish_settings as p  # noqa: E402

ENV = {"SDLC_REPO": "910-software-solutions/cockpit", "SDLC_SHA": "a" * 40, "GITHUB_TOKEN": "gh",
       "ACTIONS_ID_TOKEN_REQUEST_URL": "https://oidc/x?v=1", "ACTIONS_ID_TOKEN_REQUEST_TOKEN": "req",
       "SDLC_COCKPIT": "https://cockpit.example"}


def run(fetch):
    out = io.StringIO()
    with mock.patch.dict(os.environ, ENV, clear=True), contextlib.redirect_stdout(out), pin_tracker(ENV):
        code = p.main(fetch)
    return code, out.getvalue()


HERE = os.path.dirname(os.path.abspath(__file__))
needs_verifier_tests = unittest.skipUnless(os.path.exists(os.path.join(HERE, "verify_signed_pass_test.py")),
                                           "verify_signed_pass_test.py is not next to this test")


def pin_tracker(env):
    """Pins the test's tracker URL, as COCKPIT_SHA256 pins the real one."""
    return mock.patch.object(p, "COCKPIT_SHA256", hashlib.sha256(env["SDLC_COCKPIT"].encode()).hexdigest())


class Publish(unittest.TestCase):
    def test_puts_the_bytes_with_the_oidc_token(self):
        calls = []

        def fetch(url, headers=None, data=None, method=None):
            calls.append((url, headers, data, method))
            if "/contents/sdlc.yaml?ref=" + "a" * 40 in url:
                return 200, b"checks_run_in: workspace\n"
            if url.startswith("https://oidc/"):
                self.assertIn("&audience=cockpit-sdlc", url)
                return 200, json.dumps({"value": "jwt"}).encode()
            return 204, b""
        code, out = run(fetch)
        self.assertEqual(code, 0)
        url, headers, data, method = calls[-1]
        self.assertEqual(url, "https://cockpit.example/v1/sdlc/repos/910-software-solutions/cockpit/settings")
        self.assertEqual((method, data, headers["Authorization"]), ("PUT", b"checks_run_in: workspace\n", "Bearer jwt"))
        self.assertIn("Published", out)

    def test_cockpit_unreachable_warns_and_passes(self):
        def fetch(url, headers=None, data=None, method=None):
            if method == "PUT":
                raise urllib.error.URLError("refused")
            return 200, b'{"value": "jwt"}' if "oidc" in url else b"x: 1\n"
        code, out = run(fetch)
        self.assertEqual(code, 0)
        self.assertIn("::warning::Cockpit unreachable", out)

    def test_cockpit_refusal_warns_and_passes(self):
        def fetch(url, headers=None, data=None, method=None):
            if method == "PUT":
                raise urllib.error.HTTPError(url, 403, "no", {}, None)
            return 200, b'{"value": "jwt"}' if "oidc" in url else b"x: 1\n"
        code, out = run(fetch)
        self.assertEqual(code, 0)
        self.assertIn("::warning::Cockpit refused", out)

    def test_no_sdlc_yaml_publishes_nothing(self):
        def fetch(url, headers=None, data=None, method=None):
            if "contents" in url:
                raise urllib.error.HTTPError(url, 404, "nf", {}, None)
            raise AssertionError("no other request")
        self.assertEqual(run(fetch)[0], 0)


class Fetch(unittest.TestCase):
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
                p.request(base + "/from", {"Authorization": "Bearer secret"})
        self.assertEqual(e.exception.code, 302)
        self.assertEqual(seen, [("/from", "Bearer secret")])

    def test_http_is_refused(self):
        for env in ({}, {"SDLC_TEST_ALLOW_HTTP": "1", "GITHUB_ACTIONS": "true"}):
            with self.subTest(env=env), mock.patch.dict(os.environ, env, clear=True), self.assertRaises(p.Refused):
                p.request("http://127.0.0.1:9/x", {"Authorization": "Bearer secret"})

    def test_an_oversize_body_is_refused(self):
        class H(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                n = p.MAX_BODY + 1
                self.send_response(200)
                self.send_header("Content-Length", str(n))
                self.end_headers()
                self.wfile.write(b"x" * n)

            def log_message(self, *a):
                pass

        base = self.stub(H)
        with mock.patch.dict(os.environ, {"SDLC_TEST_ALLOW_HTTP": "1"}, clear=True), self.assertRaises(p.Refused):
            p.request(base + "/big")

    def test_a_refused_url_is_a_warning(self):
        env = {"SDLC_COCKPIT": "https://cockpit.example", "SDLC_REPO": "910-software-solutions/cockpit", "SDLC_SHA": "a" * 40,
               "GITHUB_TOKEN": "t", "GITHUB_API_URL": "http://api.example"}
        out = io.StringIO()
        with mock.patch.dict(os.environ, env, clear=True), contextlib.redirect_stdout(out), pin_tracker(env):
            self.assertEqual(p.main(), 0)
        self.assertIn("::warning::", out.getvalue())

    def test_auth_headers_are_unredirected(self):
        # Redirects are refused, but the header must not be one a redirect could carry:
        # urllib copies only req.headers to the next request, never unredirected_hdrs.
        cap = Capture(lambda: EndlessAnswer(self))
        with mock.patch.object(p, "OPENER", cap), mock.patch.object(p, "MAX_BODY", 16), self.assertRaises(p.Refused):
            p.request("https://cockpit.example/x", {"Authorization": "Bearer secret"})
        req = cap.reqs[0]
        self.assertEqual(req.unredirected_hdrs.get("Authorization"), "Bearer secret")
        self.assertNotIn("Authorization", req.headers)
        nxt = urllib.request.HTTPRedirectHandler().redirect_request(req, None, 302, "Found", {}, "https://elsewhere.example/y")
        self.assertNotIn("Authorization", dict(nxt.header_items()))
        self.assertNotIn("Bearer secret", repr(nxt.header_items()))

    def test_an_endless_body_is_refused_without_reading_it_all(self):
        answer = EndlessAnswer(self)
        with mock.patch.object(p, "OPENER", Capture(lambda: answer)), self.assertRaises(p.Refused) as e:
            p.request("https://cockpit.example/x")
        self.assertIn("over 8 MiB", str(e.exception))
        self.assertLessEqual(answer.given, p.MAX_BODY + 1)

    @needs_verifier_tests
    def test_the_auth_header_never_reaches_a_redirect_target(self):
        # P12/F4 (STEGO), on real sockets: server A redirects to server B on another port.
        import verify_signed_pass_test as t
        a_seen, b_seen = t.redirect_pair(self)
        with mock.patch.dict(os.environ, {"SDLC_TEST_ALLOW_HTTP": "1"}, clear=True):
            with self.assertRaises(urllib.error.HTTPError) as e:
                p.request(a_seen.url + "/from", {"Authorization": "Bearer secret"})
            self.assertEqual(e.exception.code, 302)
            self.assertEqual(b_seen, [])  # the redirect is never followed
            # Even if it were (urllib's stock redirect handler), B would get no Authorization header.
            with mock.patch.object(p, "OPENER", urllib.request.build_opener()):
                self.assertEqual(p.request(a_seen.url + "/from", {"Authorization": "Bearer secret"}), (200, b"ok"))
        self.assertEqual(a_seen, [("/from", "Bearer secret")] * 2)
        self.assertEqual(b_seen, [("/to", None)])

    @needs_verifier_tests
    def test_an_endless_answer_on_a_real_socket_is_cut_off(self):
        # P14/F1 (STEGO): a server that never stops sending; at most MAX_BODY + 1 bytes are read.
        import verify_signed_pass_test as t
        base, sent, reads, opener = t.endless_server(self, p.OPENER)
        with mock.patch.dict(os.environ, {"SDLC_TEST_ALLOW_HTTP": "1"}, clear=True), \
                mock.patch.object(p, "MAX_BODY", 1 << 20), mock.patch.object(p, "OPENER", opener), \
                self.assertRaises(p.Refused):
            p.request(base + "/endless")
        self.assertLessEqual(sum(reads), (1 << 20) + 1)
        self.assertTrue(sent.wait(20), "the server never saw the client hang up")
        self.assertLess(sent.n, t.ENDLESS_LIMIT)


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
        script = os.path.join(os.path.dirname(os.path.abspath(__file__)), "publish_settings.py")
        base = {"PATH": os.environ.get("PATH", ""), "SDLC_REPO": "910-software-solutions/cockpit", "SDLC_SHA": "a" * 40}
        for env in (base, dict(base, SDLC_COCKPIT="")):
            with self.subTest(set="SDLC_COCKPIT" in env):
                r = subprocess.run([sys.executable, script], env=env, capture_output=True, text=True, timeout=30)
                self.assertEqual(r.returncode, 2, r.stdout + r.stderr)
                self.assertEqual(r.stdout.strip(), "::error::SDLC_COCKPIT is not set")


class Guard(unittest.TestCase):
    """STEGO: main() runs the /cache guard first, before the tracker check, a token or a request."""

    def test_a_poisoned_environment_exits_2_before_any_request(self):
        calls = []
        for bad in ({"SSL_CERT_FILE": "/cache/ca.pem"}, {"PATH": "/usr/bin:/cache/bin"}, {"TMPDIR": "/cache/tmp"},
                    {"LD_LIBRARY_PATH": "/usr/lib;/cache/lib"}, {"SSL_CERT_DIR": "/etc/ssl/certs:"},
                    {"GIT_CONFIG_PARAMETERS": "'core.hookspath'='/tmp/h'"}):
            with self.subTest(env=bad):
                out = io.StringIO()
                with mock.patch.dict(os.environ, dict(ENV, **bad), clear=True), contextlib.redirect_stdout(out), \
                        pin_tracker(ENV), self.assertRaises(SystemExit) as e:
                    p.main(lambda *a, **k: calls.append(a) or (200, b""))
                self.assertEqual(e.exception.code, 2)
                self.assertRegex(out.getvalue().strip(), r"^::error::.*; refusing to run$")
        self.assertEqual(calls, [])


class PinnedTracker(unittest.TestCase):
    """Review dotgithub-4 S1: any SDLC_COCKPIT but the pinned one exits 2 before a token or a request."""

    def test_another_tracker_exits_2_before_any_request(self):
        calls = []
        for url in ("https://cockpit.example", "https://cockpit.example/", "http://cockpit.example", "cockpit.example"):
            with self.subTest(url=url):
                out = io.StringIO()
                with mock.patch.dict(os.environ, dict(ENV, SDLC_COCKPIT=url), clear=True), contextlib.redirect_stdout(out), \
                        mock.patch.object(p, "COCKPIT_SHA256", hashlib.sha256(b"https://cockpit.example.org").hexdigest()), \
                        self.assertRaises(SystemExit) as e:
                    p.main(lambda *a, **k: calls.append(a) or (200, b""))
                self.assertEqual(e.exception.code, 2)
                self.assertEqual(out.getvalue().strip(), "::error::SDLC_COCKPIT is not the pinned tracker (its sha256 is not COCKPIT_SHA256)")
        self.assertEqual(calls, [])

    @unittest.skipUnless(os.path.exists(os.path.join(os.path.dirname(os.path.abspath(__file__)), "verify_signed_pass.py")),
                         "verify_signed_pass.py is not next to this test")
    def test_same_digest_as_the_verifier(self):
        import verify_signed_pass as v
        self.assertRegex(p.COCKPIT_SHA256, r"^[0-9a-f]{64}$")
        self.assertEqual(p.COCKPIT_SHA256, v.COCKPIT_SHA256)


if __name__ == "__main__":
    unittest.main()
