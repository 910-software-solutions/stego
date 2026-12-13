"""Check the control-account audit without a cluster or real credentials."""
import copy
import importlib.util
from pathlib import Path
import subprocess
import unittest
from unittest.mock import Mock
import urllib.error


def load(name, filename):
    spec = importlib.util.spec_from_file_location(name, Path(__file__).with_name(filename))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


audit = load("control_audit", "check-allocation-control-identity.py")
common_tests = load("common_tests", "test_allocation_account_identity.py")


class ControlAuditTests(unittest.TestCase):
    def test_installer_capability_requires_an_exact_result(self):
        with self.subTest("ST-SUP-RC26-OC10-T08 The live control account check proves the installer capability and token rejection from exact answers, and keeps a replacement it did not record"):
            for allowed, code, output in [(True, 0, "yes\n"), (False, 1, "no\n")]:
                check = object.__new__(audit.Check)
                check.result = {}
                check.save = Mock()
                check.run = Mock(return_value=subprocess.CompletedProcess([], code, output, ""))
                check.expect_capability("fixture-user", "/fixture-capability", allowed)
                self.assertTrue(check.result["installer_authority_observations"][0]["matched"])

    def test_installer_capability_error_cannot_establish_a_denial(self):
        with self.subTest("ST-SUP-RC26-OC10-T08 The live control account check proves the installer capability and token rejection from exact answers, and keeps a replacement it did not record"):
            for code, output in [(1, ""), (1, "yes"), (0, "no"), (0, "yes")]:
                check = object.__new__(audit.Check)
                check.result = {}
                check.save = Mock()
                check.run = Mock(return_value=subprocess.CompletedProcess([], code, output, "private error"))
                with self.assertRaisesRegex(RuntimeError, "Installer capability differs or its check failed"):
                    check.expect_capability("fixture-user", "/fixture-capability", False)
                self.assertFalse(check.result["installer_authority_observations"][0]["matched"])

    def test_transport_requires_verified_direct_https(self):
        with self.subTest("ST-SUP-RC26-OC10-T08 The live control account check proves the installer capability and token rejection from exact answers, and keeps a replacement it did not record"):
            for cluster in [
                {"server": "http://api.test"}, {"server": "https://user@api.test"},
                {"server": "https://api.test/other"}, {"server": "https://api.test?query"},
                {"server": "https://api.test", "insecure-skip-tls-verify": True},
                {"server": "https://api.test", "proxy-url": "http://proxy.test"},
                {"server": "https://api.test", "tls-server-name": "other.test"},
            ]:
                with self.subTest(cluster=cluster), self.assertRaises(RuntimeError):
                    audit.transport(cluster)

    def test_redirect_never_forwards_credentials(self):
        with self.subTest("ST-SUP-RC26-OC10-T08 The live control account check proves the installer capability and token rejection from exact answers, and keeps a replacement it did not record"):
            with self.assertRaises(RuntimeError):
                audit.NoRedirect().redirect_request(None, None, 302, "", {}, "https://other.test")

    def test_private_transport_error_is_not_an_access_denial(self):
        with self.subTest("ST-SUP-RC26-OC10-T08 The live control account check proves the installer capability and token rejection from exact answers, and keeps a replacement it did not record"):
            opener = Mock()
            opener.open.side_effect = RuntimeError("private-token")
            with self.assertRaisesRegex(RuntimeError, "^The fixture credential request failed$"):
                audit.request_status("https://api.test", opener, "/api/v1/namespaces/fixture", "private-token")

    def test_only_authentication_and_authorization_errors_are_classified(self):
        with self.subTest("ST-SUP-RC26-OC10-T08 The live control account check proves the installer capability and token rejection from exact answers, and keeps a replacement it did not record"):
            for code in [401, 403, 404, 429, 500, 503]:
                opener = Mock()
                opener.open.side_effect = urllib.error.HTTPError("https://api.test", code, "private-token", {}, None)
                with self.subTest(code=code):
                    if code in [401, 403]:
                        self.assertEqual(audit.request_status("https://api.test", opener, "/api/v1/namespaces/fixture", "private-token"), code)
                    else:
                        with self.assertRaisesRegex(RuntimeError, "unexpected HTTP status"):
                            audit.request_status("https://api.test", opener, "/api/v1/namespaces/fixture", "private-token")

    def test_token_and_path_rejected_before_network_use(self):
        with self.subTest("ST-SUP-RC26-OC10-T08 The live control account check proves the installer capability and token rejection from exact answers, and keeps a replacement it did not record"):
            opener = Mock()
            for path, token in [("/other", "token"), ("/api/v1/namespaces/fixture", "token\n"), ("/api/v1/namespaces/fixture", "")]:
                with self.subTest(path=path), self.assertRaises(RuntimeError):
                    audit.request_status("https://api.test", opener, path, token)
            opener.open.assert_not_called()

    def test_token_issuance_errors_do_not_expose_output(self):
        with self.subTest("ST-SUP-RC26-OC10-T08 The live control account check proves the installer capability and token rejection from exact answers, and keeps a replacement it did not record"):
            check = object.__new__(audit.Check)
            check.run = Mock(return_value=subprocess.CompletedProcess([], 1, "private-token", "private-token"))
            with self.assertRaisesRegex(RuntimeError, "^Fixture token issuance failed; private output is withheld$"):
                check.token("fixture", "account")

    def test_cached_acceptance_must_end_in_token_rejection(self):
        with self.subTest("ST-SUP-RC26-OC10-T08 The live control account check proves the installer capability and token rejection from exact answers, and keeps a replacement it did not record"):
            clock = [0.0]
            statuses = iter([200, 200, 401])
            records = []
            audit.wait_for_token_rejection(lambda timeout: next(statuses), lambda code, seconds: records.append((code, seconds)),
                                           now=lambda: clock[0], pause=lambda seconds: clock.__setitem__(0, clock[0] + seconds))
            self.assertEqual(records, [(200, 0.0), (200, 1.0), (401, 2.0)])

    def test_continued_token_access_fails_at_the_wait_limit(self):
        with self.subTest("ST-SUP-RC26-OC10-T08 The live control account check proves the installer capability and token rejection from exact answers, and keeps a replacement it did not record"):
            clock = [0.0]
            records = []
            with self.assertRaisesRegex(RuntimeError, "rejection wait limit"):
                audit.wait_for_token_rejection(lambda timeout: 200, lambda code, seconds: records.append((code, seconds)),
                                               now=lambda: clock[0], pause=lambda seconds: clock.__setitem__(0, clock[0] + seconds))
            self.assertEqual(clock[0], 30)
            self.assertEqual(len(records), 30)
            self.assertTrue(all(code == 200 for code, seconds in records))

    def test_authorization_denial_is_not_token_invalidation(self):
        with self.subTest("ST-SUP-RC26-OC10-T08 The live control account check proves the installer capability and token rejection from exact answers, and keeps a replacement it did not record"):
            records = []
            with self.assertRaisesRegex(RuntimeError, "unexpected HTTP status: 403"):
                audit.wait_for_token_rejection(lambda timeout: 403, lambda code, seconds: records.append(code))
            self.assertEqual(records, [403])

    def test_network_failure_does_not_become_a_retry_or_denial(self):
        with self.subTest("ST-SUP-RC26-OC10-T08 The live control account check proves the installer capability and token rejection from exact answers, and keeps a replacement it did not record"):
            fetch = Mock(side_effect=RuntimeError("fixture transport failed"))
            record = Mock()
            pause = Mock()
            with self.assertRaisesRegex(RuntimeError, "fixture transport failed"):
                audit.wait_for_token_rejection(fetch, record, pause=pause)
            self.assertEqual(fetch.call_count, 1)
            record.assert_not_called()
            pause.assert_not_called()

    def test_failed_http_expectation_saves_the_actual_status(self):
        with self.subTest("ST-SUP-RC26-OC10-T08 The live control account check proves the installer capability and token rejection from exact answers, and keeps a replacement it did not record"):
            check = object.__new__(audit.Check)
            check.result = {}
            check.save = Mock()
            with self.assertRaisesRegex(RuntimeError, "original token: 403"):
                check.expect_status("original token", 403, 200)
            self.assertEqual(check.result["http_observations"], [{"name": "original token", "status": 403, "expected": 200}])
            check.save.assert_called_once()

    def test_control_namespace_cleanup_uses_latest_uid(self):
        with self.subTest("ST-SUP-RC26-OC10-T08 The live control account check proves the installer capability and token rejection from exact answers, and keeps a replacement it did not record"):
            old = audit.common.namespace(audit.common.CONTROL)
            old["metadata"]["uid"] = "old"
            new = copy.deepcopy(old)
            new["metadata"]["uid"] = "new"
            fixture = common_tests.Fixture([old, new])
            fixture.cleanup()
            deletes = [obj for args, obj, user in fixture.commands if args[0] == "delete"]
            self.assertEqual(len(deletes), 1)
            self.assertEqual(deletes[0]["preconditions"], {"uid": "new"})
            self.assertTrue(fixture.result["cleanup_complete"])
            self.assertFalse(fixture.result["complete"])

    def test_unrecorded_control_replacement_is_preserved(self):
        with self.subTest("ST-SUP-RC26-OC10-T08 The live control account check proves the installer capability and token rejection from exact answers, and keeps a replacement it did not record"):
            old = audit.common.namespace(audit.common.CONTROL)
            old["metadata"]["uid"] = "old"
            new = copy.deepcopy(old)
            new["metadata"]["uid"] = "foreign"
            fixture = common_tests.Fixture([old])
            fixture.objects[audit.common.path(old)] = new
            with self.assertRaisesRegex(RuntimeError, "cleanup is incomplete"):
                fixture.cleanup()
            self.assertFalse(any(args[0] == "delete" for args, obj, user in fixture.commands))
            self.assertFalse(fixture.result["complete"])


if __name__ == "__main__":
    unittest.main()
