#!/usr/bin/env python3
"""Tests for first_parent_drift.py: python3 .github/sdlc/first_parent_drift_test.py
Throwaway keys and a throwaway git repo; no network."""
import hashlib
import os
import subprocess
import sys
import tempfile
import time
import unittest
import urllib.parse

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import first_parent_drift as d  # noqa: E402
import verify_signed_pass_test as t  # noqa: E402

A, B, C = ("01a23f60-1111-7aaa-8bbb-0123456789a%d" % i for i in range(3))
DIGEST = "sha256:" + hashlib.sha256(t.SETTINGS).hexdigest()


def sha(n):
    return "%040x" % n


def tree(n):
    return "%040x" % (1000 + n)


def item_pass(tr, wi):
    return t.envelope(t.statement(tree=tr, work_items=[wi], scope="item"))


def batch_pass(tr, items, base, listed):
    st = t.statement(tree=tr, work_items=items, scope="batch", batch="cockpit-2026-12-04-01",
                     checks_run_in="cluster", signer="conveyor-batch", settings_digest=DIGEST,
                     base=base, commits=listed)
    return t.envelope(st, t.BATCH, t.CB)


def row(n, wi, settings=t.SETTINGS):
    """Commit n on main; its first parent is commit n-1 (commit 0 is the base, before the window)."""
    return (sha(n), tree(n), sha(n - 1), f"fix: thing {n}\n\nWork-Item: {wi}\n", settings)


def outside(s):
    """Commits not in the window: only the base, commit 0."""
    return (tree(0), sha(99)) if s == sha(0) else None


def assess(rows, store, base_settings=None):
    return d.assess(t.REPO, rows, t.pins(), t.pinned(), lambda tr: {"attestations": store.get(tr, [])}, outside,
                    base_settings=base_settings)


class Assess(unittest.TestCase):
    def test_every_commit_signed(self):
        rows = [row(1, A), row(2, B)]
        gaps, lines = assess(rows, {tree(1): [item_pass(tree(1), A)], tree(2): [item_pass(tree(2), B)]})
        self.assertEqual(gaps, [], lines)

    def test_three_commit_squash_batch_is_covered(self):
        rows = [row(1, A), row(2, B), row(3, C)]
        store = {tree(3): [batch_pass(tree(3), [A, B, C], sha(0), [sha(1), sha(2), sha(3)])]}
        gaps, lines = assess(rows, store)
        self.assertEqual(gaps, [], lines)
        self.assertTrue(all("in batch cockpit-2026-12-04-01" in l for l in lines), lines)

    def test_batch_after_an_item_pass(self):
        # Commit 1 has its own pass; the batch built on it covers 2 and 3.
        rows = [row(1, A), row(2, B), row(3, C)]
        store = {tree(1): [item_pass(tree(1), A)],
                 tree(3): [batch_pass(tree(3), [B, C], sha(1), [sha(2), sha(3)])]}
        self.assertEqual(assess(rows, store)[0], [])

    def test_wrong_base_is_a_gap(self):
        rows = [row(1, A), row(2, B), row(3, C)]
        store = {tree(3): [batch_pass(tree(3), [A, B, C], sha(7), [sha(1), sha(2), sha(3)])]}
        gaps, lines = assess(rows, store)
        self.assertEqual(gaps, [sha(1), sha(2), sha(3)])
        self.assertTrue(any("is not the first parent" in l for l in lines), lines)

    def test_tree_mismatch_is_a_gap(self):
        # The pass is on commit 3's tree, but it lists only 1 and 2: 2's tree isn't the pass's.
        rows = [row(1, A), row(2, B), row(3, C)]
        store = {tree(3): [batch_pass(tree(3), [A, B, C], sha(0), [sha(1), sha(2)])]}
        gaps, lines = assess(rows, store)
        self.assertEqual(gaps, [sha(1), sha(2), sha(3)])
        self.assertTrue(any("does not have the pass's tree" in l for l in lines), lines)

    def test_unlisted_commit_is_a_gap(self):
        # Commit 2 slipped in: the batch lists 1 and 3, so 3 doesn't follow 1 and nothing is covered.
        rows = [row(1, A), row(2, B), row(3, C)]
        store = {tree(3): [batch_pass(tree(3), [A, B, C], sha(0), [sha(1), sha(3)])]}
        gaps, lines = assess(rows, store)
        self.assertEqual(gaps, [sha(1), sha(2), sha(3)])
        self.assertTrue(any("does not follow" in l for l in lines), lines)
        # A batch of 2 and 3 on base 1: commit 1 is left out, and only it is a gap.
        store = {tree(3): [batch_pass(tree(3), [B, C], sha(1), [sha(2), sha(3)])]}
        self.assertEqual(assess(rows, store)[0], [sha(1)])

    def test_work_item_ids_in_messages_never_count(self):
        # Every commit names a work item the batch lists, but the batch's commits leave out 1 and 2.
        rows = [row(1, A), row(2, B), row(3, C)]
        store = {tree(3): [batch_pass(tree(3), [A, B, C], sha(2), [sha(3)])]}
        self.assertEqual(assess(rows, store)[0], [sha(1), sha(2)])

    def test_batch_pass_without_base_or_commits_covers_nothing(self):
        rows = [row(1, A)]
        st = t.statement(tree=tree(1), work_items=[A], scope="batch", batch="cockpit-2026-12-04-01",
                         checks_run_in="cluster", signer="conveyor-batch", settings_digest=DIGEST)
        self.assertEqual(assess(rows, {tree(1): [t.envelope(st, t.BATCH, t.CB)]})[0], [sha(1)])

    def test_gap_and_unsigned_head(self):
        rows = [row(1, A), row(2, B)]
        gaps, lines = assess(rows, {tree(1): [item_pass(tree(1), A)]})
        self.assertEqual(gaps, [sha(2)])
        self.assertTrue(any(l.startswith("::error::Gap: " + sha(2)) for l in lines), lines)

    def test_unpinned_or_wrong_signer_is_a_gap(self):
        rows = [row(1, A)]
        st = t.statement(tree=tree(1), work_items=[A], scope="item")
        self.assertEqual(assess(rows, {tree(1): [t.envelope(st, t.OTHER, "openbao:transit/sdlc-gateway:v9")]})[0], [sha(1)])
        # A batch pass signed by the gateway key is refused (A3 by scope).
        bad = t.statement(tree=tree(1), work_items=[A], scope="batch", checks_run_in="cluster",
                          base=sha(0), commits=[sha(1)])
        self.assertEqual(assess(rows, {tree(1): [t.envelope(bad)]})[0], [sha(1)])

    def test_retired_scope_local_is_a_gap(self):
        rows = [row(1, A)]
        st = t.statement(tree=tree(1), work_items=[A], scope="local")
        self.assertEqual(assess(rows, {tree(1): [t.envelope(st)]})[0], [sha(1)])

    def test_commit_without_sdlc_yaml_is_skipped(self):
        rows = [row(1, A, settings=None), row(2, B)]
        self.assertEqual(assess(rows, {tree(2): [item_pass(tree(2), B)]})[0], [])

    def test_removing_sdlc_yaml_unsigned_is_a_gap(self):
        # Commit 2 deletes sdlc.yaml; commit 3, also without it, is skipped.
        rows = [row(1, A), row(2, B, settings=None), row(3, C, settings=None)]
        gaps, lines = assess(rows, {tree(1): [item_pass(tree(1), A)]})
        self.assertEqual(gaps, [sha(2)])
        self.assertIn(f"::error::Gap: {sha(2)} (fix: thing 2) has no valid signed pass: "
                      "removes sdlc.yaml without a signed pass", lines)
        # The first commit in the window removes it: the base (outside the window) had it.
        rows = [row(1, A, settings=None)]
        self.assertEqual(assess(rows, {}, base_settings=t.SETTINGS)[0], [sha(1)])
        self.assertEqual(assess(rows, {})[0], [])  # never had one: skipped

    def test_removing_sdlc_yaml_inside_a_valid_batch_is_covered(self):
        rows = [row(1, A, settings=None), row(2, B)]
        store = {tree(2): [batch_pass(tree(2), [A, B], sha(0), [sha(1), sha(2)])]}
        gaps, lines = assess(rows, store, base_settings=t.SETTINGS)
        self.assertEqual(gaps, [], lines)


def walk(*days_ago, now=1_800_000_000):
    """A first-parent walk, newest first; commit n's committer date is days_ago[n] days before now."""
    return [(sha(n), tree(n), sha(n - 1), now - int(ago * 86400), f"c{n}") for n, ago in reversed(list(enumerate(days_ago)))]


class Window(unittest.TestCase):
    NOW = 1_800_000_000

    def shas(self, rows):
        return [r[0] for r in rows]

    def test_last_seven_days(self):
        w = walk(30, 10, 3, 1)
        self.assertEqual(self.shas(d.window(w, now=self.NOW)), [sha(3), sha(2)])

    def test_backdated_commit_never_hides_newer_ones_behind_it(self):
        # Commit 3 is backdated 20 days, but 1 and 2 behind it are recent: all three are checked.
        w = walk(30, 2, 1, 20)
        self.assertEqual(self.shas(d.window(w, now=self.NOW)), [sha(3), sha(2), sha(1)])
        # Backdated head with nothing recent behind it: HEAD is still checked.
        self.assertEqual(self.shas(d.window(walk(30, 20), now=self.NOW)), [sha(1)])

    def test_head_always_checked_on_a_quiet_main(self):
        # Every commit older than the cutoff, HEAD backdated 3000 days (lathe-reviewer finding 39).
        self.assertEqual(self.shas(d.window(walk(40, 30, 3000), now=self.NOW)), [sha(2)])
        self.assertEqual(d.window([], now=self.NOW), [])

    def test_since_sha(self):
        w = walk(30, 10, 3, 1)
        self.assertEqual(self.shas(d.window(w, since_sha=sha(1), now=self.NOW)), [sha(3), sha(2)])
        self.assertEqual(d.window(w, since_sha=sha(3)), [])
        with self.assertRaises(d.v.Refused):
            d.window(w, since_sha=sha(42))


class Git(unittest.TestCase):
    def git_repo(self):
        repo = tempfile.mkdtemp()
        env = dict(os.environ, GIT_AUTHOR_NAME="t", GIT_AUTHOR_EMAIL="t@t", GIT_COMMITTER_NAME="t", GIT_COMMITTER_EMAIL="t@t")

        def g(*a, date=None):
            e = dict(env, GIT_COMMITTER_DATE=date, GIT_AUTHOR_DATE=date) if date else env
            return subprocess.run(["git", "-C", repo, *a], check=True, capture_output=True, env=e).stdout.decode().strip()
        g("init", "-q", "-b", "main")
        cwd = os.getcwd()
        os.chdir(repo)
        self.addCleanup(os.chdir, cwd)
        return repo, g

    def test_backdated_commit_and_since_sha(self):
        repo, g = self.git_repo()
        day = 86400
        now = int(time.time())
        for name, ago in (("old", 30), ("recent", 2), ("backdated", 20), ("head", 1)):
            g("commit", "-q", "--allow-empty", "-m", name, date=f"@{now - ago * day} +0000")
        subjects = lambda rows: [r[3].split("\n")[0] for r in rows]  # noqa: E731
        # git log --since would drop the backdated commit; the walk keeps it and everything newer behind it.
        self.assertEqual(subjects(d.commits("main")), ["recent", "backdated", "head"])
        recent = g("rev-parse", "HEAD~2")
        self.assertEqual(subjects(d.commits("main", recent)), ["backdated", "head"])
        g("checkout", "-q", "-b", "side", "HEAD~1")
        g("commit", "-q", "--allow-empty", "-m", "side")
        with self.assertRaises(d.v.Refused):
            d.commits("main", g("rev-parse", "side"))

    def test_removed_sdlc_yaml_has_no_settings(self):
        repo, g = self.git_repo()
        with open(os.path.join(repo, "sdlc.yaml"), "w") as f:
            f.write("checks_run_in: workspace\n")
        g("add", "sdlc.yaml")
        g("commit", "-q", "-m", "add")
        g("rm", "-q", "sdlc.yaml")
        g("commit", "-q", "-m", "remove")
        rows = d.commits("main", days=100000)
        self.assertIsNotNone(d.settings_at(rows[0][0]))
        self.assertIsNone(d.settings_at(rows[1][0]))

    def test_first_parent_only(self):
        repo = tempfile.mkdtemp()
        env = dict(os.environ, GIT_AUTHOR_NAME="t", GIT_AUTHOR_EMAIL="t@t", GIT_COMMITTER_NAME="t", GIT_COMMITTER_EMAIL="t@t")

        def g(*a):
            return subprocess.run(["git", "-C", repo, *a], check=True, capture_output=True, env=env).stdout.decode().strip()
        g("init", "-q", "-b", "main")
        g("commit", "-q", "--allow-empty", "-m", "one")
        g("checkout", "-q", "-b", "side")
        g("commit", "-q", "--allow-empty", "-m", "side work")
        g("checkout", "-q", "main")
        with open(os.path.join(repo, "sdlc.yaml"), "w") as f:
            f.write("checks_run_in: workspace\nchecks:\n  - id: a\n")
        g("add", "sdlc.yaml")
        g("commit", "-q", "-m", f"two {A}")
        g("merge", "-q", "--no-ff", "-m", "merge side", "side")
        cwd = os.getcwd()
        os.chdir(repo)
        try:
            rows = d.commits("main", days=100000)
            self.assertEqual([r[3].split("\n")[0] for r in rows], ["one", f"two {A}", "merge side"])
            self.assertEqual(rows[1][1], g("rev-parse", "HEAD~1^{tree}"))
            self.assertIsNone(rows[0][2])
            self.assertEqual(rows[2][2], rows[1][0])  # the first parent, not side's commit
            self.assertEqual(d.commit_info(rows[2][0]), (rows[2][1], rows[1][0]))
            self.assertEqual(d.commit_info(rows[0][0]), (rows[0][1], None))
            self.assertIsNone(d.commit_info("f" * 40))
            self.assertIsNone(d.commit_info("HEAD"))
            self.assertIsNone(d.settings_at(rows[0][0]))
            self.assertIn(b"checks_run_in", d.settings_at(rows[1][0]))
        finally:
            os.chdir(cwd)


class Guard(unittest.TestCase):
    """STEGO: main() runs the /cache guard first: git is found on PATH and reads GIT_* config."""

    def test_a_poisoned_environment_exits_2_before_git_or_a_request(self):
        script = os.path.join(os.path.dirname(os.path.abspath(__file__)), "first_parent_drift.py")
        clean = {"PATH": "/usr/bin:/bin", "SDLC_REPO": t.REPO, "SDLC_COCKPIT": "https://cockpit.example"}
        with tempfile.TemporaryDirectory() as tmp:
            for bad in ({"PATH": "/cache/bin:/usr/bin"}, {"TMPDIR": "/cache/tmp"}, {"PATH": "/usr/bin:"},
                        {"GIT_EXEC_PATH": "/cache/git-core"}, {"GIT_CONFIG_GLOBAL": "/cache/gitconfig"},
                        {"GIT_CONFIG_COUNT": "1", "GIT_CONFIG_KEY_0": "core.fsmonitor", "GIT_CONFIG_VALUE_0": "/tmp/x"}):
                with self.subTest(env=bad):
                    r = subprocess.run(["/usr/bin/python3", "-I", script], env=dict(clean, **bad), capture_output=True,
                                       text=True, timeout=30, cwd=tmp)
                    self.assertEqual(r.returncode, 2, r.stdout + r.stderr)
                    self.assertRegex(r.stdout.strip(), r"^::error::.*; refusing to run$")


class NoCockpit(unittest.TestCase):
    """SDLC_COCKPIT has no default: unset or empty, the script says so and exits 2."""

    def test_unset_or_empty_exits_2(self):
        script = os.path.join(os.path.dirname(os.path.abspath(__file__)), "first_parent_drift.py")
        base = {"PATH": os.environ.get("PATH", ""), "SDLC_REPO": t.REPO}
        for env in (base, dict(base, SDLC_COCKPIT="")):
            with self.subTest(set="SDLC_COCKPIT" in env):
                r = subprocess.run([sys.executable, script], env=env, capture_output=True, text=True, timeout=30)
                self.assertEqual(r.returncode, 2, r.stdout + r.stderr)
                self.assertEqual(r.stdout.strip(), "::error::SDLC_COCKPIT is not set")

    def test_another_tracker_exits_2(self):
        script = os.path.join(os.path.dirname(os.path.abspath(__file__)), "first_parent_drift.py")
        env = {"PATH": os.environ.get("PATH", ""), "SDLC_REPO": t.REPO, "SDLC_COCKPIT": "https://cockpit.example"}
        r = subprocess.run([sys.executable, script], env=env, capture_output=True, text=True, timeout=30)
        self.assertEqual(r.returncode, 2, r.stdout + r.stderr)
        self.assertEqual(r.stdout.strip(), "::error::SDLC_COCKPIT is not the pinned tracker (its sha256 is not COCKPIT_SHA256)")


class Parked(unittest.TestCase):
    """main() with no keys pinned: "signing parked under v1", a pass, no request. With a key
    pinned it enforces again; a missing or malformed list still fails closed."""

    def run_main(self, pins_doc, store=None):
        """main() in a throwaway repo whose one commit has t.SETTINGS as sdlc.yaml. Returns
        (exit code, stdout, the URLs it fetched). store: tree -> attestations."""
        import contextlib
        import io
        import json
        from unittest import mock
        repo = tempfile.mkdtemp()
        self.addCleanup(subprocess.run, ["rm", "-rf", repo])
        env = dict(os.environ, GIT_AUTHOR_NAME="t", GIT_AUTHOR_EMAIL="t@t", GIT_COMMITTER_NAME="t", GIT_COMMITTER_EMAIL="t@t")

        def g(*a):
            return subprocess.run(["git", "-C", repo, *a], check=True, capture_output=True, env=env).stdout.decode().strip()
        g("init", "-q", "-b", "main")
        with open(os.path.join(repo, "sdlc.yaml"), "wb") as f:
            f.write(t.SETTINGS)
        g("add", "sdlc.yaml")
        g("commit", "-q", "-m", f"fix: one\n\nWork-Item: {A}")
        head_tree = g("rev-parse", "HEAD^{tree}")
        pins_path = os.path.join(repo, ".git", "pins.json")
        with open(pins_path, "w") as f:
            f.write(pins_doc if isinstance(pins_doc, str) else json.dumps(pins_doc))
        fetched = []

        def fetch(url, headers=None):
            fetched.append(url)
            if url.startswith("https://oidc.example/"):
                return json.dumps({"value": "oidc-token"}).encode()
            if url.endswith("/v1/sdlc/signers"):
                return json.dumps(t.pinned()).encode()
            if "/v1/sdlc/attestations?" in url:
                tr = urllib.parse.parse_qs(urllib.parse.urlsplit(url).query)["tree"][0]
                return json.dumps({"attestations": (store or {}).get(tr, [])}).encode()
            raise AssertionError(f"unexpected request {url}")
        environ = {"SDLC_REPO": t.REPO, "SDLC_PINNED_SIGNERS_FILE": pins_path, "SDLC_REF": "HEAD", "SDLC_SINCE_SHA": "",
                   "ACTIONS_ID_TOKEN_REQUEST_URL": "https://oidc.example/token?x=1", "ACTIONS_ID_TOKEN_REQUEST_TOKEN": "req"}
        cwd = os.getcwd()
        os.chdir(repo)
        self.addCleanup(os.chdir, cwd)
        out = io.StringIO()
        with mock.patch.dict(os.environ, environ), mock.patch.object(d.v, "env_guard", lambda: None), \
                mock.patch.object(d.v, "cockpit_url", lambda: "https://cockpit.example"), \
                mock.patch.object(d.v, "fetch", fetch), contextlib.redirect_stdout(out):
            code = d.main()
        return code, out.getvalue(), fetched, head_tree

    def test_main_parked_when_no_keys_pinned(self):
        for doc in ({"keys": {}}, {"comment": "EMPTY until infra creates the keys", "keys": {}}):
            with self.subTest(doc=doc):
                code, out, fetched, _ = self.run_main(doc)
                self.assertEqual(code, 0, out)
                self.assertIn("signing parked under v1", out)
                self.assertTrue(out.startswith("::notice::Skipped: "), out)
                self.assertEqual(fetched, [], "parked must make no request")

    def test_repo_pins_park_today(self):
        # The repo's own file parks the check while it pins nothing; once it pins a key, parked() is False.
        with open(t.REPO_PINS) as f:
            doc = d.v.read_pinned(f.read())
        self.assertEqual(d.parked(doc), doc.get("keys") == {})

    def test_main_enforces_once_a_key_is_pinned(self):
        code, out, fetched, head_tree = self.run_main(t.pins())
        self.assertEqual(code, 1, out)
        self.assertNotIn("parked", out)
        self.assertIn("::error::Gap: ", out)
        self.assertIn("1 of 1 first-parent commits", out)
        self.assertTrue(any(u.endswith("/v1/sdlc/signers") for u in fetched), fetched)
        # The same commit with its own valid item pass: no gaps.
        code, out, _, _ = self.run_main(t.pins(), {head_tree: [item_pass(head_tree, A)]})
        self.assertEqual(code, 0, out)
        self.assertIn("No gaps: 1 first-parent commits", out)

    def test_main_malformed_pins_still_fail(self):
        for doc in ({}, {"keys": []}, {"keys": None}, [], {"keys": {"bad": "x"}}, "not json"):
            with self.subTest(doc=doc):
                with self.assertRaises(d.v.Refused):
                    self.run_main(doc)
        self.assertFalse(d.parked({"keys": {t.GW: "pem"}}))
        self.assertFalse(d.parked({"keys": {t.GW: {"public_key_pem": "pem", "revoked": True}}}))


if __name__ == "__main__":
    unittest.main()
