#!/usr/bin/env python3
"""Check scripts/release-plan.py: the versions it computes, the releases it cuts or skips, and the notes it writes.

Each test builds a git repository in a temporary folder with the paths STEGO releases from, commits with Conventional
Commits subjects and trailers, and tags; then runs the script as a process, as release.yml's plan job does. It reaches
no network.
"""

import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

SCRIPT = Path(__file__).resolve().parent / "release-plan.py"
BOT = "910conveyor[bot]"
ITEM = "01a28733-8db3-7de5-9f34-8069fdfe5507"
QUEUE = "work_items:\n  trust: signed_pass\n  hub_pass_only: true\n"
PIN = ("kind: archetype\nname: rest-crud\nversion: 3.1.0\nruntime:\n  module: "
       "github.com/910-software-solutions/stego/registry/runtime\n  version: {version}\n  sum: h1:" + "A" * 43 + "=\n")


class Repository:
    def __init__(self, root):
        self.root = root
        self.env = dict(os.environ, GIT_CONFIG_NOSYSTEM="1", GIT_CONFIG_GLOBAL=os.devnull,
                        GIT_AUTHOR_NAME=BOT, GIT_AUTHOR_EMAIL="bot@example.com",
                        GIT_COMMITTER_NAME="GitHub", GIT_COMMITTER_EMAIL="noreply@github.com")
        self.git("init", "--quiet", "--initial-branch=main")
        self.write(".github/queue.yml", QUEUE)
        self.write("registry/archetypes/rest-crud/archetype.yaml", PIN.format(version="v0.1.0"))
        self.write("registry/runtime/go.mod", "module x\n")
        self.commit("chore: start")

    def git(self, *args):
        return subprocess.run(["git", *args], cwd=self.root, env=self.env, check=True, capture_output=True,
                              timeout=60).stdout.decode()

    def write(self, name, text):
        path = self.root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text)

    def commit(self, subject, files=None, trailers=("Work-Item: " + ITEM,), body=""):
        for name, text in (files or {}).items():
            self.write(name, text)
        self.git("add", "-A")
        message = subject + "\n\n" + (body + "\n\n" if body else "") + "\n".join(trailers)
        self.git("commit", "--quiet", "--allow-empty", "-m", message)
        return self.git("rev-parse", "HEAD").strip()

    def tag(self, name):
        self.git("tag", name)

    def plan(self, landed_by=BOT, extra=(), apidiff=None):
        output = self.root.parent / ("plan-" + str(len(list(self.root.parent.glob("plan-*")))))
        args = [sys.executable, "-B", str(SCRIPT), "--commit", self.git("rev-parse", "HEAD").strip(),
                "--output", str(output), "--landed-by", landed_by, *extra]
        if apidiff is not None:
            path = self.root.parent / "apidiff.json"
            path.write_text(json.dumps(apidiff))
            args += ["--apidiff", str(path)]
        done = subprocess.run(args, cwd=self.root, env=self.env, capture_output=True, timeout=120)
        log = (done.stdout + done.stderr).decode()
        plan = json.loads((output / "plan.json").read_text()) if (output / "plan.json").exists() else None
        return done.returncode, log, plan, output


    def compiler_version(self, commit=None):
        """What compiler-artifact.yml's version job asks: the version of the compiler release of the commit."""
        commit = commit or self.git("rev-parse", "HEAD").strip()
        done = subprocess.run([sys.executable, "-B", str(SCRIPT), "--commit", commit, "--compiler-version"],
                              cwd=self.root, env=self.env, capture_output=True, timeout=120)
        return done.returncode, done.stdout.decode(), done.stderr.decode()


class ReleasePlan(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        folder = Path(temporary.name) / "repo"
        folder.mkdir()
        self.repo = Repository(folder)

    def releases(self, plan):
        return {release["artifact"]: release for release in plan["releases"]}

    def test_versions_are_computed(self):
        with self.subTest("ST-DIS-UC11-R04-T02 The version of each release is computed from what landed since its last tag, a Release trailer only raises it and an unknown one is ignored and named, and an artifact with nothing new is not released"):
            repo = self.repo
            # The first compiler release is v0.1.0, and the runtime is released at the version the archetypes pin.
            repo.commit("feat: a generator", {"internal/gen/a.go": "package gen\n"})
            status, log, plan, _ = repo.plan()
            self.assertEqual(status, 0, log)
            self.assertEqual(self.releases(plan)["compiler"]["tag"], "v0.1.0")
            self.assertEqual(self.releases(plan)["runtime"]["tag"], "registry/runtime/v0.1.0")
            repo.tag("v0.1.0")
            repo.tag("registry/runtime/v0.1.0")
            # Nothing new on either artifact's paths: no release. A test or testdata change is not the compiler's.
            repo.commit("docs: a guide", {"docs/guide.md": "x\n"})
            repo.commit("test: a test", {"internal/gen/a_test.go": "package gen\n",
                                         "internal/gen/testdata/x.txt": "x\n"})
            status, log, plan, _ = repo.plan()
            self.assertEqual((status, plan["releases"]), (0, []), log)
            self.assertIn("no release is cut", log)
            self.assertEqual(repo.compiler_version(), (0, "dev\n", ""))
            # A fix is patch, a feat minor, a breaking change minor while the major version is 0. --compiler-version,
            # which the build of the program asks, gives the same version as the plan (ST-DIS-UC11-R07).
            for subject, expected in [("fix: a bug", "v0.1.1"), ("feat: more", "v0.2.0"), ("feat!: a break", "v0.2.0")]:
                with self.subTest(subject=subject):
                    repo.git("reset", "--quiet", "--hard", "v0.1.0")
                    repo.commit(subject, {"cmd/stego/main.go": subject + "\n"})
                    status, log, plan, _ = repo.plan()
                    self.assertEqual(status, 0, log)
                    self.assertEqual(self.releases(plan)["compiler"]["tag"], expected, log)
                    self.assertEqual(repo.compiler_version(), (0, expected + "\n", ""))
            # A BREAKING CHANGE trailer is breaking; after v1 it is a major release.
            repo.git("reset", "--quiet", "--hard", "v0.1.0")
            repo.tag("v1.4.2")
            repo.commit("fix: a change", {"cmd/stego/main.go": "y\n"}, body="BREAKING CHANGE: the flag is gone")
            self.assertEqual(self.releases(repo.plan()[2])["compiler"]["tag"], "v2.0.0")
            # A Release trailer raises the level and never lowers it.
            repo.git("reset", "--quiet", "--hard", "v1.4.2")
            repo.commit("fix: small", {"cmd/stego/main.go": "z\n"}, trailers=("Release: minor", "Work-Item: " + ITEM))
            self.assertEqual(self.releases(repo.plan()[2])["compiler"]["tag"], "v1.5.0")
            repo.git("reset", "--quiet", "--hard", "v1.4.2")
            repo.commit("feat: big", {"cmd/stego/main.go": "w\n"}, trailers=("Release: patch", "Work-Item: " + ITEM))
            self.assertEqual(self.releases(repo.plan()[2])["compiler"]["tag"], "v1.5.0")
            repo.git("reset", "--quiet", "--hard", "v1.4.2")
            # An unknown Release trailer is ignored and named: a landed commit cannot change, so it never stops releases.
            repo.commit("fix: odd", {"cmd/stego/main.go": "v\n"}, trailers=("Release: Minor.", "Work-Item: " + ITEM))
            status, log, plan, _ = repo.plan()
            self.assertEqual(status, 0, log)
            compiler = self.releases(plan)["compiler"]
            self.assertEqual(compiler["tag"], "v1.4.3")
            self.assertIn("ignored an unknown Release trailer of", compiler["reason"])
            self.assertIn("(Release: minor.)", compiler["reason"])
            # The runtime: a pin that moved to an untagged version is released, with apidiff's level and summary.
            repo.git("reset", "--quiet", "--hard", "v0.1.0")
            repo.commit("feat(runtime): a package", {
                "registry/runtime/a.go": "package a\n",
                "registry/archetypes/rest-crud/archetype.yaml": PIN.format(version="v0.2.0")})
            status, log, plan, output = repo.plan(apidiff={"base": "registry/runtime/v0.1.0", "incompatible": [],
                                                           "compatible": ["./a.New: added"]})
            runtime = self.releases(plan)["runtime"]
            self.assertEqual((runtime["tag"], runtime["bump"], runtime["latest"]), ("registry/runtime/v0.2.0", "minor", False))
            notes = (output / "runtime.md").read_text()
            self.assertIn("### API (apidiff against registry/runtime/v0.1.0)", notes)
            self.assertIn("- Compatible: ./a.New: added", notes)
            # A pin whose step is lower than the computed level ships as pinned, and the notes say so.
            repo.git("reset", "--quiet", "--hard", "v0.1.0")
            repo.commit("feat(runtime): more", {"registry/runtime/c.go": "package a\n",
                                               "registry/archetypes/rest-crud/archetype.yaml": PIN.format(version="v0.1.1")})
            status, log, plan, _ = repo.plan(apidiff={"base": "registry/runtime/v0.1.0", "incompatible": [],
                                                      "compatible": ["./a.More: added"]})
            runtime = self.releases(plan)["runtime"]
            self.assertEqual(runtime["tag"], "registry/runtime/v0.1.1")
            self.assertIn("is lower than the minor level this release computes", runtime["reason"])
            # A pin that moves back is refused.
            repo.git("reset", "--quiet", "--hard", "v0.1.0")
            repo.tag("registry/runtime/v0.5.0")
            repo.commit("fix(runtime): x", {"registry/runtime/b.go": "package a\n",
                                            "registry/archetypes/rest-crud/archetype.yaml": PIN.format(version="v0.3.0")})
            status, log, _, _ = repo.plan()
            self.assertEqual(status, 2, log)
            self.assertIn("which is not after registry/runtime/v0.5.0", log)

    def test_notes_and_evidence(self):
        with self.subTest("ST-DIS-UC11-R04-T03 The notes list every change with its work item and pull request, grouped Breaking, Features, Fixes and Other, with the reason and the evidence; a commit without main's evidence plans nothing"):
            repo = self.repo
            repo.tag("v0.1.0")
            repo.tag("registry/runtime/v0.1.0")
            repo.commit("feat: alpha", {"internal/a.go": "a\n"})
            repo.commit("fix: beta", {"internal/b.go": "b\n"})
            repo.commit("refactor: gamma", {"internal/c.go": "c\n"})
            repo.commit("feat!: delta", {"internal/d.go": "d\n"})
            prs = repo.root.parent / "prs.json"
            prs.write_text(json.dumps({ITEM: 130}))
            gate = repo.root.parent / "gate.txt"
            gate.write_text("the gate-release job of proof run 7 ended success\n")
            status, log, plan, output = repo.plan(extra=("--prs", str(prs), "--gate", str(gate)))
            self.assertEqual(status, 0, log)
            notes = (output / "compiler.md").read_text()
            headings = [line for line in notes.splitlines() if line.startswith("### ")]
            self.assertEqual(headings, ["### Breaking", "### Features", "### Fixes", "### Other", "### Why this version",
                                        "### Evidence"])
            for subject in ["feat: alpha", "fix: beta", "refactor: gamma", "feat!: delta"]:
                self.assertIn("- " + subject + " — work item " + ITEM + " (#130), ", notes)
            self.assertIn("v0.2.0 is a major release after v0.1.0: 1 breaking, 1 features, 1 fixes, 1 other. While the"
                          " major version is 0, a breaking change is a minor release.", notes)
            self.assertIn(BOT + " landed this commit for work item " + ITEM, notes)
            self.assertIn("The release gate (information only, D1): the gate-release job of proof run 7 ended success",
                          notes)
            # Conveyor's sdlc/signed-pass status is the evidence when given, and the only one when it is required.
            signed = repo.root.parent / "signed.txt"
            signed.write_text("Landed on signed pass 01a284e3 (batch 1160)\n")
            status, log, plan, output = repo.plan(landed_by="someone", extra=("--signed-pass", str(signed),
                                                                              "--require-signed-pass"))
            self.assertEqual(status, 0, log)
            self.assertIn("sdlc/signed-pass (by " + BOT + ") says: Landed on signed pass 01a284e3",
                          (output / "compiler.md").read_text())
            for label, landed_by, extra, message in [
                    ("a push by a person", "someone", (), "was made by someone, not " + BOT),
                    ("a required status that is absent", BOT, ("--require-signed-pass",), "has no successful sdlc/signed-pass status")]:
                status, log, plan, _ = repo.plan(landed_by=landed_by, extra=extra)
                self.assertEqual((status, plan), (1, None), label + "\n" + log)
                self.assertIn(message, log, label)
            # A commit with no Work-Item trailer, or a queue that does not land on the hub's pass, plans nothing.
            repo.commit("feat: epsilon", {"internal/e.go": "e\n"}, trailers=())
            status, log, plan, _ = repo.plan()
            self.assertEqual((status, plan), (1, None), log)
            self.assertIn("has no Work-Item trailer", log)
            repo.commit("chore: queue", {".github/queue.yml": "work_items:\n  trust: dispatch\nother:\n  trust: signed_pass\n  hub_pass_only: true\n"})
            status, log, plan, _ = repo.plan()
            self.assertEqual((status, plan), (1, None), log)
            self.assertIn("hub_pass_only: true", log)


if __name__ == "__main__":
    unittest.main()
