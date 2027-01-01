#!/usr/bin/env python3
"""Check artifact input rejection and process bounds, and build the compiler twice with the pinned Go SDK."""

import importlib.util
import base64
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import time
import unittest
from unittest.mock import patch

spec = importlib.util.spec_from_file_location("artifact", Path(__file__).with_name("check-compiler-artifact.py"))
artifact = importlib.util.module_from_spec(spec)
spec.loader.exec_module(artifact)


class ArtifactChecks(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)

    def test_inventory_tracks_bytes_and_executable_bits(self):
        file = self.root / "input"
        file.write_bytes(b"first")
        file.chmod(0o644)
        before = artifact.inventory(self.root)
        file.write_bytes(b"other")
        changed = artifact.inventory(self.root)
        self.assertNotEqual(before["sha256"], changed["sha256"])
        file.chmod(0o755)
        self.assertNotEqual(changed["sha256"], artifact.inventory(self.root)["sha256"])

    def test_inventory_rejects_links_and_size_limits(self):
        file = self.root / "input"
        file.write_bytes(b"data")
        for target in [file, self.root]:
            link = self.root / "link"
            link.symlink_to(target)
            with self.assertRaises(artifact.CheckError):
                artifact.inventory(self.root)
            link.unlink()
        with self.assertRaises(artifact.CheckError):
            artifact.inventory(self.root, max_bytes=3)
        with self.assertRaises(artifact.CheckError):
            artifact.inventory(self.root, max_files=0)

    def test_environment_excludes_ambient_settings_and_credentials(self):
        with patch.dict(os.environ, {"GOFLAGS": "-toolexec=private-command", "GIT_CONFIG_COUNT": "9",
                                     "GH_TOKEN": "private-token", "GOPROXY": "https://private.invalid",
                                     "LD_PRELOAD": "/private.so", "CC": "private-compiler"}):
            env = artifact.environment(self.root, Path("/toolchain"))
        self.assertEqual(env["GOFLAGS"], "")
        self.assertEqual(env["GOWORK"], "off")
        self.assertEqual(env["GOENV"], "off")
        self.assertEqual(env["GOTOOLCHAIN"], "local")
        self.assertEqual(env["GIT_CONFIG_COUNT"], "0")
        self.assertEqual(env["GOPROXY"], "https://proxy.golang.org")
        self.assertFalse({"GH_TOKEN", "LD_PRELOAD", "CC"} & env.keys())
        self.assertNotIn("private", json.dumps(env))

    def test_build_rejects_untrusted_sdk_before_executing_any_command(self):
        source = self.root / "source"
        source.mkdir()
        go = self.root / "sdk" / "bin" / "go"
        go.parent.mkdir(parents=True)
        go.write_text("#!/bin/sh\necho 'go version go1.26.12 linux/amd64'\n")
        go.chmod(0o755)
        with patch.object(artifact, "command") as command:
            with self.assertRaisesRegex(artifact.CheckError, "pinned official release"):
                artifact.build(source, "a" * 40, self.root / "work", self.root / "output", go)
            command.assert_not_called()
        self.assertFalse((self.root / "output").exists())

    def test_module_records_require_checksums_and_unique_paths(self):
        value = {"Path": "example.org/module", "Version": "v1.0.0",
                 "Sum": "h1:" + base64.b64encode(b"a" * 32).decode(),
                 "GoModSum": "h1:" + base64.b64encode(b"b" * 32).decode()}
        encoded = json.dumps(value).encode()
        self.assertEqual(artifact.module_records(encoded), [value])
        for data in [b"", b"[]", encoded + b"\n" + encoded,
                     json.dumps(dict(value, Error="private error")).encode(),
                     json.dumps(dict(value, Replace={"Path": "../local"})).encode(),
                     json.dumps(dict(value, Sum="")).encode(),
                     json.dumps(dict(value, Sum="h1:" + "B" * 43 + "=")).encode(),
                     json.dumps(dict(value, Sum="unchecked")).encode()]:
            with self.subTest(data=data), self.assertRaises(artifact.CheckError):
                artifact.module_records(data)

    def test_command_limits_output_and_withholds_diagnostics(self):
        for code, limit in [("print('x' * 1000)", 16),
                            ("print('private diagnostic'); raise SystemExit(1)", 1024)]:
            with self.assertRaises(artifact.CheckError) as caught:
                artifact.command([sys.executable, "-c", code], self.root, {}, limit=limit)
            self.assertNotIn("private diagnostic", str(caught.exception))

    def test_timeout_stops_descendants_after_parent_exit(self):
        marker = self.root / "child.json"
        child = ("import json,os,time; from pathlib import Path; "
                 f"Path({str(marker)!r}).write_text(json.dumps([os.getpid(),os.getpgrp()])); time.sleep(10)")
        parent = ("import subprocess,sys,time,os; from pathlib import Path; "
                  f"subprocess.Popen([sys.executable,'-c',{child!r}]); "
                  f"marker=Path({str(marker)!r})\n"
                  "while not marker.exists(): time.sleep(.005)\n"
                  "os._exit(0)")
        # The parent exits only once its child has started (the marker), and the child keeps the output pipe open.
        # command() then ends the wait within its 2 s grace after the parent's exit, which is the path under test.
        # Its own limit is far longer than two interpreter starts on a packed runner, so the timeout path is asserted
        # only after the child started, never instead of it (run 3873 failed with a 1 s limit that had to cover both).
        try:
            started = time.monotonic()
            with self.assertRaisesRegex(artifact.CheckError, "exceeded its time limit"):
                artifact.command([sys.executable, "-c", parent], self.root, {}, timeout=60)
            self.assertLess(time.monotonic() - started, 30,
                            "The grace after the parent's exit, not the command's own limit, ended the wait")
            self.assertTrue(marker.is_file(), "The child did not start")
            pid, group = json.loads(marker.read_text())
            status = Path(f"/proc/{pid}/stat")
            deadline = time.monotonic() + 1
            while status.exists():
                if status.read_text().rsplit(")", 1)[1].split()[0] == "Z":
                    break
                if time.monotonic() >= deadline:
                    self.fail("The child remains active after the command timeout")
                time.sleep(.01)
        finally:
            if marker.exists():
                pid, group = json.loads(marker.read_text())
                try:
                    if os.getpgid(pid) == group:
                        os.killpg(group, 9)
                except ProcessLookupError:
                    pass

    def test_source_rejects_wrong_revision_changed_untracked_and_ignored_files(self):
        git = shutil.which("git", path="/usr/bin:/bin")
        env = artifact.environment(self.root, Path("/unused-toolchain"))
        def run(*args):
            return artifact.command([git, *args], self.root, env)
        run("init", "-q")
        (self.root / "input").write_text("original\n")
        (self.root / ".gitignore").write_text("ignored\n")
        run("add", "input", ".gitignore")
        run("-c", "user.name=Fixture", "-c", "user.email=fixture@example.invalid", "commit", "-qm", "fixture")
        revision = run("rev-parse", "HEAD").decode().strip()
        artifact.clean_source(git, self.root, revision, env)
        with self.assertRaises(artifact.CheckError):
            artifact.clean_source(git, self.root, "0" * 40, env)
        for name in ["input", "untracked", "ignored"]:
            with self.subTest(name=name):
                path = self.root / name
                path.write_text("changed\n")
                with self.assertRaises(artifact.CheckError):
                    artifact.clean_source(git, self.root, revision, env)
                if name == "input":
                    path.write_text("original\n")
                else:
                    path.unlink()


WORKFLOW = Path(__file__).resolve().parent.parent / ".github" / "workflows" / "compiler-artifact.yml"


def job_condition(expression, context):
    """Evaluate a job condition of the form a == 'x' && b != 'y', as GitHub Actions does for these terms."""
    result = True
    for term in expression.split("&&"):
        found = re.fullmatch(r"\s*([\w.]+) (==|!=) '([^']*)'\s*", term)
        if found is None:
            raise AssertionError("the test does not evaluate the term " + term)
        value = context[found.group(1)]
        result = result and ((value == found.group(3)) == (found.group(2) == "=="))
    return result


@unittest.skipUnless(shutil.which("bash"), "the step runs with bash, as GitHub Actions runs it")
class OnlyTheMainBranchSigningJobSigns(unittest.TestCase):
    """The artifact workflow's job graph, read from compiler-artifact.yml, with its digest step run as a process.

    GitHub Actions is the hosted CI provider: the test is its local stand-in. It evaluates each job's condition
    for the events GitHub sends, reads the permissions each job holds, and runs the step that guards the signature
    with bash and the real python3, as a runner does. No test reaches GitHub.
    """

    def setUp(self):
        import yaml
        data = yaml.safe_load(WORKFLOW.read_text())
        self.workflow = data
        self.jobs = data["jobs"]
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)

    RECORD = b'{"format": 1, "version": {"version": "v1.2.3"}}\n'

    def guard(self, binary, record, version="v1.2.3"):
        """Run the step that requires the exact bytes the build job checked, with the digests it gave."""
        steps = self.jobs["provenance"]["steps"]
        step = next(step for step in steps if step.get("name") == "Require the exact bytes checked by the build job")
        artifact = self.root / "compiler-artifact"
        artifact.mkdir(exist_ok=True)
        (artifact / "stego-linux-amd64").write_bytes(b"fixture compiler; do not execute\n")
        (artifact / "build.json").write_bytes(self.RECORD)
        script = self.root / "step.sh"
        script.write_text(step["run"])
        environment = {"PATH": "/usr/bin:/bin", "RUNNER_TEMP": str(self.root), "BINARY_SHA256": binary,
                       "RECORD_SHA256": record, "VERSION": version}
        done = subprocess.run([shutil.which("bash"), "-e", str(script)], cwd=self.root, env=environment,
                              stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=60)
        return done.returncode, done.stdout.decode(), artifact

    def test_only_the_main_branch_signing_job_signs(self):
        with self.subTest("ST-DIS-INV11-T Only the main-branch signing job signs, and only the bytes it fetched"):
            provenance = self.jobs["provenance"]
            condition = provenance["if"]
            base = {"github.repository": "910-software-solutions/stego"}
            events = [
                ("a pull request", {"github.event_name": "pull_request", "github.ref": "refs/pull/7/merge"}, False),
                ("a push to another branch", {"github.event_name": "push", "github.ref": "refs/heads/topic"}, False),
                ("a dispatch of another branch", {"github.event_name": "workflow_dispatch",
                                                  "github.ref": "refs/heads/topic"}, False),
                ("a push to main", {"github.event_name": "push", "github.ref": "refs/heads/main"}, True),
                ("a dispatch of main", {"github.event_name": "workflow_dispatch", "github.ref": "refs/heads/main"},
                 True)]
            for label, context, signs in events:
                with self.subTest(event=label):
                    self.assertEqual(job_condition(condition, dict(base, **context)), signs, label)
            self.assertFalse(job_condition(condition, {"github.repository": "fork/stego", "github.event_name": "push",
                                                       "github.ref": "refs/heads/main"}))
            # The signing job holds the only attestation permission, and the workflow grants only read access.
            self.assertEqual(self.workflow["permissions"], {"contents": "read"})
            self.assertEqual(provenance["permissions"], {"contents": "read", "id-token": "write",
                                                         "attestations": "write"})
            for name, job in self.jobs.items():
                if name != "provenance":
                    self.assertNotIn("id-token", job.get("permissions", {}), name)
                    self.assertNotIn("attestations", job.get("permissions", {}), name)
            # It signs only after a successful build, the artifact it fetched by its immutable ID, at the paths it
            # checked, and after the step that requires the build job's digests.
            self.assertEqual(provenance["needs"], ["version", "linux-amd64"])
            steps = provenance["steps"]
            names = [step.get("name") for step in steps]
            fetch = steps[names.index("Retrieve the checked artifact from this run")]
            self.assertEqual(fetch["with"]["artifact-ids"], "${{ needs.linux-amd64.outputs.artifact-id }}")
            guard = names.index("Require the exact bytes checked by the build job")
            sign = names.index("Sign the compiler and build record")
            self.assertLess(names.index("Retrieve the checked artifact from this run"), guard)
            self.assertLess(guard, sign)
            self.assertRegex(steps[sign]["uses"], r"^actions/attest@[0-9a-f]{40}")
            self.assertNotIn("if", steps[sign])
            self.assertEqual(steps[guard]["env"], {
                "BINARY_SHA256": "${{ needs.linux-amd64.outputs.binary-sha256 }}",
                "RECORD_SHA256": "${{ needs.linux-amd64.outputs.record-sha256 }}",
                "VERSION": "${{ needs.version.outputs.version }}"})
            self.assertEqual(steps[sign]["with"]["subject-path"].splitlines(),
                             ["${{ runner.temp }}/compiler-artifact/stego-linux-amd64",
                              "${{ runner.temp }}/compiler-artifact/build.json"])
            # The guard passes when the fetched bytes are the ones the build job checked, and fails otherwise, so a
            # job whose fetched digests differ never reaches the signing step.
            binary = hashlib.sha256(b"fixture compiler; do not execute\n").hexdigest()
            record = hashlib.sha256(self.RECORD).hexdigest()
            status, log, _ = self.guard(binary, record)
            self.assertEqual(status, 0, log)
            for changed in [("0" * 64, record), (binary, "0" * 64), ("not-a-digest", record)]:
                status, log, _ = self.guard(*changed)
                self.assertNotEqual(status, 0, changed)
            status, log, _ = self.guard("0" * 64, record)
            self.assertIn("The downloaded bytes differ from the checked build", log)
            # It also signs only a record that names the version the version job chose, in the one form a version has.
            for version, message in [("v1.2.4", "The build record does not name the selected version"),
                                     ("dev", "The build record does not name the selected version"),
                                     ("", "The version job did not supply a valid version"),
                                     ("v1.2.3\n", "The version job did not supply a valid version"),
                                     ("v1.2.3 -extld=x", "The version job did not supply a valid version")]:
                status, log, _ = self.guard(binary, record, version)
                self.assertNotEqual(status, 0, version)
                self.assertIn(message, log)


def pinned_go():
    """The pinned Go SDK that the setup of the checks puts beside the checkout, or the one a developer names."""
    named = os.environ.get("STEGO_TEST_PINNED_GO")
    go = Path(named) if named else Path(__file__).resolve().parents[2] / "pinned-sdk" / "go" / "bin" / "go"
    return go.resolve() if go.is_file() else None


class BuildFlags(unittest.TestCase):
    """What the flags of the build do to a small program: a build with build tags is refused (ST-STD-LOCAL-R03-T35),
    and the program reports the version that it is built with (ST-DIS-UC11-R07-T04)."""

    def setUp(self):
        self.go = pinned_go()
        if self.go is None:
            message = "no pinned Go SDK: run the setup of sdlc.yaml or set STEGO_TEST_PINNED_GO"
            if os.environ.get("STEGO_REQUIRE_PINNED_GO") == "1":
                self.fail(message)
            self.skipTest(message)
        temporary = tempfile.TemporaryDirectory(prefix="stego-untagged-")
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        for directory in ["source", "home", "tmp", "modules", "cache", "gopath"]:
            (self.root / directory).mkdir(mode=0o700)
        self.source = self.root / "source"
        (self.source / "go.mod").write_text("module example.com/untagged\n\ngo 1.26\n")
        (self.source / "main.go").write_text("package main\n\nfunc main() {}\n")
        # The fixed environment of the build, with no module to download.
        self.settings = artifact.environment(self.root, self.go.parent.parent, "off")

    def build(self, *flags):
        binary = self.root / ("tagged" if flags else "untagged")
        # The build flags of the artifact, but -buildvcs=false: the module of the test is in no Git checkout.
        build_flags = ["-buildvcs=false" if f == "-buildvcs=true" else f for f in artifact.BUILD_FLAGS]
        artifact.command([str(self.go), *build_flags, *flags, "-o", str(binary), "."],
                         self.source, self.settings, timeout=300)
        return binary

    def test_a_tagged_build_is_refused(self):
        with self.subTest("ST-STD-LOCAL-R03-T35 The compiler artifact check refuses a build whose Go build record names build tags, as a test build of stego does"):
            untagged = self.build()
            self.assertNotIn("-tags", [s.split("=", 1)[0] for s in artifact.build_settings(self.go, untagged, self.source, self.settings)])
            artifact.require_untagged(self.go, untagged, self.source, self.settings)
            for tags in ["stegotestmodules", "stegotesthook,stegotestmodules"]:
                tagged = self.build("-tags", tags)
                self.assertIn("-tags=" + tags, artifact.build_settings(self.go, tagged, self.source, self.settings))
                with self.assertRaisesRegex(artifact.CheckError, "built with build tags"):
                    artifact.require_untagged(self.go, tagged, self.source, self.settings)
            # build() runs the check on each isolated build, right after go build.
            build_source = Path(artifact.__file__).read_text()
            self.assertRegex(build_source, r'command\(\[str\(go\), \*build_flags, "-o", str\(binary\), "\./cmd/stego"\], checkout, settings, timeout=420\)\n\s+require_untagged\(go, binary, checkout, settings\)')


    def test_the_program_reports_the_version_it_is_built_with(self):
        with self.subTest("ST-DIS-UC11-R07-T04 The same source and version give the same bytes, the program reports that version, and no text but vMAJOR.MINOR.PATCH or dev reaches the linker"):
            (self.source / "main.go").write_text(
                'package main\n\nvar version = "dev"\n\nfunc main() { println(version) }\n')

            def program(version):
                binary = self.build(*artifact.version_flags(version))
                reported = artifact.command([str(binary)], self.source, self.settings, timeout=30).decode().strip()
                return binary.read_bytes(), reported
            first, reported = program("v1.2.3")
            self.assertEqual(reported, "v1.2.3")
            self.assertEqual(program("v1.2.3"), (first, "v1.2.3"))
            other, reported = program("v1.2.4")
            self.assertEqual(reported, "v1.2.4")
            self.assertNotEqual(other, first)
            self.assertEqual(artifact.version_flags("dev"), [])
            self.assertEqual(program("dev")[1], "dev")
            for refused in ["", "1.2.3", "v1.2", "v01.2.3", "v1.2.3-rc.1", "v1.2.3\n", "v1.2.3 -X main.other=x",
                            "v1.2.3' -extld=x", "latest", None]:
                with self.assertRaisesRegex(artifact.CheckError, "vMAJOR.MINOR.PATCH or dev", msg=refused):
                    artifact.version_flags(refused)
            # The flag sets the version of cmd/stego, and the build fails when the program reports another one.
            commands = Path(artifact.__file__).resolve().parents[1] / "cmd" / "stego" / "main.go"
            self.assertRegex(commands.read_text(), r'(?m)^var version = "dev"$')


class IsolatedBuilds(unittest.TestCase):
    """Build the compiler twice from one commit on the workstation (ST-STD-LOCAL), as the CI job does.

    The two builds take minutes, more than the Python suites' own step and check hold. So the test runs only where
    STEGO_RUN_COMPILER_BUILDS=1: in the compiler-builds part of proof-run.yml and the compiler-builds job of
    sdlc-nightly.yml, each with a timeout of its own. Everywhere else it skips; the method's name carries no test record
    ID, so the skip gives ST-DIS-INV09-T no outcome, and the outcome comes from that part.
    """

    def setUp(self):
        if os.environ.get("STEGO_RUN_COMPILER_BUILDS") != "1":
            self.skipTest("builds the compiler twice: runs only with STEGO_RUN_COMPILER_BUILDS=1 (the compiler-builds "
                          "part of proof-run.yml and job of sdlc-nightly.yml)")
        self.go = pinned_go()
        if self.go is None:
            message = "no pinned Go SDK: run the setup of sdlc.yaml or set STEGO_TEST_PINNED_GO"
            if os.environ.get("STEGO_REQUIRE_PINNED_GO") == "1":
                self.fail(message)
            self.skipTest(message)
        temporary = tempfile.TemporaryDirectory(prefix="stego-artifact-")
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.git = shutil.which("git", path="/usr/bin:/bin")
        repository = Path(__file__).resolve().parents[1]
        self.revision = subprocess.run([self.git, "-C", str(repository), "rev-parse", "HEAD"], check=True,
                                       stdout=subprocess.PIPE, text=True).stdout.strip()
        # A clean copy of the commit: the build refuses a tree with changed or extra files.
        self.source = self.root / "source"
        for args in [["init", "-q", str(self.source)],
                     ["-C", str(self.source), "fetch", "-q", "--depth=1", str(repository), self.revision],
                     ["-C", str(self.source), "checkout", "-q", "--detach", "FETCH_HEAD"]]:
            subprocess.run([self.git, *args], check=True, stdout=subprocess.DEVNULL, stderr=subprocess.STDOUT)
        # The local module source is the download cache of the developer's module cache. go mod download fills it
        # for the commit first; it reaches the network only for a module the cache does not hold yet.
        settings = dict(os.environ, GOTOOLCHAIN="local", GOWORK="off", GOFLAGS="")
        cache = subprocess.run([str(self.go), "env", "GOMODCACHE"], cwd=self.source, env=settings, check=True,
                               stdout=subprocess.PIPE, text=True).stdout.strip()
        subprocess.run([str(self.go), "mod", "download"], cwd=self.source, env=settings, check=True,
                       stdout=subprocess.DEVNULL, stderr=subprocess.STDOUT, timeout=600)
        self.proxy = "file://" + str((Path(cache) / "cache" / "download").resolve())
        # The SDK inventory, the commit's source and the build records are checked as in CI.

    def test_two_isolated_builds_agree_or_nothing_is_saved(self):
        with self.subTest("ST-DIS-INV09-T A compiler artifact exists only when two isolated builds agree"):
            # The module source is the public proxy or the file URL of a local folder, nothing else.
            self.assertEqual(artifact.module_source(artifact.DEFAULT_MODULE_PROXY), "https://proxy.golang.org")
            for refused in ["https://proxy.example.com", "file://relative", "file:///missing-folder",
                            self.proxy + ",direct", self.proxy + "|off", "direct", "off"]:
                with self.assertRaises(artifact.CheckError, msg=refused):
                    artifact.module_source(refused)
            output = self.root / "artifact"
            artifact.build(self.source, self.revision, self.root / "work", output, self.go, self.proxy, "v1.2.3")
            self.assertEqual(sorted(p.name for p in output.iterdir()), ["SHA256SUMS", "build.json", "stego-linux-amd64"])
            report = json.loads((output / "build.json").read_text())
            self.assertEqual(report["isolated_source_trees_and_caches"], 2)
            self.assertEqual(report["environment"]["GOPROXY"], self.proxy)
            self.assertEqual(report["artifact"]["sha256"], hashlib.sha256(
                (output / "stego-linux-amd64").read_bytes()).hexdigest())
            self.assertEqual(report["version"]["build"]["revision"], self.revision)
            # The program and its record name the release, and the record holds the flag that a rebuild needs.
            self.assertEqual(report["version"]["version"], "v1.2.3")
            self.assertIn("-ldflags=-X main.version=v1.2.3", report["build_flags"])
            built = (output / "stego-linux-amd64").read_bytes()

            # A planted difference: the second tree's build gives other bytes. Each go build gives the bytes just
            # built above, and the second tree's one more byte; every other step runs as it is. Nothing is saved.
            real = artifact.command

            def planted(args, cwd, env, **keyword):
                if Path(args[0]).name == "go" and args[1] == "build":
                    binary = Path(args[args.index("-o") + 1])
                    binary.write_bytes(built + (b"\0" if "second-with-a-different-path" in binary.parts else b""))
                    binary.chmod(0o755)
                    return b""
                return real(args, cwd, env, **keyword)

            output = self.root / "planted"
            with patch.object(artifact, "command", planted):
                with self.assertRaisesRegex(artifact.CheckError, "The isolated compiler builds do not match"):
                    artifact.build(self.source, self.revision, self.root / "planted-work", output, self.go,
                                   self.proxy, "v1.2.3")
            self.assertFalse(output.exists())


if __name__ == "__main__":
    unittest.main()
