#!/usr/bin/env python3
"""Check that each workflow names only tests and paths that the repository has.

Some workflows check by name that a test ran, and run only when one of their paths changes. When the code of such a
test moved to the runtime library, two of them looked for the test in the package that no longer held it, and nothing
told it until their paths changed a month later (work item 01a2d1a3-5791-73be-ab99-29418f3aba19)."""

from pathlib import Path
import re
import subprocess
import unittest

import yaml

ROOT = Path(__file__).resolve().parent.parent
WORKFLOWS = ROOT / ".github" / "workflows"
NAME = re.compile(r"\bTest[A-Z]\w*")
PACKAGE = re.compile(r"(?<![\w$}/.])\./([\w./-]*)")
# A test of the key runs the package of the value in a go test of its own, so a run of the key holds its tests too.
NESTED = {"internal/generator/postgresclient": "registry/runtime/pgconn/pgclient"}


def tracked():
    return subprocess.run(["git", "ls-files", "-z"], cwd=ROOT, check=True, capture_output=True).stdout.decode().split("\0")[:-1]


def tests_by_folder(files):
    """The names of the top-level Go tests of each folder."""
    found = {}
    for name in files:
        if name.endswith("_test.go"):
            names = re.findall(r"^func (Test\w+)\(", (ROOT / name).read_text(encoding="utf-8"), re.M)
            found.setdefault(str(Path(name).parent), set()).update(names)
    return found


def scripts(document):
    """The shell text of each job, its steps as one text, without comments and with continued lines joined."""
    for job, body in (document.get("jobs") or {}).items():
        text = "\n".join(step.get("run", "") for step in body.get("steps") or [])
        text = "\n".join(line for line in text.replace("\\\n", " ").split("\n") if not line.lstrip().startswith("#"))
        yield job, text


def folders(text):
    """The folders of the packages that the go test commands of the text name, or None when a command names none."""
    result = set()
    for command in re.findall(r"\bgo test\b[^\n|>]*", text):
        base = re.search(r"-C (\S+)", command)
        packages = PACKAGE.findall(command)
        if not packages:
            return None
        for package in packages:
            path = Path(base.group(1) if base else ".") / package.removesuffix("...").rstrip("/")
            result.add((str(path), package.endswith("...")))
            if str(path) in NESTED:
                result.add((NESTED[str(path)], False))
    return result


def name_faults(text, tests):
    """Each test name of the text that no package holds which the text runs. A name can be the start of the names of
    some tests, as in a -run pattern. A package holds also the tests of its testdata, which it runs in a generated
    module. A text with a go test command whose packages are not in it is checked against every package."""
    run = folders(text)
    held = {name for folder, names in tests.items() for name in names
            if run is None or any(folder == path or path == "." and tree or folder.startswith(path + "/") and
                                  (tree or folder.startswith(path + "/testdata")) for path, tree in run)}
    return sorted(name for name in set(NAME.findall(text)) if not any(test.startswith(name) for test in held))


def path_faults(document, files):
    """Each path filter that selects no file of the repository."""
    triggers = document.get("on", document.get(True)) or {}
    filters = {path for trigger in triggers.values() if isinstance(trigger, dict) for path in trigger.get("paths") or []} if isinstance(triggers, dict) else set()

    def selects(path):
        pattern = re.escape(path.removeprefix("!")).replace(r"\*\*", ".*").replace(r"\*", "[^/]*")
        return any(re.fullmatch(pattern, name) for name in files)
    return sorted(path for path in filters if not selects(path))


class WorkflowsNameWhatExists(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.files = tracked()
        cls.tests = tests_by_folder(cls.files)

    def test_each_test_name_is_of_a_package_that_the_job_runs(self):
        for path in sorted(WORKFLOWS.glob("*.yml")):
            for job, text in scripts(yaml.safe_load(path.read_text(encoding="utf-8"))):
                with self.subTest("ST-ASR-UC02-R13-T07 each workflow names only what exists: the test names are of packages that the job runs", workflow=path.name, job=job):
                    self.assertEqual(name_faults(text, self.tests), [])

    def test_each_path_filter_selects_a_file(self):
        for path in sorted(WORKFLOWS.glob("*.yml")):
            with self.subTest("ST-ASR-UC02-R13-T07 each workflow names only what exists: each path filter selects a file", workflow=path.name):
                self.assertEqual(path_faults(yaml.safe_load(path.read_text(encoding="utf-8")), self.files), [])

    def test_each_nested_run_is_in_the_tests_of_its_package(self):
        with self.subTest("ST-ASR-UC02-R13-T07 each workflow names only what exists: a nested run is in the tests of its package"):
            for package, nested in NESTED.items():
                sources = [(ROOT / name).read_text(encoding="utf-8") for name in self.files
                           if str(Path(name).parent) == package and name.endswith("_test.go")]
                self.assertTrue(any(nested.removeprefix("registry/runtime/") in source for source in sources), package)

    def test_a_moved_or_gone_name_and_a_gone_path_are_found(self):
        with self.subTest("ST-ASR-UC02-R13-T07 each workflow names only what exists: a moved or gone name and a gone path are found"):
            tests = {"a": {"TestHere"}, "a/testdata": {"TestGenerated"}, "b": {"TestMoved"}}
            check = "go test ./a -run '^TestHere$'\npython3 - <<'PY'\nrequired = ['TestHere', 'TestGenerated', 'TestMoved', 'TestGone']\nPY"
            self.assertEqual(name_faults(check, tests), ["TestGone", "TestMoved"])
            self.assertEqual(name_faults(check + "\ngo test -C b ./...", tests), ["TestGone"])
            self.assertEqual(name_faults("go test ./a -run '^TestHer'", tests), [])
            document = {"on": {"push": {"paths": ["a/**", "b/gone.tmpl", "a/x_*.go"]}}}
            self.assertEqual(path_faults(document, ["a/x_test.go"]), ["b/gone.tmpl"])


if __name__ == "__main__":
    unittest.main()
