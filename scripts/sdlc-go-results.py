#!/usr/bin/env python3
"""Report top-level Go tests and count subtests. Reject incomplete runs."""

from collections import Counter
import json
import shutil
import sys
import tempfile


def report(stream, log):
    """Use the events of the Go tool. A test can print text that looks like a result."""
    packages = set()
    running = set()
    finished = set()
    subtests = Counter()
    failed = False
    passed = 0
    tests = 0
    for line in stream:
        event = json.loads(line)
        action = event["Action"]
        if action in ("build-output", "output"):
            log.write(event["Output"])
            continue
        if action in ("fail", "build-fail"):
            failed = True
        if action not in ("start", "run", "pass", "skip", "fail"):
            continue
        package = event["Package"]
        name = event.get("Test", "")
        if name and package not in packages:
            raise ValueError(f"test outside package {package} {name}")
        parent, nested, _ = name.partition("/")
        if nested and (package, parent) not in running:
            raise ValueError(f"subtest outside test {package} {name}")
        key = package, name
        if action in ("start", "run"):
            if (action == "run") != bool(name):
                raise ValueError(f"unexpected {action} for {package} {name}")
            if key in running or key in finished:
                raise ValueError(f"duplicate start of {package} {name}")
            running.add(key)
            if not name:
                packages.add(package)
            continue
        if key not in running:
            raise ValueError(f"unexpected {action} for {package} {name}")
        running.remove(key)
        finished.add(key)
        if nested:
            subtests[action] += 1
            if action == "skip":
                print(f"Skipped Go subtest {name} [{package}]")
            elif action == "pass" and "ST-" in name:
                # Keep the original Go name. One subtest can prove several records.
                print(f"Passed Go subtest {name} [{package}]")
            continue
        seconds = event.get("Elapsed", 0)
        if name:
            tests += 1
            print(f"--- {action.upper()}: {name} ({seconds}s) [{package}]")
        else:
            packages.remove(package)
            if action == "pass":
                passed += 1
                print(f"ok  \t{package}\t{seconds}s")
            elif action == "skip":
                print(f"?   \t{package}\t[no test files]")
    if running or not passed or not tests or failed:
        raise ValueError(f"Go checks failed or incomplete. Passed packages {passed}, tests {tests}, pending {sorted(running)}")
    print(f"Go subtests passed {subtests['pass']} skipped {subtests['skip']}")


if __name__ == "__main__":
    # The shell also checks the exit status of go test with pipefail.
    with tempfile.TemporaryFile(mode="w+", encoding="utf-8") as log:
        try:
            report(sys.stdin.buffer, log)
        except (ValueError, TypeError, KeyError) as error:
            log.seek(0)
            shutil.copyfileobj(log, sys.stderr)
            sys.exit(str(error))
