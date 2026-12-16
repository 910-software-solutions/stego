#!/usr/bin/env python3
"""Fail when an image that stego's tests pin by digest is neither preloaded in the microVM guest image nor deferred.

Reads every image reference pinned by digest (name@sha256:<64 hex>) in the repository's tracked Go files, leaving out
test fixture digests made of one repeated character, and checks that each digest is listed in ci/guest-images.txt (the
images preloaded into stego-guest, so a check that needs docker never pulls one at run time) or in
ci/guest-images-deferred.txt (images no docker check starts yet, each with its reason).
"""
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
# A reference anywhere in the text, not only a whole quoted string (a FROM line inside generated Dockerfile text
# counts too), bounded so it isn't part of a longer name or digest.
PIN = re.compile(r'(?<![A-Za-z0-9._/-])((?:[a-z0-9.-]+/)?[a-z0-9._/-]+(?::[A-Za-z0-9._-]+)?@sha256:([0-9a-f]{64}))(?![0-9a-f])')


def listed(path: Path, deferred: bool) -> set[str]:
    out = set()
    for line in path.read_text().splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        ref = line.rsplit("|", 1)[1].strip() if deferred else line
        if deferred and "|" not in line:
            raise SystemExit(f"{path.name}: '{line}' has no reason (want: reason | image)")
        out.add(ref.rsplit("@sha256:", 1)[1])
    return out


def main() -> int:
    preloaded = listed(ROOT / "ci/guest-images.txt", False)
    deferred = listed(ROOT / "ci/guest-images-deferred.txt", True)
    files = subprocess.run(["git", "ls-files", "-z", "--", "*.go"], cwd=ROOT, check=True, capture_output=True,
                           text=True).stdout.split("\0")
    missing, seen = [], 0
    for name in filter(None, files):
        for ref, digest in PIN.findall((ROOT / name).read_text(errors="replace")):
            if len(set(digest)) == 1:  # a fixture digest such as sha256:1111..., not an image
                continue
            seen += 1
            if digest not in preloaded and digest not in deferred:
                missing.append(f"{name}: {ref}")
    if missing:
        print("images pinned by the tests that ci/guest-images.txt neither preloads nor ci/guest-images-deferred.txt "
              "defers:", *sorted(set(missing)), sep="\n  ")
        return 1
    print(f"{seen} pinned image references, each preloaded or deferred with a reason")
    return 0


if __name__ == "__main__":
    sys.exit(main())
