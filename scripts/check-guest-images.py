#!/usr/bin/env python3
"""Fail when an image that stego's container checks start isn't preloaded in the microVM guest image.

Reads every image pinned by digest in internal/localtest/localtest.go and cmd/stego/schema_evolution_test.go and
checks that ci/guest-images.txt lists it, so a check that needs docker never pulls one at run time.
"""
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SOURCES = ["internal/localtest/localtest.go", "cmd/stego/schema_evolution_test.go"]
PIN = re.compile(r'"((?:[a-z0-9.-]+/)?[a-z0-9._/-]+(?::[A-Za-z0-9._-]+)?@sha256:[0-9a-f]{64})"')


def digest(ref: str) -> str:
    return ref.rsplit("@", 1)[1]


def main() -> int:
    listed = {
        digest(line.strip())
        for line in (ROOT / "ci/guest-images.txt").read_text().splitlines()
        if line.strip() and not line.lstrip().startswith("#")
    }
    missing = []
    for src in SOURCES:
        for ref in PIN.findall((ROOT / src).read_text()):
            if digest(ref) not in listed:
                missing.append(f"{src}: {ref}")
    if missing:
        print("ci/guest-images.txt lacks images the container checks start:", *missing, sep="\n  ")
        return 1
    print(f"ci/guest-images.txt holds every image of {', '.join(SOURCES)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
