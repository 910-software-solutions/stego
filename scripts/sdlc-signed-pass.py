#!/usr/bin/env python3
"""The signed-pass verdict for main's tree, for the nightly comparison (ST-ASR-UC02-R10, R11).

Usage: sdlc-signed-pass.py verdict --report <file>

The checks themselves are Cockpit's shared verifier, vendored unchanged in scripts/sdlc/ (VENDORED.md names its source
and digests): the nightly runs scripts/sdlc/first_parent_drift.py and this file. No workflow runs verify_signed_pass.py
on a pull request: Conveyor's batch run checks each batch's signed pass before it lands (.github/queue.yml,
work_items.trust: signed_pass). This file only asks the same verifier, with its own fetch (https only, no redirect,
headers unredirected, at most 8 MiB), whether the tree of HEAD in the current folder (the nightly's checkout of main,
which is trusted) has a valid signed pass, and writes the answer as JSON for sdlc-nightly.py compare: {"repo", "tree",
"signed_pass", "attestation": {"id", "scope", "signer", "agent", "work_items", "finished_at"} or null, "problems"}. The
pinned keys come only from the file SDLC_PINNED_SIGNERS_FILE names. It needs SDLC_REPO, SDLC_COCKPIT and the job's
ACTIONS_ID_TOKEN_REQUEST_URL and ACTIONS_ID_TOKEN_REQUEST_TOKEN. Like the verifier's own main, before any token request
or network call it exits 2 when a variable that finds code, config or trust, or the temp dir, leads into the runners'
shared /cache mount (the verifier's env_guard), or when SDLC_COCKPIT is unset or is not the pinned tracker (the
verifier's cockpit_url: its sha256 must be the vendored COCKPIT_SHA256). Every failure to verify is "no signed pass"
with the reason (exit 0, the verdict is written); it exits 2 when it was called wrongly or cannot write the verdict, and
never prints a token.
"""

import importlib.util
import json
import os
from pathlib import Path
import subprocess
import sys
import urllib.error
import urllib.parse

FOLDER = Path(__file__).resolve().parent / "sdlc"


def load():
    """The vendored verifier, as it is."""
    if "verify_signed_pass" not in sys.modules:
        spec = importlib.util.spec_from_file_location("verify_signed_pass", FOLDER / "verify_signed_pass.py")
        module = importlib.util.module_from_spec(spec)
        sys.modules["verify_signed_pass"] = module
        spec.loader.exec_module(module)
    return sys.modules["verify_signed_pass"]


def git(*arguments):
    return subprocess.run(["git", *arguments], check=True, capture_output=True, timeout=60).stdout


def verdict(environ):
    """The signed-pass verdict for the tree of HEAD in the current folder."""
    v = load()
    # As the verifier's own main, before any token request or network call: exit 2 when a variable or the temp dir
    # leads into /cache (env_guard), or when SDLC_COCKPIT is unset or is not the pinned tracker (cockpit_url checks
    # its sha256 against the vendored COCKPIT_SHA256).
    v.env_guard()
    cockpit, repo = v.cockpit_url(), environ.get("SDLC_REPO", "")
    if not repo:
        raise v.Refused("SDLC_REPO must be set")
    tree = git("rev-parse", "HEAD^{tree}").decode().strip()
    report = {"repo": repo, "tree": tree, "signed_pass": False, "attestation": None, "problems": []}
    try:
        settings_bytes = git("show", "HEAD:sdlc.yaml")
        pinned = v.read_pinned(Path(environ["SDLC_PINNED_SIGNERS_FILE"]).read_text(encoding="utf-8"))
        v.load_pinned(pinned)
        oidc = json.loads(v.fetch(environ["ACTIONS_ID_TOKEN_REQUEST_URL"] + "&audience=cockpit-sdlc",
                                  {"Authorization": "bearer " + environ["ACTIONS_ID_TOKEN_REQUEST_TOKEN"]}))["value"]
        signers = json.loads(v.fetch(f"{cockpit}/v1/sdlc/signers"))
        query = urllib.parse.urlencode({"repo": repo, "tree": tree, "outcome": "pass"})
        attestations = json.loads(v.fetch(f"{cockpit}/v1/sdlc/attestations?{query}",
                                          {"Authorization": "Bearer " + oidc}))
        ok, lines, statement = v.verified_statement(repo, tree, settings_bytes, pinned, signers, attestations)
    except v.Refused as error:
        ok, lines, statement = False, [str(error)], None
    except (OSError, KeyError, ValueError, subprocess.CalledProcessError, urllib.error.URLError) as error:
        ok, lines, statement = False, [f"could not verify ({type(error).__name__})"], None
    report["signed_pass"] = ok
    if ok:
        report["attestation"] = {key: statement.get(key) for key in ("scope", "signer", "agent", "work_items",
                                                                    "finished_at")}
        report["attestation"]["id"] = lines[0]
    else:
        report["problems"] = lines[:10] or ["no attestation passed"]
    return report


def main(argv):
    environ = os.environ
    if len(argv) != 3 or argv[0] != "verdict" or argv[1] != "--report":
        print(__doc__.split("\n\n")[1], file=sys.stderr)
        return 2
    try:
        report = verdict(environ)
        Path(argv[2]).write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    except Exception as error:  # noqa: BLE001 - no traceback that could echo a token
        print(f"::error::No verdict: {type(error).__name__}.")
        return 2
    print(("Signed pass: " + report["attestation"]["id"]) if report["signed_pass"] else
          f"No signed pass of tree {report['tree']}: " + "; ".join(report["problems"]))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
