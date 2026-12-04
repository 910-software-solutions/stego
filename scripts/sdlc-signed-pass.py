#!/usr/bin/env python3
"""Run Cockpit's shared signed-pass verifier for STEGO, with no token sent across a redirect (ST-ASR-UC02-R10).

Usage:
  sdlc-signed-pass.py gate      the signed-pass check of a pull request's head (environment as the shared verifier:
                                SDLC_REPO, SDLC_SHA, SDLC_COCKPIT, SDLC_PINNED_SIGNERS_FILE, GITHUB_TOKEN, and the
                                job's ACTIONS_ID_TOKEN_REQUEST_URL and ACTIONS_ID_TOKEN_REQUEST_TOKEN)
  sdlc-signed-pass.py drift     the nightly first-parent check of main (SDLC_REPO, SDLC_COCKPIT,
                                SDLC_PINNED_SIGNERS_FILE, SDLC_SINCE_SHA, SDLC_REF and the job's OIDC variables)
  sdlc-signed-pass.py verdict --report <file>
                                the verdict for the checked-out commit's tree, as JSON for sdlc-nightly.py compare

The verifier is not STEGO's: scripts/sdlc/verify_signed_pass.py and scripts/sdlc/first_parent_drift.py are Cockpit's
shared verifier (the draft for 910-software-solutions/.github, security amendments A1 to A3 of Cockpit's attestation
contract), vendored unchanged; scripts/sdlc/VENDORED.md names their source and digests. It decides every rule: only
the keys pinned in .github/sdlc-signers.json count (a keyid written twice or a malformed entry refuses the list,
revoked keys are refused), Cockpit's signer list only cross-checks, the signer matches checks_run_in by scope (item
or batch, the retired local refused), the batch fields, and every check of sdlc.yaml covered.

This file adds one thing, the transport (security review sec-109, L1): every request goes through fetch() below,
which sends its headers with add_unredirected_header, refuses any redirect (a 3xx is an error, so the job's OIDC
token never reaches another host), refuses an address that is not https (plain http only to the loopback address,
for a local stand-in), and reads at most 8 MiB. Each mode fails closed as the shared verifier does: exit 0 on a pass
(or no gap), 1 on anything else, and never a traceback that could echo a token.
"""

import importlib.util
import json
import os
from pathlib import Path
import subprocess
import sys
import urllib.error
import urllib.parse
import urllib.request

FOLDER = Path(__file__).resolve().parent / "sdlc"
LIMIT = 8 * 1024 * 1024
LOOPBACK = ("127.0.0.1", "::1", "localhost")


class Redirected(Exception):
    """A redirect, which no request of the verifier follows."""


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise Redirected(f"refused a {code} redirect from {urllib.parse.urlsplit(req.full_url).hostname}")


OPENER = urllib.request.build_opener(NoRedirect)


def fetch(url, headers=None, timeout=20):
    """The body of a GET (the shared verifier's fetch, with the transport rules above)."""
    parts = urllib.parse.urlsplit(url)
    if parts.scheme != "https" and not (parts.scheme == "http" and parts.hostname in LOOPBACK):
        raise Redirected(f"refused a request to {parts.scheme}://{parts.hostname}: only https")
    request = urllib.request.Request(url)
    for key, value in (headers or {}).items():
        request.add_unredirected_header(key, value)
    with OPENER.open(request, timeout=timeout) as response:
        if not 200 <= response.status < 300:
            raise Redirected(f"HTTP {response.status} from {parts.hostname}")
        body = response.read(LIMIT + 1)
    if len(body) > LIMIT:
        raise Redirected(f"the answer of {parts.hostname} is larger than {LIMIT} bytes")
    return body


def load(name):
    """A vendored module of the shared verifier, with its fetch replaced by the one above."""
    if str(FOLDER) not in sys.path:
        sys.path.insert(0, str(FOLDER))
    module = sys.modules.get(name)
    if module is None:
        spec = importlib.util.spec_from_file_location(name, FOLDER / f"{name}.py")
        module = importlib.util.module_from_spec(spec)
        sys.modules[name] = module
        spec.loader.exec_module(module)
    verifier = sys.modules.get("verify_signed_pass") or module
    verifier.fetch = fetch
    return module


def git(*arguments):
    return subprocess.run(["git", *arguments], check=True, capture_output=True, timeout=60).stdout


def verdict(environ):
    """The signed-pass verdict for the tree of HEAD in the current folder (the nightly's main checkout)."""
    v = load("verify_signed_pass")
    cockpit, repo = environ.get("SDLC_COCKPIT", ""), environ.get("SDLC_REPO", "")
    if not cockpit or not repo:
        raise v.Refused("SDLC_COCKPIT and SDLC_REPO must be set")
    tree = git("rev-parse", "HEAD^{tree}").decode().strip()
    report = {"repo": repo, "tree": tree, "signed_pass": False, "attestation": None, "problems": []}
    try:
        settings_bytes = git("show", "HEAD:sdlc.yaml")
        pinned = v.read_pinned(Path(environ["SDLC_PINNED_SIGNERS_FILE"]).read_text(encoding="utf-8"))
        v.load_pinned(pinned)
        oidc = json.loads(fetch(environ["ACTIONS_ID_TOKEN_REQUEST_URL"] + "&audience=cockpit-sdlc",
                                {"Authorization": "bearer " + environ["ACTIONS_ID_TOKEN_REQUEST_TOKEN"]}))["value"]
        signers = json.loads(fetch(f"{cockpit}/v1/sdlc/signers"))
        query = urllib.parse.urlencode({"repo": repo, "tree": tree, "outcome": "pass"})
        attestations = json.loads(fetch(f"{cockpit}/v1/sdlc/attestations?{query}", {"Authorization": "Bearer " + oidc}))
        ok, lines, statement = v.verified_statement(repo, tree, settings_bytes, pinned, signers, attestations)
    except v.Refused as error:
        ok, lines, statement = False, [str(error)], None
    except (OSError, KeyError, ValueError, subprocess.CalledProcessError, urllib.error.URLError, Redirected) as error:
        ok, lines, statement = False, [f"could not verify ({type(error).__name__})"], None
    report["signed_pass"] = ok
    if ok:
        report["attestation"] = {key: statement.get(key) for key in ("scope", "signer", "agent", "work_items",
                                                                    "finished_at")}
        report["attestation"]["id"] = lines[0]
    else:
        report["problems"] = lines[:10] or ["no attestation passed"]
    return report


def main(argv, environ=None):
    environ = os.environ if environ is None else environ
    if argv[:1] == ["gate"] and len(argv) == 1:
        v = load("verify_signed_pass")
        try:
            return v.main()
        except v.Refused as error:
            print(f"::error::No signed pass: {error}.")
        except Exception as error:  # noqa: BLE001 - fail closed, as the shared verifier does, with no traceback
            print(f"::error::No signed pass: could not verify ({type(error).__name__}).")
        return 1
    if argv[:1] == ["drift"] and len(argv) == 1:
        drift = load("first_parent_drift")
        v = sys.modules["verify_signed_pass"]
        try:
            return drift.main()
        except v.Refused as error:
            print(f"::error::First-parent check failed: {error}.")
        except Exception as error:  # noqa: BLE001
            print(f"::error::First-parent check failed: could not verify ({type(error).__name__}).")
        return 1
    if len(argv) == 3 and argv[0] == "verdict" and argv[1] == "--report":
        try:
            report = verdict(environ)
        except Exception as error:  # noqa: BLE001
            print(f"::error::No verdict: {type(error).__name__}.")
            return 2
        Path(argv[2]).write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
        print(("Signed pass: " + report["attestation"]["id"]) if report["signed_pass"] else
              f"No signed pass of tree {report['tree']}: " + "; ".join(report["problems"]))
        return 0
    print(__doc__.split("\n\n")[0], file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
