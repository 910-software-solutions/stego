"""Publish this repo's sdlc.yaml to Cockpit (contract update #15.1).

PUT {cockpit}/v1/sdlc/repos/{owner}/{name}/settings with the job's GitHub OIDC
token (audience cockpit-sdlc, as the verifier uses), body = sdlc.yaml's bytes
at SDLC_SHA, read from GitHub's API (never a checkout). Runs on every push to
main and daily, both from the repo's .github/workflows/sdlc-pass.yml: Cockpit
takes settings only from that workflow on main (the token's job_workflow_ref).

It never fails the job: no sdlc.yaml at that commit is a notice; Cockpit
unreachable or refusing is a ::warning::. Exit 0 always, except bad input.
"""
import hashlib
import json
import os
import re
import sys
import urllib.error
import urllib.parse
import urllib.request

AUDIENCE = "cockpit-sdlc"


MAX_BODY = 8 << 20  # 8 MiB
TEST_HTTP = "SDLC_TEST_ALLOW_HTTP"  # tests only: refused when GITHUB_ACTIONS=true
# The one tracker these scripts trust, by sha256 of its exact base URL (no trailing slash). The URL comes from
# the Actions variable SDLC_COCKPIT, so no file names the host, but a gated repo can set a repo-level variable:
# any other value exits 2 before a token is minted or a request made (review dotgithub-4 S1). Same digest in
# verify_signed_pass.py and publish_settings.py; to move the tracker, change both, run build.py, move the ruleset.
COCKPIT_SHA256 = "ca7dcc46606ea4a03a1a117490c6b7ccbb1774ca7ae8f90c1a509d442d0186b4"


class Refused(ValueError):
    """A URL or answer this script won't use (a warning, like any failure here)."""


class NoRedirect(urllib.request.HTTPRedirectHandler):
    """Every 3xx is an error: a token sent to one URL never follows a redirect."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise urllib.error.HTTPError(req.full_url, code, f"redirect refused (HTTP {code})", headers, fp)


OPENER = urllib.request.build_opener(NoRedirect)


def check_url(url):
    """https only. Plain http only for the tests' stub server: SDLC_TEST_ALLOW_HTTP=1,
    and never in Actions (GITHUB_ACTIONS=true)."""
    scheme = urllib.parse.urlsplit(url).scheme.lower()
    if scheme == "https":
        return
    if scheme == "http" and os.environ.get(TEST_HTTP) == "1":
        if os.environ.get("GITHUB_ACTIONS") == "true":
            raise Refused(f"{TEST_HTTP} is for tests only and is refused in GitHub Actions")
        return
    raise Refused(f"only https URLs are used, not {scheme or 'a URL without a scheme'}")


def request(url, headers=None, data=None, method=None, timeout=20):
    """https only, no redirects, auth headers unredirected, body at most MAX_BODY."""
    check_url(url)
    req = urllib.request.Request(url, data=data, method=method)
    for k, val in (headers or {}).items():
        req.add_unredirected_header(k, val)
    with OPENER.open(req, timeout=timeout) as r:
        body = r.read(MAX_BODY + 1)
        if len(body) > MAX_BODY:
            raise Refused(f"the answer from {urllib.parse.urlsplit(url).netloc} is over {MAX_BODY >> 20} MiB")
        return r.status, body


def settings_url(cockpit, repo):
    owner, name = repo.split("/", 1)
    return f"{cockpit}/v1/sdlc/repos/{owner}/{name}/settings"


def cockpit_url():
    """SDLC_COCKPIT is required: no default, so this file names no host. It must be the pinned tracker."""
    url = os.environ.get("SDLC_COCKPIT", "")
    if not url:
        print("::error::SDLC_COCKPIT is not set")
        sys.exit(2)
    if hashlib.sha256(url.encode()).hexdigest() != COCKPIT_SHA256:
        print("::error::SDLC_COCKPIT is not the pinned tracker (its sha256 is not COCKPIT_SHA256)")
        sys.exit(2)
    return url


def main(fetch=request):
    cockpit = cockpit_url()
    repo, sha = os.environ.get("SDLC_REPO", ""), os.environ.get("SDLC_SHA", "")
    if not re.fullmatch(r"[0-9a-f]{40}", sha) or not re.fullmatch(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+", repo):
        print("::error::publish_settings: the event names no commit sha or repository")
        return 1
    api = os.environ.get("GITHUB_API_URL", "https://api.github.com")
    gh = {"Authorization": "Bearer " + os.environ["GITHUB_TOKEN"], "X-GitHub-Api-Version": "2022-11-28",
          "Accept": "application/vnd.github.raw+json"}
    try:
        _, body = fetch(f"{api}/repos/{repo}/contents/sdlc.yaml?ref={sha}", gh)
    except urllib.error.HTTPError as e:
        if e.code == 404:
            print(f"No sdlc.yaml at {sha}: nothing to publish.")
            return 0
        print(f"::warning::Could not read sdlc.yaml at {sha} from GitHub (HTTP {e.code}); Cockpit keeps its last copy.")
        return 0
    except (urllib.error.URLError, OSError, Refused) as e:
        print(f"::warning::Could not read sdlc.yaml at {sha} from GitHub ({e}); Cockpit keeps its last copy.")
        return 0
    try:
        _, tok = fetch(os.environ["ACTIONS_ID_TOKEN_REQUEST_URL"] + "&audience=" + AUDIENCE,
                       {"Authorization": "bearer " + os.environ["ACTIONS_ID_TOKEN_REQUEST_TOKEN"]})
        oidc = json.loads(tok)["value"]
        status, _ = fetch(settings_url(cockpit, repo),
                          {"Authorization": "Bearer " + oidc, "Content-Type": "application/yaml"},
                          data=body, method="PUT")
    except urllib.error.HTTPError as e:
        print(f"::warning::Cockpit refused sdlc.yaml at {sha} (HTTP {e.code}); it keeps its last copy.")
        return 0
    except (urllib.error.URLError, OSError, KeyError, ValueError) as e:
        print(f"::warning::Cockpit unreachable; sdlc.yaml at {sha} not published ({type(e).__name__}).")
        return 0
    print(f"Published sdlc.yaml at {sha} to Cockpit (HTTP {status}).")
    return 0


if __name__ == "__main__":
    sys.exit(main())
