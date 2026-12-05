#!/usr/bin/env python3
"""The signed-pass verifier (sdlc-contracts/attestation.md, amendments A1-A3).

It answers one question: does this commit's tree have a signed item or batch pass?

Rules it keeps:
- A1: it never reads the checked-out directory. The tree id and sdlc.yaml come
  from GitHub's API for the commit sha in the event. The caller runs this file
  from a protected ref (the base branch, or the org's shared workflow), never
  from the commit being gated.
- A2: only the pinned keys are trusted (signers.pinned.json: keyid -> public
  key). An empty pinned list is refused: nothing passes until keys are pinned. Cockpit's /v1/sdlc/signers is a
  cross-check: it can refuse a key (revoked, another public key, not listed)
  and can never add one. A revoked key is refused whatever finished_at says.
- A3, by scope: an item-scope pass (scope item; the retired name local is refused) must
  say the checks_run_in that sdlc.yaml says at that tree, and be signed by
  that place's key (workspace: sdlc-gateway, cluster: sdlc-conveyor-batch).
  A batch-scope pass is always cluster + sdlc-conveyor-batch, whatever
  sdlc.yaml says; that pairing is accepted for batch scope only.
- Batch push (attestation.md, 4:50 AM ET 4 Dec): on a push to conveyor/batch-*,
  only a batch-scope pass counts, and its last listed commit must be the
  pushed sha. A pass for the same tree from another batch or an item is refused.
It fails closed: anything unreadable, missing or unreachable is "no pass".
Standard library and /usr/bin/openssl only, by absolute path. The runners mount
a shared, writable /cache that any PR job can write to, so it exits 2 if a
variable that finds code, config or trust (GUARDED_VARS) names it or resolves
into it, if PATH has an empty or relative entry, or if the temp dir resolves
into it (the workflow checks the same before Python starts).
"""
import base64
import datetime
import hashlib
import json
import os
import re
import subprocess
import sys
import tempfile
import urllib.error
import urllib.parse
import urllib.request

PAYLOAD_TYPE = "application/vnd.910.sdlc.attestation+json"
# Signer ids are exactly attestation.md's table: gateway and conveyor-batch.
# sdlc-gateway and sdlc-conveyor-batch are OpenBao key names, never signer ids;
# a statement (or Cockpit's signer list) using any other spelling is refused.
SCOPES = ("item", "batch")
KEY_FOR = {"workspace": "sdlc-gateway", "cluster": "sdlc-conveyor-batch"}
SIGNER_FOR = {"sdlc-gateway": "gateway", "sdlc-conveyor-batch": "conveyor-batch"}
KEYID = re.compile(r"^openbao:transit/(sdlc-gateway|sdlc-conveyor-batch):v[0-9]+$")
SHA = re.compile(r"^[0-9a-f]{40}$")
BATCH_REF = re.compile(r"^refs/heads/conveyor/batch-[A-Za-z0-9._-]+$")
# Never looked up on PATH: a poisoned PATH could name another openssl that says yes.
OPENSSL = "/usr/bin/openssl"


# >>> env guard: build.py copies this block, byte for byte, into publish_settings.py. Edit it here only.
# The 910-homelab-light runners mount a shared, writable /cache (infra, 4 Dec).
POISONED = "/cache"
# Variables that decide which code, config, trust store or temp dir is used. The
# workflow's shell guard (env_guard.sh) checks the same list; keep them equal (a test does).
GUARDED_VARS = ("PATH", "HOME", "PYTHONPATH", "TMPDIR", "LD_PRELOAD", "LD_LIBRARY_PATH", "BASH_ENV", "ENV",
                "OPENSSL_CONF", "OPENSSL_MODULES", "SSL_CERT_FILE", "SSL_CERT_DIR",
                "GIT_EXEC_PATH", "GIT_CONFIG", "GIT_CONFIG_GLOBAL", "GIT_CONFIG_SYSTEM")
# Every other GIT_CONFIG_* (GIT_CONFIG_PARAMETERS, GIT_CONFIG_COUNT, GIT_CONFIG_KEY_<n>, GIT_CONFIG_VALUE_<n>)
# sets git config from the environment, which can name any program or hook directory: refused whenever it is
# set and not empty. GIT_CONFIG_NOSYSTEM only turns config off, so it is allowed.
GIT_CONFIG_ALLOWED = ("GIT_CONFIG_NOSYSTEM",)
# Lists of paths, and their separators: ld.so takes spaces or colons in LD_PRELOAD, and colons or
# semicolons in LD_LIBRARY_PATH; OpenSSL takes colons in SSL_CERT_DIR.
LIST_SEPS = {"PATH": ":", "PYTHONPATH": ":", "LD_LIBRARY_PATH": ":;", "LD_PRELOAD": ": ", "SSL_CERT_DIR": ":"}


def poisoned(path):
    """True if the path names /cache, or resolves (symlinks followed) into it."""
    return POISONED in path or POISONED in os.path.realpath(path)


def git_config_env(name):
    """True for a GIT_CONFIG_* variable that carries config itself rather than naming a file."""
    return name.startswith("GIT_CONFIG") and name not in GUARDED_VARS and name not in GIT_CONFIG_ALLOWED


def env_problem(name, value):
    """Why the variable's value is refused, or None. An empty value is no paths, except for PATH."""
    if value == "":
        return "is empty" if name == "PATH" else None
    if git_config_env(name):
        return "sets git config from the environment"
    seps = LIST_SEPS.get(name)
    for entry in (re.split("[" + re.escape(seps) + "]", value) if seps else [value]):
        if not entry:
            return "has an empty entry (the current directory)"
        if not entry.startswith("/"):
            return f"has a relative path ({entry})"
        if poisoned(entry):
            return f"contains or resolves into {POISONED}, a shared writable runner mount"
    return None


def env_guard():
    """Exit 2 if a guarded variable or the temp dir leads into the shared /cache mount, or if a
    GIT_CONFIG_* variable sets git config. Every script's main() calls it first."""
    names = list(GUARDED_VARS) + sorted(k for k in os.environ if git_config_env(k))
    bad = [f"{k} {p}" for k in names if k in os.environ for p in [env_problem(k, os.environ[k])] if p]
    if not bad and poisoned(tempfile.gettempdir()):
        bad = [f"the temp dir {tempfile.gettempdir()} resolves into {POISONED}, a shared writable runner mount"]
    if bad:
        print(f"::error::{'; '.join(bad)}; refusing to run")
        sys.exit(2)
# <<< env guard


def batch_fields_ok(st):
    """Batch fields (attestation.md, 4:20 AM ET 4 Dec): a batch-scope statement signs `base` (the main
    commit the batch was built on) and `commits` (the commits main fast-forwards to, oldest first)."""
    if st.get("scope") != "batch":
        return True
    commits = st.get("commits")
    return (isinstance(st.get("base"), str) and bool(SHA.match(st["base"])) and isinstance(commits, list)
            and bool(commits) and all(isinstance(c, str) and SHA.match(c) for c in commits)
            and len(set(commits)) == len(commits) and st["base"] not in commits)


class Refused(Exception):
    """The inputs can't be judged; the answer is no pass."""


def ts(value):
    return datetime.datetime.fromisoformat(value.replace("Z", "+00:00"))


def pae(payload_type, body):
    return b"DSSEv1 %d %s %d %s" % (len(payload_type), payload_type.encode(), len(body), body)


def pem_key(pem):
    """The key's DER bytes, so two PEMs compare whatever their line breaks."""
    return base64.b64decode("".join(l for l in pem.strip().splitlines() if not l.startswith("-----")))


def signature_ok(pem, message, sig):
    with tempfile.TemporaryDirectory() as d:
        if poisoned(d):  # the key, message and signature openssl reads must not be swappable
            raise Refused(f"the temp dir {d} resolves into {POISONED}")
        for name, data in (("k.pem", pem.encode()), ("m", message), ("s", sig)):
            with open(os.path.join(d, name), "wb") as f:
                f.write(data)
        return subprocess.run(
            [OPENSSL, "pkeyutl", "-verify", "-pubin", "-inkey", f"{d}/k.pem", "-rawin", "-in", f"{d}/m",
             "-sigfile", f"{d}/s"], capture_output=True).returncode == 0


EMPTY_PINS = ("no signer keys are pinned yet: signers.pinned.json is empty, because the OpenBao transit keys "
              "sdlc-gateway and sdlc-conveyor-batch do not exist yet. Until their public keys are pinned, no signed "
              "pass can be verified")
ED25519_SPKI = bytes.fromhex("302a300506032b6570032100")


def read_pinned(text):
    """The pinned file's JSON. A keyid written twice is refused, not silently replaced."""
    def pairs(items):
        d = dict(items)
        if len(d) != len(items):
            raise Refused("the pinned key list names a key twice")
        return d
    try:
        return json.loads(text, object_pairs_hook=pairs)
    except ValueError:
        raise Refused("the pinned key list is not JSON")


def load_pinned(doc):
    """keyid -> entry, from {"keys": {keyid: PEM | {public_key_pem, valid_from, valid_to, revoked}}}.

    An empty list is refused with its own message: nothing can pass until keys are pinned.
    """
    entries = doc.get("keys") if isinstance(doc, dict) else None
    if not isinstance(entries, dict):
        raise Refused("the pinned key list is unreadable")
    if not entries:
        raise Refused(EMPTY_PINS)
    keys = {}
    for keyid, k in entries.items():
        if isinstance(k, str):
            k = {"public_key_pem": k}
        m = KEYID.match(keyid)
        if not m or not isinstance(k, dict) or not isinstance(k.get("public_key_pem"), str):
            raise Refused(f"pinned key {keyid!r} is malformed")
        try:
            der = pem_key(k["public_key_pem"])
        except ValueError:
            der = b""
        if len(der) != 44 or not der.startswith(ED25519_SPKI):
            raise Refused(f"pinned key {keyid} is not an ed25519 public key")
        if not isinstance(k.get("revoked", False), bool):
            raise Refused(f"pinned key {keyid}: revoked must be true or false")
        if set(k) - {"public_key_pem", "valid_from", "valid_to", "revoked"}:
            raise Refused(f"pinned key {keyid} has an unknown field")
        try:
            for field in ("valid_from", "valid_to"):
                if k.get(field) is not None:
                    ts(k[field])
        except (ValueError, AttributeError, TypeError):
            raise Refused(f"pinned key {keyid} has an unreadable validity window")
        keys[keyid] = {"public_key_pem": k["public_key_pem"], "valid_from": k.get("valid_from"),
                       "valid_to": k.get("valid_to"), "revoked": k.get("revoked", False) is True, "key": m.group(1)}
    return keys


def settings(text):
    """checks_run_in and {check id: optional} from sdlc.yaml's bytes.

    A reader for the plain block style the schema's examples use, not a YAML
    parser: anything it can't read is refused. Ids under e2e are not checks.
    """
    runs_in, checks, in_checks, current = None, {}, False, None
    for raw in text.splitlines():
        line = raw.split(" #")[0].rstrip()
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        if not line[0].isspace() and not line.startswith("-"):
            in_checks = False
            m = re.match(r"^checks_run_in:\s*['\"]?([a-z]+)['\"]?$", line)
            if m:
                if runs_in:
                    raise Refused("sdlc.yaml names checks_run_in twice")
                runs_in = m.group(1)
            elif re.match(r"^checks:", line):
                if line != "checks:" or checks:
                    raise Refused("sdlc.yaml's checks must be one plain block list")
                in_checks = True
            continue
        if not in_checks:
            continue
        m = re.match(r"^(\s*)-\s+(.*)$", line)
        indent = len(m.group(1)) if m else None
        if m and (current is None or indent == current["indent"]):
            current = {"indent": indent, "id": None}
            line = " " * (indent + 2) + m.group(2)
        if current is None:
            raise Refused("sdlc.yaml's checks must be one plain block list")
        if len(line) - len(line.lstrip()) != current["indent"] + 2:
            continue  # nested under a check's own key (env, a block scalar)
        m = re.match(r"^\s+id:\s*['\"]?([a-z0-9-]+)['\"]?$", line)
        if m:
            if current["id"] or m.group(1) in checks:
                raise Refused("sdlc.yaml repeats a check id")
            current["id"] = m.group(1)
            checks[current["id"]] = False
        m = re.match(r"^\s+optional:\s*(\S+)$", line)
        if m:
            if not current["id"] or m.group(1) not in ("true", "false"):
                raise Refused("sdlc.yaml: optional must follow its check's id and be true or false")
            checks[current["id"]] = m.group(1) == "true"
    if runs_in not in KEY_FOR:
        raise Refused("sdlc.yaml has no checks_run_in of workspace or cluster")
    if not checks:
        raise Refused("sdlc.yaml lists no checks")
    return runs_in, checks


def decide(repo, tree, settings_bytes, pinned_doc, cockpit_signers, attestations, pushed=None):
    """(passed, lines). Only the envelopes are trusted, never Cockpit's summary fields.
    pushed: the sha of a push to conveyor/batch-* (batch push check), else None."""
    ok, lines, _ = verified_statement(repo, tree, settings_bytes, pinned_doc, cockpit_signers, attestations, pushed)
    return ok, lines


def verified_statement(repo, tree, settings_bytes, pinned_doc, cockpit_signers, attestations, pushed=None):
    """(passed, lines, statement): decide, plus the first statement that passed (or None)."""
    good, why = verified_statements(repo, tree, settings_bytes, pinned_doc, cockpit_signers, attestations, pushed)
    if good:
        return True, [good[0][0]], good[0][1]
    return False, why, None


def verified_statements(repo, tree, settings_bytes, pinned_doc, cockpit_signers, attestations, pushed=None):
    """([(line, statement)] for every statement that passed, [why each other one didn't]).
    pushed: on a push to conveyor/batch-*, the pushed sha; only a batch pass whose last listed commit is that
    sha counts (batch push check). None for a pull request and for the nightly."""
    pinned, why, good = load_pinned(pinned_doc), [], []
    runs_in, checks = settings(settings_bytes.decode("utf-8"))
    digest = "sha256:" + hashlib.sha256(settings_bytes).hexdigest()
    listed = {k.get("keyid"): k for k in cockpit_signers.get("signers", [])}

    def key_refusal(keyid):
        if not isinstance(keyid, str) or not KEYID.match(keyid):
            return "an unknown key id is not pinned"
        k = pinned.get(keyid)
        if not k:
            return f"{keyid} is not a pinned key"
        if k["revoked"]:
            return f"{keyid} is revoked in the pinned list"
        c = listed.get(keyid)
        if not c:
            return f"{keyid} is not in Cockpit's signer list"
        if c.get("revoked") is not False:
            return f"{keyid} is revoked in Cockpit's signer list"
        if c.get("signer") != SIGNER_FOR[k["key"]]:
            return f"Cockpit lists {keyid} for signer {c.get('signer')!r}, not {SIGNER_FOR[k['key']]!r}"
        try:
            same = pem_key(c["public_key_pem"]) == pem_key(k["public_key_pem"])
        except (KeyError, ValueError):
            same = False
        if not same:
            return f"Cockpit lists another public key for {keyid}"
        return None

    for a in attestations.get("attestations", []):
        try:
            env = a["envelope"]
            if env["payloadType"] != PAYLOAD_TYPE:
                why.append("another payload type")
                continue
            body = base64.b64decode(env["payload"], validate=True)
            st = json.loads(body)
            for s in env["signatures"]:
                keyid = s["keyid"]
                refusal = key_refusal(keyid)
                if refusal:
                    why.append(refusal)
                    continue
                k = pinned[keyid]
                if not signature_ok(k["public_key_pem"], pae(PAYLOAD_TYPE, body), base64.b64decode(s["sig"], validate=True)):
                    why.append(f"bad signature for {keyid}")
                    continue
                at = ts(st["finished_at"])
                if (k["valid_from"] and at < ts(k["valid_from"])) or (k["valid_to"] and at > ts(k["valid_to"])):
                    why.append(f"{keyid} was not current at {st['finished_at']}")
                    continue
                # A3 by scope (contract update #12): a batch is always checked in Conveyor's Job, so a
                # batch-scope pass is cluster + sdlc-conveyor-batch whatever sdlc.yaml says; an item-scope
                # pass follows sdlc.yaml's checks_run_in at the verified tree.
                place = "cluster" if st["scope"] == "batch" else runs_in
                passed = {c["id"] for c in st["checks"] if c["result"] == "pass"}
                skipped = {c["id"] for c in st.get("skipped", [])}
                missing = sorted(i for i, optional in checks.items()
                                 if i not in passed and not (optional and i in skipped))
                facts = [
                    (st["schema"] == "sdlc.attestation/1", "another schema"),
                    (st["repo"] == repo, "another repo"),
                    (st["tree"] == tree, "another tree"),
                    (st["outcome"] == "pass", "not a pass"),
                    (st["scope"] in SCOPES, "another scope"),
                    (st["signer"] == SIGNER_FOR[k["key"]], "signer and key differ"),
                    (st.get("checks_run_in") == place,
                     f"statement says checks ran in {st.get('checks_run_in')!r}; a {st['scope']}-scope pass "
                     f"for this repo needs {place!r}"),
                    (k["key"] == KEY_FOR[place], f"{keyid} does not sign {st['scope']}-scope checks run in the {place}"),
                    (st["settings_digest"] == digest, "made under other sdlc.yaml settings"),
                    (not missing, "missing checks: " + ", ".join(missing)),
                    (not (passed & skipped), "a check is both passed and skipped"),
                    (isinstance(st.get("agent"), str) and bool(st["agent"]), "names no agent"),
                    (isinstance(st.get("work_items"), list) and bool(st["work_items"]), "names no work item"),
                    (batch_fields_ok(st), "a batch-scope pass needs base and commits (commit shas, oldest first)"),
                ]
                if pushed is not None:
                    commits = st.get("commits")
                    facts.append((st["scope"] == "batch" and isinstance(commits, list) and bool(commits)
                                  and commits[-1] == pushed,
                                  f"a push to a batch branch needs a batch pass whose last listed commit is {pushed}"))
                bad = [msg for ok, msg in facts if not ok]
                if bad:
                    why.append("; ".join(bad))
                    continue
                good.append((f"Signed pass: {keyid} for {st['agent']}, work items "
                             f"{', '.join(map(str, st['work_items']))}, tree {tree}", st))
                break  # one good signature is enough for this envelope
        except (KeyError, TypeError, ValueError, AttributeError) as e:
            why.append(f"unreadable attestation ({type(e).__name__})")
    return good, why


MAX_BODY = 8 << 20  # 8 MiB: no answer this reads is near it
TEST_HTTP = "SDLC_TEST_ALLOW_HTTP"  # tests only: refused when GITHUB_ACTIONS=true
# The one tracker these scripts trust, by sha256 of its exact base URL (no trailing slash). The URL comes from
# the Actions variable SDLC_COCKPIT, so no file names the host, but a gated repo can set a repo-level variable:
# any other value exits 2 before a token is minted or a request made (review dotgithub-4 S1). Same digest in
# verify_signed_pass.py and publish_settings.py; to move the tracker, change both, run build.py, move the ruleset.
COCKPIT_SHA256 = "ca7dcc46606ea4a03a1a117490c6b7ccbb1774ca7ae8f90c1a509d442d0186b4"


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
    raise Refused(f"only https URLs are fetched, not {scheme or 'a URL without a scheme'}")


def fetch(url, headers=None, timeout=20):
    """GET url: https only, no redirects, auth headers unredirected, body at most MAX_BODY."""
    check_url(url)
    req = urllib.request.Request(url)
    for k, val in (headers or {}).items():
        req.add_unredirected_header(k, val)
    with OPENER.open(req, timeout=timeout) as r:
        body = r.read(MAX_BODY + 1)
    if len(body) > MAX_BODY:
        raise Refused(f"the answer from {urllib.parse.urlsplit(url).netloc} is over {MAX_BODY >> 20} MiB")
    return body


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


def main():
    env_guard()
    cockpit = cockpit_url()
    repo = os.environ["SDLC_REPO"]
    sha = os.environ["SDLC_SHA"]
    if not re.fullmatch(r"[0-9a-f]{40}", sha) or not re.fullmatch(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+", repo):
        raise Refused("the event names no commit sha or repository")
    # Only the pinned file counts: no environment variable can stand in for it.
    with open(os.environ["SDLC_PINNED_SIGNERS_FILE"]) as f:
        pinned_doc = read_pinned(f.read())
    push_ref = os.environ.get("SDLC_PUSH_REF", "")
    if push_ref and not BATCH_REF.match(push_ref):
        raise Refused(f"a push to {push_ref} is not a batch branch (conveyor/batch-*)")
    pushed = sha if push_ref else None
    load_pinned(pinned_doc)  # an empty or malformed list ends here, before any request is made
    api = os.environ.get("GITHUB_API_URL", "https://api.github.com")
    gh = {"Authorization": "Bearer " + os.environ["GITHUB_TOKEN"], "X-GitHub-Api-Version": "2022-11-28"}
    # The tree and the settings come from GitHub for the event's sha, never from a checkout.
    tree = json.loads(fetch(f"{api}/repos/{repo}/git/commits/{sha}", dict(gh, Accept="application/vnd.github+json")))["tree"]["sha"]
    if not re.fullmatch(r"[0-9a-f]{40}", tree):
        raise Refused("GitHub returned no tree id")
    settings_bytes = fetch(f"{api}/repos/{repo}/contents/sdlc.yaml?ref={sha}", dict(gh, Accept="application/vnd.github.raw+json"))
    oidc = json.loads(fetch(os.environ["ACTIONS_ID_TOKEN_REQUEST_URL"] + "&audience=cockpit-sdlc",
                            {"Authorization": "bearer " + os.environ["ACTIONS_ID_TOKEN_REQUEST_TOKEN"]}))["value"]
    signers = json.loads(fetch(f"{cockpit}/v1/sdlc/signers"))
    query = urllib.parse.urlencode({"repo": repo, "tree": tree, "outcome": "pass"})
    atts = json.loads(fetch(f"{cockpit}/v1/sdlc/attestations?{query}", {"Authorization": "Bearer " + oidc}))
    ok, lines = decide(repo, tree, settings_bytes, pinned_doc, signers, atts, pushed)
    # Text from Cockpit or an envelope is unsigned: it must never start a workflow command.
    lines = [re.sub(r"[\r\n]+", " ", str(x)).replace("::", ": :") for x in lines]
    if ok:
        print(lines[0])
        if os.environ.get("GITHUB_STEP_SUMMARY"):
            with open(os.environ["GITHUB_STEP_SUMMARY"], "a") as f:
                f.write(lines[0] + "\n")
        return 0
    for w in lines[:10]:
        print(f"::notice::Not counted: {w}")
    print(f"::error::No valid signed pass for tree {tree}. Run sdlc_check on this exact tree (Check batch locally for a batch).")
    return 1


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Refused as e:
        print(f"::error::No signed pass: {e}.")
    except Exception as e:  # network, JSON, a missing variable: fail closed, without a traceback that could echo a token
        print(f"::error::No signed pass: could not verify ({type(e).__name__}).")
    sys.exit(1)
