#!/usr/bin/env python3
"""Check that a tree has a signed local pass of the work item lifecycle (ST-ASR-UC02-R10).

Usage:
  sdlc-signed-pass.py fetch --cockpit <url> --repo <owner/name> --tree <tree> --signers <file> --attestations <file>
  sdlc-signed-pass.py verify --repo <owner/name> --tree <tree> --settings <sdlc.yaml> --signers <file>
                             --attestations <file> [--report <file>]

The work item lifecycle (Cockpit page "Software Development Work Item Lifecycle", version 98) moves every check of a
change but end-to-end out of CI: the checks run once, on the exact tree, and their result is signed. CI's one
required check asks that the tree it builds has such a signed pass (decision 9). Cockpit's attestation contract
(draft 1, 4 Dec 2026) fixes the format: a DSSE v1 envelope of the statement sdlc.attestation/1, signed with ed25519
by one machine key per signer (decision 6), and kept in Cockpit.

fetch reads the public keys from <cockpit>/v1/sdlc/signers with no credential, and the attestations of the tree from
<cockpit>/v1/sdlc/attestations?repo=<repo>&tree=<tree> with the job's GitHub OIDC token for the audience
cockpit-sdlc (the job needs the permission id-token: write; no secret is used). It writes both answers as they came.
The token is sent only to Cockpit and never printed. The Cockpit address is https, or http on the loopback address
for a local stand-in.

verify trusts nothing that Cockpit says about an attestation: it reads every fact from the signed statement and
checks the signature offline, with the public keys of the signers file. A signer counts only when its name is one of
the two pinned here (gateway and conveyor-batch), its key id is openbao:transit/sdlc-<signer>:v<n>, its algorithm is
ed25519 and its key is an ed25519 public key; any other entry of the signers file is ignored and named. An
attestation is a signed pass of the tree when:

- its envelope has the payload type of the statement and a signature, under a key id of a counted signer, that
  openssl verifies over the DSSE pre-authentication encoding of the payload's exact bytes; a signature under any other
  key id is not counted;
- the statement was signed while the key was valid (valid_from <= finished_at, and finished_at < valid_to when the
  key has one);
- the statement is sdlc.attestation/1 for this repository and this tree, its signer is the key's signer, and that
  signer is the one that may sign the scope: conveyor-batch for a batch (Check batch locally runs in Conveyor's Job,
  decision 5), and for a local pass the signer of the settings' checks_run_in (cluster: conveyor-batch, workspace:
  gateway; decision 13); a local pass names one work item and no batch;
- its outcome is pass, its settings_digest is sha256:<sha256 of the settings file's bytes>, every check of the
  settings file has a result pass in it and no check failed, it names the agent that ran it, and every work item it
  names is a full work item id.

verify prints the pass it found and exits 0, or prints one line per attestation saying why it is no pass and exits
1; a tree with no attestation exits 1 too. It exits 2 when it was called wrongly or cannot read its files. With
--report it also writes the verdict as JSON for the nightly full run. It runs no code of the repository.
"""

import argparse
import base64
import binascii
import datetime
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import urllib.error
import urllib.parse
import urllib.request

import yaml

PAYLOAD_TYPE = "application/vnd.910.sdlc.attestation+json"
SCHEMA = "sdlc.attestation/1"
AUDIENCE = "cockpit-sdlc"
SIGNERS = ("gateway", "conveyor-batch")
SIGNER_OF = {"cluster": "conveyor-batch", "workspace": "gateway"}
BATCH_SIGNER = "conveyor-batch"
# The DER prefix of an ed25519 SubjectPublicKeyInfo (RFC 8410): the key is the 32 bytes after it.
ED25519_PREFIX = bytes.fromhex("302a300506032b6570032100")
TREE = re.compile(r"[0-9a-f]{40}")
WORK_ITEM = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")
REPO = re.compile(r"[A-Za-z0-9][A-Za-z0-9-]*/[A-Za-z0-9._-]+")
LIMIT = 8 * 1024 * 1024


class Unusable(Exception):
    """A call or an input that the check cannot use, with the reason."""


# fetch


def address(cockpit, path, query=None):
    parts = urllib.parse.urlsplit(cockpit)
    loopback = parts.scheme == "http" and parts.hostname in ("127.0.0.1", "::1", "localhost")
    if parts.scheme != "https" and not loopback or not parts.hostname or parts.query or parts.fragment:
        raise Unusable(f"{cockpit} is not an https address of Cockpit")
    url = cockpit.rstrip("/") + path
    return url + ("?" + urllib.parse.urlencode(query) if query else "")


def get(url, token=None, what="answer"):
    request = urllib.request.Request(url, headers={"Accept": "application/json"})
    if token:
        request.add_header("Authorization", f"Bearer {token}")
    try:
        with urllib.request.urlopen(request, timeout=30) as response:
            body = response.read(LIMIT + 1)
    except urllib.error.HTTPError as error:
        raise Unusable(f"{what}: HTTP {error.code} from {url.split('?')[0]}") from None
    except (urllib.error.URLError, OSError) as error:
        raise Unusable(f"{what}: {url.split('?')[0]} cannot be read: {error}") from None
    if len(body) > LIMIT:
        raise Unusable(f"{what}: the answer of {url.split('?')[0]} is larger than {LIMIT} bytes")
    try:
        return body, json.loads(body)
    except ValueError:
        raise Unusable(f"{what}: the answer of {url.split('?')[0]} is not JSON") from None


def oidc_token(environ):
    """The job's GitHub OIDC token for Cockpit's audience."""
    url, bearer = environ.get("ACTIONS_ID_TOKEN_REQUEST_URL"), environ.get("ACTIONS_ID_TOKEN_REQUEST_TOKEN")
    if not url or not bearer:
        raise Unusable("no GitHub OIDC token: the job needs the permission id-token: write")
    parts = urllib.parse.urlsplit(url)
    query = urllib.parse.parse_qsl(parts.query, keep_blank_values=True)
    query = [(key, value) for key, value in query if key != "audience"] + [("audience", AUDIENCE)]
    _, answer = get(urllib.parse.urlunsplit(parts._replace(query=urllib.parse.urlencode(query))), bearer,
                    "GitHub OIDC token")
    token = answer.get("value") if isinstance(answer, dict) else None
    if not isinstance(token, str) or not token:
        raise Unusable("GitHub OIDC token: the answer has no value")
    return token


def fetch(cockpit, repo, tree, signers_file, attestations_file, environ):
    if not REPO.fullmatch(repo) or not TREE.fullmatch(tree):
        raise Unusable(f"{repo} {tree} is not a repository and a tree")
    body, _ = get(address(cockpit, "/v1/sdlc/signers"), what="signers")
    token = oidc_token(environ)
    attestations, answer = get(address(cockpit, "/v1/sdlc/attestations", {"repo": repo, "tree": tree}), token,
                               "attestations")
    if not isinstance(answer, dict) or not isinstance(answer.get("attestations"), list):
        raise Unusable("attestations: the answer has no list of attestations")
    Path(signers_file).write_bytes(body)
    Path(attestations_file).write_bytes(attestations)
    print(f"Fetched {len(answer['attestations'])} attestation(s) of tree {tree}")


# verify


def read_json(path, what):
    try:
        return json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, ValueError) as error:
        raise Unusable(f"{what} {path} cannot be read: {error}") from None


def settings_of(path):
    """The settings' digest, the ids of their checks and their checks_run_in."""
    try:
        data = Path(path).read_bytes()
        settings = yaml.safe_load(data)
    except (OSError, yaml.YAMLError) as error:
        raise Unusable(f"settings {path} cannot be read: {error}") from None
    checks = settings.get("checks") if isinstance(settings, dict) else None
    if not isinstance(checks, list) or not checks or not all(isinstance(c, dict) and c.get("id") for c in checks):
        raise Unusable(f"settings {path} have no checks with ids")
    if settings.get("checks_run_in") not in SIGNER_OF:
        raise Unusable(f"settings {path} have no checks_run_in of {', '.join(SIGNER_OF)}")
    return "sha256:" + hashlib.sha256(data).hexdigest(), [str(c["id"]) for c in checks], settings["checks_run_in"]


def when(text):
    if not isinstance(text, str):
        return None
    try:
        moment = datetime.datetime.fromisoformat(text.replace("Z", "+00:00"))
    except ValueError:
        return None
    return moment if moment.tzinfo else None


def keys_of(document):
    """The counted keys by key id, and one line for each entry of the signers file that does not count."""
    keys, ignored = {}, []
    entries = document.get("signers") if isinstance(document, dict) else None
    if not isinstance(entries, list):
        raise Unusable("the signers file has no list of signers")
    for entry in entries:
        if not isinstance(entry, dict):
            ignored.append("a signers entry that is not an object")
            continue
        signer, keyid = entry.get("signer"), entry.get("keyid")
        if signer not in SIGNERS:
            ignored.append(f"key {keyid} of unknown signer {signer}")
            continue
        if not isinstance(keyid, str) or not re.fullmatch(rf"openbao:transit/sdlc-{signer}:v[1-9][0-9]*", keyid):
            ignored.append(f"key {keyid} is not a key id of signer {signer}")
            continue
        raw = ed25519_key(entry.get("public_key_pem"))
        if entry.get("alg") != "ed25519" or raw is None:
            ignored.append(f"key {keyid} is not an ed25519 key")
            continue
        start, end = when(entry.get("valid_from")), entry.get("valid_to")
        if start is None or end is not None and when(end) is None:
            ignored.append(f"key {keyid} has no valid_from or a valid_to that is no time")
            continue
        if keyid in keys:
            ignored.append(f"key {keyid} is listed twice; both are ignored")
            keys[keyid] = None
            continue
        keys[keyid] = {"signer": signer, "der": ED25519_PREFIX + raw, "from": start, "to": when(end)}
    return {k: v for k, v in keys.items() if v is not None}, ignored


def ed25519_key(pem):
    if not isinstance(pem, str):
        return None
    match = re.fullmatch(r"\s*-----BEGIN PUBLIC KEY-----\s+([A-Za-z0-9+/=\s]+?)\s*-----END PUBLIC KEY-----\s*", pem)
    if not match:
        return None
    try:
        der = base64.b64decode("".join(match.group(1).split()), validate=True)
    except binascii.Error:
        return None
    if len(der) != 44 or not der.startswith(ED25519_PREFIX):
        return None
    return der[len(ED25519_PREFIX):]


def pae(payload_type, payload):
    kind = payload_type.encode()
    return b"DSSEv1 %d %s %d %s" % (len(kind), kind, len(payload), payload)


def signature_holds(der, message, signature, folder):
    key = Path(folder, "key.pem")
    key.write_text("-----BEGIN PUBLIC KEY-----\n" + base64.b64encode(der).decode() + "\n-----END PUBLIC KEY-----\n")
    Path(folder, "message").write_bytes(message)
    Path(folder, "signature").write_bytes(signature)
    try:
        result = subprocess.run(["openssl", "pkeyutl", "-verify", "-pubin", "-inkey", str(key), "-rawin", "-in",
                                 str(Path(folder, "message")), "-sigfile", str(Path(folder, "signature"))],
                                capture_output=True, timeout=30)
    except (OSError, subprocess.TimeoutExpired) as error:
        raise Unusable(f"openssl cannot verify a signature: {error}") from None
    return result.returncode == 0


def decode(text):
    if not isinstance(text, str):
        return None
    try:
        return base64.b64decode(text, validate=True)
    except binascii.Error:
        return None


def signed_by(envelope, keys, folder):
    """The statement's bytes and the key that verifiably signed them, or a reason why there is none."""
    if not isinstance(envelope, dict) or envelope.get("payloadType") != PAYLOAD_TYPE:
        return None, None, f"its envelope is not of type {PAYLOAD_TYPE}"
    payload = decode(envelope.get("payload"))
    signatures = envelope.get("signatures")
    if payload is None or not isinstance(signatures, list) or not signatures:
        return None, None, "its envelope has no payload or no signature"
    reasons = []
    for entry in signatures:
        keyid = entry.get("keyid") if isinstance(entry, dict) else None
        key = keys.get(keyid) if isinstance(keyid, str) else None
        if key is None:
            reasons.append(f"key {keyid} is not a key of a pinned signer")
            continue
        signature = decode(entry.get("sig"))
        if signature is None or len(signature) != 64 or not signature_holds(
                key["der"], pae(PAYLOAD_TYPE, payload), signature, folder):
            reasons.append(f"the signature of key {keyid} does not verify")
            continue
        return payload, dict(key, keyid=keyid), None
    return None, None, "; ".join(reasons)


def statement_fault(statement, key, repo, tree, digest, check_ids, run_in):
    """Why a verified statement is no signed pass of the tree, or None when it is one."""
    if not isinstance(statement, dict):
        return "its statement is not an object"
    if statement.get("schema") != SCHEMA:
        return f"its statement is not {SCHEMA}"
    if statement.get("repo") != repo:
        return f"it is for repository {statement.get('repo')}, not {repo}"
    if statement.get("tree") != tree:
        return f"it is for tree {statement.get('tree')}, not {tree}"
    if statement.get("signer") != key["signer"]:
        return f"its statement names signer {statement.get('signer')}, but key {key['keyid']} signed it"
    finished = when(statement.get("finished_at"))
    if finished is None or finished < key["from"] or key["to"] is not None and finished >= key["to"]:
        return f"it finished at {statement.get('finished_at')}, outside the validity of key {key['keyid']}"
    scope, items = statement.get("scope"), statement.get("work_items")
    if scope == "batch":
        if key["signer"] != BATCH_SIGNER:
            return f"a batch pass is signed by {BATCH_SIGNER}, not {key['signer']}"
    elif scope == "local":
        if key["signer"] != SIGNER_OF[run_in]:
            return f"a local pass of checks run in the {run_in} is signed by {SIGNER_OF[run_in]}, not {key['signer']}"
        if statement.get("batch") is not None or not isinstance(items, list) or len(items) != 1:
            return "a local pass names one work item and no batch"
    else:
        return f"its scope {scope} is not batch or local"
    if not isinstance(items, list) or not items or not all(isinstance(i, str) and WORK_ITEM.fullmatch(i)
                                                            for i in items):
        return "it does not name its work items by their full ids"
    if not isinstance(statement.get("agent"), str) or not statement["agent"].strip():
        return "it names no agent"
    if statement.get("outcome") != "pass":
        failed = [c.get("id") for c in statement.get("checks") or [] if isinstance(c, dict)
                  and c.get("result") != "pass"]
        return f"its outcome is {statement.get('outcome')}" + (f" (failed: {', '.join(map(str, failed))})"
                                                                 if failed else "")
    if statement.get("settings_digest") != digest:
        return f"it was made under settings {statement.get('settings_digest')}, not this tree's {digest}"
    checks = statement.get("checks")
    if not isinstance(checks, list) or not all(isinstance(c, dict) for c in checks):
        return "it lists no checks"
    failed = [str(c.get("id")) for c in checks if c.get("result") != "pass"]
    if failed:
        return f"checks {', '.join(failed)} did not pass"
    missing = [i for i in check_ids if i not in {c.get("id") for c in checks}]
    if missing:
        return f"checks {', '.join(missing)} of the settings have no result"
    return None


def verify(repo, tree, settings, signers_file, attestations_file):
    """The verdict: the signed pass found, or none with every reason."""
    if not REPO.fullmatch(repo) or not TREE.fullmatch(tree):
        raise Unusable(f"{repo} {tree} is not a repository and a tree")
    digest, check_ids, run_in = settings_of(settings)
    keys, ignored = keys_of(read_json(signers_file, "signers"))
    answer = read_json(attestations_file, "attestations")
    listed = answer.get("attestations") if isinstance(answer, dict) else None
    if not isinstance(listed, list):
        raise Unusable(f"attestations {attestations_file} have no list of attestations")
    verdict = {"repo": repo, "tree": tree, "settings_digest": digest, "signed_pass": False, "attestation": None,
               "problems": [], "ignored_keys": ignored}
    if not listed:
        verdict["problems"].append(f"no attestation of tree {tree}")
    with tempfile.TemporaryDirectory(prefix="sdlc-verify-") as folder:
        for number, item in enumerate(listed, 1):
            name = item.get("id") if isinstance(item, dict) and isinstance(item.get("id"), str) else f"#{number}"
            payload, key, reason = signed_by(item.get("envelope") if isinstance(item, dict) else None, keys, folder)
            if reason is None:
                try:
                    statement = json.loads(payload)
                except ValueError:
                    statement = None
                reason = statement_fault(statement, key, repo, tree, digest, check_ids, run_in)
            if reason is not None:
                verdict["problems"].append(f"attestation {name} is no signed pass: {reason}")
                continue
            verdict.update(signed_pass=True, problems=[], attestation={
                "id": name, "signer": key["signer"], "keyid": key["keyid"], "scope": statement["scope"],
                "agent": statement["agent"], "work_items": statement["work_items"],
                "finished_at": statement["finished_at"]})
            break
    return verdict


def main(argv, environ=None):
    environ = os.environ if environ is None else environ
    parser = argparse.ArgumentParser(description="Check that a tree has a signed local pass.")
    commands = parser.add_subparsers(dest="command", required=True)
    fetching = commands.add_parser("fetch", help="fetch the signers and the attestations of a tree from Cockpit")
    fetching.add_argument("--cockpit", required=True)
    verifying = commands.add_parser("verify", help="verify the attestations of a tree offline")
    verifying.add_argument("--settings", required=True)
    verifying.add_argument("--report")
    for command in (fetching, verifying):
        command.add_argument("--repo", required=True)
        command.add_argument("--tree", required=True)
        command.add_argument("--signers", required=True)
        command.add_argument("--attestations", required=True)
    arguments = parser.parse_args(argv)
    try:
        if arguments.command == "fetch":
            fetch(arguments.cockpit, arguments.repo, arguments.tree, arguments.signers, arguments.attestations,
                  environ)
            return 0
        verdict = verify(arguments.repo, arguments.tree, arguments.settings, arguments.signers,
                         arguments.attestations)
        if arguments.report:
            Path(arguments.report).write_text(json.dumps(verdict, indent=2) + "\n", encoding="utf-8")
    except Unusable as error:
        print(f"::error::{error}", file=sys.stderr)
        return 2
    for line in verdict["ignored_keys"]:
        print(f"Ignored signer entry: {line}")
    if verdict["signed_pass"]:
        found = verdict["attestation"]
        print(f"Signed pass {found['id']} of tree {arguments.tree}: {found['scope']} signed by {found['signer']}"
              f" ({found['keyid']}) for {found['agent']}, work items {', '.join(found['work_items'])}")
        return 0
    for problem in verdict["problems"]:
        print(problem)
    print(f"::error::No signed pass of tree {arguments.tree}. Run sdlc_check on this exact tree (Check batch"
          " locally for a batch).")
    return 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
