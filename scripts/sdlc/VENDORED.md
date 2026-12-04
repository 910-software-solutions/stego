# Vendored: Cockpit's shared signed-pass verifier

Every file in this folder except this one (VENDORED.md) is Cockpit's shared verifier (the draft for `910-software-solutions/.github`, which implements security amendments A1 to A3 of Cockpit's attestation contract). They are copied **unchanged**, byte for byte. Don't edit them here: change them upstream, copy them again, and update the digests below. `scripts/test_sdlc_signed_pass.py` checks the digests (ST-ASR-UC02-R10-T08) and runs the upstream tests on these copies (ST-ASR-UC02-R10-T14).

- **Source:** `910-software-solutions/.github` at `f60ef27082f4667f386f403c21a10d045c3c5657` (its PR #3, the final shared verifier), folder `sdlc/`. The orchestrator fetched it, and every sha256 matches the Cockpit Engineer's list. This version has:
  - the transport hardening from STEGO's review sec-109 (L1): https only, no redirects, headers sent unredirected, and bodies of at most 8 MiB;
  - the runner-cache guard: it exits 2 when `PATH`, `HOME`, `PYTHONPATH`, `TMPDIR`, `LD_PRELOAD`, `LD_LIBRARY_PATH`, `BASH_ENV`, `ENV`, `OPENSSL_CONF`, `OPENSSL_MODULES`, `SSL_CERT_FILE`, `SSL_CERT_DIR` or the temp dir names or resolves into `/cache`, or when `PATH` has an empty or relative entry;
  - openssl run as `/usr/bin/openssl`.
- **Copied:** 2026-12-04. Compared with the previous copy, only `verify_signed_pass.py`, `verify_signed_pass_test.py` and `publish_settings_test.py` changed.
- **Two files are added only because the upstream tests read them beside the tests:**
  - `sdlc-signed-pass.yml`, the shared workflow as generated. Upstream it's `.github/workflows/sdlc-signed-pass.yml`, linked from `sdlc/`.
  - `README.md`.

  STEGO never runs that workflow: it sits outside `.github/workflows`. STEGO's own gate is `.github/workflows/sdlc-signed-pass.yml`.

| File | sha256 |
|---|---|
| `verify_signed_pass.py` | `25d707254caa90c18dc818d7282c675b4c7e24ebc73b57aef0b8a2d6ac518ccb` |
| `verify_signed_pass_test.py` | `2d09dab6612593ada3b4f0cfa9e2f07beeb7cfea1ae5ac43fb447be77ea54de6` |
| `first_parent_drift.py` | `c5c7abdb896c0bf3353d3d721357a511b2a7ce2a6f1a5db43fbf42ebb4e401d6` |
| `first_parent_drift_test.py` | `a5267fbf8cd200e60336da3a84efd90586e8c88d866e183f997649a8ce5a2c4f` |
| `publish_settings.py` | `84a53742b4ec57e32d369e575b92a2ab662be71a3cb84c2c249170bc55e89301` |
| `publish_settings_test.py` | `61a41269ed4e6ec1ade2f9e04964f5f4c9742cd792cc768f5bf3b388bbe8baaa` |
| `signers.pinned.json` | `76ea252cd593201d73e25193be9ed2ef2df24d4ef5273acc5749bf6cce873010` |
| `sdlc-signed-pass.yml` | `9d352bd6c727026fea964ae42ff061b77e0e1b3809682cf1d61b36ad6e2780fc` |
| `README.md` | `60e1ed5772d98466d3b853d4110fd171490050881acd2902e74fb7c169dd3b11` |

`signers.pinned.json` holds no keys yet, so every signed-pass run and every nightly fails closed until infra creates the OpenBao transit keys and a founder-reviewed change pins them. The upstream test `test_repo_pinned_file_is_empty_for_now` must change in that same change. The keys come only from this file (`SDLC_PINNED_SIGNERS_FILE`); no environment variable stands in for it.

**Who runs what** (every step calls `/usr/bin/python3 -I`, never a `python3` found on `PATH`):
- `.github/workflows/sdlc-signed-pass.yml` runs `verify_signed_pass.py` from the default branch.
- `.github/workflows/sdlc-nightly.yml` runs `first_parent_drift.py`, and `scripts/sdlc-signed-pass.py verdict` for main's tree.
- `.github/workflows/sdlc-pass.yml` runs `publish_settings.py` on every push to main and daily.

The settings publisher has to run from that file: Cockpit takes settings only from a job whose `job_workflow_ref` is the repository's own `.github/workflows/sdlc-pass.yml` on main.
