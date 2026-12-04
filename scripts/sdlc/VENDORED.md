# Vendored: Cockpit's shared signed-pass verifier

Every file in this folder except this one is Cockpit's shared verifier (the draft for `910-software-solutions/.github`, which implements security amendments A1 to A3 of Cockpit's attestation contract). They are copied **unchanged**, byte for byte. Don't edit them here: change them upstream, copy them again, and update the digests below. `scripts/test_sdlc_signed_pass.py` checks the digests (ST-ASR-UC02-R10-T08) and runs the upstream tests on these copies (ST-ASR-UC02-R10-T14).

- **Source:** Cockpit's copy on `feat/sdlc-hardening` (4 Dec 2026). Cockpit's `.github/sdlc/` holds the same bytes, and Cockpit's README lists the same sha256 for each file. That version has the transport hardening from STEGO's review sec-109 (L1):
  - https only;
  - no redirects;
  - headers sent unredirected;
  - bodies of at most 8 MiB.
- **Copied:** 2026-12-04, from the orchestrator's checked copy, `work/agents/sdlc/contracts/shared-verifier/`.

| File | sha256 |
|---|---|
| `verify_signed_pass.py` | `206c392fb2031a1048f338bcda8a3640ac7675f539fc5f5007b9a67491f3fcf1` |
| `verify_signed_pass_test.py` | `e10374d5340073920677cf528601f60fec1a99d428aa3976f16c6d04b3d1bd19` |
| `first_parent_drift.py` | `c5c7abdb896c0bf3353d3d721357a511b2a7ce2a6f1a5db43fbf42ebb4e401d6` |
| `first_parent_drift_test.py` | `a5267fbf8cd200e60336da3a84efd90586e8c88d866e183f997649a8ce5a2c4f` |
| `publish_settings.py` | `84a53742b4ec57e32d369e575b92a2ab662be71a3cb84c2c249170bc55e89301` |
| `publish_settings_test.py` | `7f318c3f1a5e0a12e44786fca193a02d56aece832624924138b814fb774e7548` |
| `signers.pinned.json` | `76ea252cd593201d73e25193be9ed2ef2df24d4ef5273acc5749bf6cce873010` |

`signers.pinned.json` holds no keys yet, so every signed-pass run and every nightly fails closed until infra creates the OpenBao transit keys and a founder-reviewed change pins them. The upstream test `test_repo_pinned_file_is_empty_for_now` must change in that same change. The keys come only from this file (`SDLC_PINNED_SIGNERS_FILE`); no environment variable stands in for it.

**Who runs what:**
- `.github/workflows/sdlc-signed-pass.yml` runs `verify_signed_pass.py` from the default branch.
- `.github/workflows/sdlc-nightly.yml` runs `first_parent_drift.py`, and `scripts/sdlc-signed-pass.py verdict` for main's tree.
- `.github/workflows/sdlc-pass.yml` runs `publish_settings.py` on every push to main and daily.

The settings publisher has to run from that file: Cockpit takes settings only from a job whose `job_workflow_ref` is the repository's own `.github/workflows/sdlc-pass.yml` on main.
