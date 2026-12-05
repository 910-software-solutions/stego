# Vendored: Cockpit's shared signed-pass verifier

Every file in this folder except this one (VENDORED.md) is Cockpit's shared verifier, copied **unchanged**, byte for byte. Don't edit them here: change them upstream, copy them again, and update the digests below. `scripts/test_sdlc_signed_pass.py` checks that this folder holds exactly these files with these digests (ST-ASR-UC02-R10-T08), and runs the upstream tests on the copies (ST-ASR-UC02-R10-T14).

- **Source:** `910-software-solutions/.github` at `801ec73643e8fbf662c845c9e6b38db38f01dd03` (its #6), folder `sdlc/`. It replaces `0df6c6a313609c29d4c5884e0e8fde752927864f` (#4). The orchestrator fetched it, and all 13 sha256 match the Cockpit Engineer's list.
- **What this version does:**
  - **Fetch:** https only, no redirects, headers sent unredirected, bodies of at most 8 MiB (STEGO's review sec-109, L1).
  - **Runner-cache guard:** every script exits 2 first when any of these names or resolves into `/cache`:
    - `PATH`, `HOME`, `PYTHONPATH`, `TMPDIR`;
    - `LD_PRELOAD`, `LD_LIBRARY_PATH`;
    - `BASH_ENV`, `ENV`;
    - `OPENSSL_CONF`, `OPENSSL_MODULES`, `SSL_CERT_FILE`, `SSL_CERT_DIR`;
    - `GIT_EXEC_PATH`, `GIT_CONFIG`, `GIT_CONFIG_GLOBAL`, `GIT_CONFIG_SYSTEM`;
    - or the temp dir.

    It also exits 2 when `PATH` has an empty or relative entry, or when another `GIT_CONFIG_*` sets git config. `env_guard.sh` is the same guard in bash, for a workflow step to run before any Python. The scripts run `/usr/bin/openssl`.
  - **No shipped file names a host.** `SDLC_COCKPIT` comes from the repository variable, and the scripts exit 2 before any token request or network call unless its sha256 is `COCKPIT_SHA256` (`ca7dcc46…`: the sha256 of the tracker's https URL, with no trailing slash; the repository variable holds that URL).
- **Copied:** 2026-12-04.
- **Not vendored:** the generated shared workflow, its template, `build.py` and `README.md`. STEGO runs its own workflows, and the upstream tests that read those files skip when they aren't next to the tests.
- **Compared with #4:** every vendored file changed except `signers.pinned.json`, and `env_guard.sh` is new.

| File | sha256 |
|---|---|
| `verify_signed_pass.py` | `2ec7e08937e39e449e52c2b52e95cda2ac8645b5022c710ec49047a8cd49e141` |
| `verify_signed_pass_test.py` | `489ce9cef9e2ccbbb37efc526d14b229fcdc75269a928a01a5e4340b7f515b77` |
| `first_parent_drift.py` | `afce7a528fb3f08e6c8f96309bfaea05250783b556a2b6d7c6a2ad0f97de9184` |
| `first_parent_drift_test.py` | `31acb4a64b70742cf3dde872bbcc9b7dc2268ecb0477bd24f59fa793127dbbe8` |
| `publish_settings.py` | `dd911e03ae2d010e358dc9a619d864bd170e03704638d28f35997577e7cf3b7c` |
| `publish_settings_test.py` | `a9eb4771f7061fa603e3ed4246b9d5ee65a52258d3f280febaf33ace75ea9188` |
| `signers.pinned.json` | `76ea252cd593201d73e25193be9ed2ef2df24d4ef5273acc5749bf6cce873010` |
| `env_guard.sh` | `4daf4474049abc1fd87691d59a5dd739fd761a0a493fd7443943c81356b74d90` |

`signers.pinned.json` holds no keys yet, so every signed-pass run and every nightly fails closed ("no signer keys are pinned yet") until infra creates the OpenBao transit keys and a founder-reviewed change pins them. The upstream test `test_repo_pinned_file_is_empty_for_now` must change in that same change. The keys come only from this file (`SDLC_PINNED_SIGNERS_FILE`); no environment variable stands in for it.

**Who runs what.** Every step calls `/usr/bin/python3 -I`, never a `python3` found on `PATH`.
- `.github/workflows/sdlc-signed-pass.yml` runs `verify_signed_pass.py` from the default branch.
- `.github/workflows/sdlc-nightly.yml` runs `first_parent_drift.py`, and `scripts/sdlc-signed-pass.py verdict` for main's tree. The verdict uses this verifier's `env_guard`, `cockpit_url` (the same pin) and `fetch`. Both run on GitHub-hosted `ubuntu-24.04`, which has no `/cache` and sets none of the guarded variables.
- `.github/workflows/sdlc-pass.yml` runs on `910-homelab-light`, the only runners that reach Cockpit. On every push to main and daily it runs `env_guard.sh` and then `publish_settings.py`, from a sparse checkout of main's `scripts/sdlc/`. Cockpit takes settings only from a job whose `job_workflow_ref` is the repository's own `.github/workflows/sdlc-pass.yml` on main.
