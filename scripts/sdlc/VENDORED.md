# Vendored: Cockpit's shared signed-pass verifier

Every file in this folder except this one (VENDORED.md) is Cockpit's shared verifier, copied **unchanged**, byte for byte. Don't edit them here: change them upstream, copy them again, and update the digests below. `scripts/test_sdlc_signed_pass.py` checks that this folder holds exactly these files with these digests (ST-ASR-UC02-R10-T08), and runs the upstream tests on the copies (ST-ASR-UC02-R10-T14).

- **Source:** `910-software-solutions/cockpit` at `14633cb939ffb481021a8a8bb65473a722a0be5c`, folder `.github/sdlc/` (the verifier, its tests and the drift check; last changed by cockpit `9bb4c7c9`, 15 Dec 2026). The shared copy in `910-software-solutions/.github` stopped at `801ec736` (#6), before the runner classes. This copy adds what that one lacked: the runner signer classes (`sdlc-conveyor-batch-aws`, `sdlc-agent-runner-aws`, `-homelab`, `-mac`), the arch rule, `cached_from` citations and `runner_passes`. It replaces the copy of `.github` at `801ec736`.
- **What this version does:**
  - **Fetch:** https only, no redirects, headers sent unredirected, bodies of at most 8 MiB (STEGO's review sec-109, L1).
  - **Runner-cache guard:** every script exits 2 first when any of these names or resolves into `/cache`:
    - `PATH`, `HOME`, `PYTHONPATH`, `TMPDIR`;
    - `LD_PRELOAD`, `LD_LIBRARY_PATH`;
    - `BASH_ENV`, `ENV`;
    - `OPENSSL_CONF`, `OPENSSL_MODULES`, `SSL_CERT_FILE`, `SSL_CERT_DIR`;
    - `GIT_EXEC_PATH`, `GIT_CONFIG`, `GIT_CONFIG_GLOBAL`, `GIT_CONFIG_SYSTEM`;
    - or the temp dir.

    It also exits 2 when `PATH` has an empty or relative entry, or when another `GIT_CONFIG_*` sets git config. The scripts run `/usr/bin/openssl`.
  - **No shipped file names a host.** `SDLC_COCKPIT` comes from the repository variable, and the scripts exit 2 before any token request or network call unless its sha256 is `COCKPIT_SHA256` (`ca7dcc46…`: the sha256 of the tracker's https URL, with no trailing slash; the repository variable holds that URL).
- **Copied:** 2026-12-18 (before: 2026-12-04).
- **Not vendored:** the generated shared workflow, its template, `build.py` and `README.md`. STEGO runs its own workflows, and the upstream tests that read those files skip when they aren't next to the tests.
- **Not vendored any more** (Dale and Jared, 5 Dec 2026): `publish_settings.py`, `publish_settings_test.py` and `env_guard.sh`. Conveyor registers each repository's `sdlc.yaml` in Cockpit itself, so STEGO's settings publisher and its workflow went. The upstream tests that read them skip without them.

| File | sha256 |
|---|---|
| `verify_signed_pass.py` | `b13e6b80fd5c722862db741cf66df8b3a232da4de4b4cac2c2761331fe1bdf8f` |
| `verify_signed_pass_test.py` | `79b0ea8110ee1ede7a8f489a2ad1291f38f26e09a911fb1fa5f5cd49c5ac0dc3` |
| `first_parent_drift.py` | `e922ce2a68b13039e9083c2c709aa7c2f1bb6e565fdea9b97ea5cb6f20eaa9ce` |
| `first_parent_drift_test.py` | `f08d65d9166e73f39aeb530d5e8485edabd005c22f3d80b52f2932f07a6c546c` |
| `signers.pinned.json` | `8d8776d211495c33e8efe05a06655f43db370465c7dfbee091f702e3888a7544` |

`signers.pinned.json` is STEGO's own pin file, not a copy of Cockpit's: it pins the five keys `openbao:transit/sdlc-gateway:v1`, `sdlc-conveyor-batch:v1`, `sdlc-conveyor-batch-aws:v1`, `sdlc-agent-runner-aws:v1` and `sdlc-agent-runner-mac:v1`. Each public key was read from OpenBao transit (`transit/keys/<name>`, version 1) on 2026-12-18, never from Cockpit's `/v1/sdlc/signers`, and each is byte for byte the key that Cockpit's own `sdlc/signers.pinned.json` pins at `14633cb9`, with the same `valid_from`. John (founder) approved the five pins on 2026-12-18. The hub signs main's batch passes with `sdlc-conveyor-batch-aws`. The upstream test `test_repo_pinned_file_is_empty_for_now` names the same five keys, so it holds for this file too. The keys come only from this file (`SDLC_PINNED_SIGNERS_FILE`); no environment variable stands in for it. Changing it is a safety-valve change.

**Who runs what.** Every step calls `/usr/bin/python3 -I`, never a `python3` found on `PATH`.
- `.github/workflows/sdlc-nightly.yml` runs `first_parent_drift.py`, and `scripts/sdlc-signed-pass.py verdict` for main's tree. The verdict uses this verifier's `env_guard`, `cockpit_url` (the same pin) and `fetch`. Both run on GitHub-hosted `ubuntu-24.04`, which has no `/cache` and sets none of the guarded variables.
- No workflow runs `verify_signed_pass.py` on a pull request: the signed-pass workflow (`sdlc-signed-pass.yml`) is gone, since Conveyor's batch run checks each batch's signed pass before it lands (`.github/queue.yml`, `work_items.trust: signed_pass`; Request 01a26b85). Its upstream workflow tests in `verify_signed_pass_test.py` skip, as they do in any repo that vendors this folder without the workflow.
