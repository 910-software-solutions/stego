# Vendored: Cockpit's shared signed-pass verifier

Every file in this folder except this one (VENDORED.md) is Cockpit's shared verifier, copied **unchanged**, byte for byte. Don't edit them here: change them upstream, copy them again, and update the digests below. `scripts/test_sdlc_signed_pass.py` checks that this folder holds exactly these files with these digests (ST-ASR-UC02-R10-T08), and runs the upstream tests on the copies (ST-ASR-UC02-R10-T14).

- **Source:** `910-software-solutions/.github` at `0df6c6a313609c29d4c5884e0e8fde752927864f` (its #4), folder `sdlc/`. It replaces `f60ef27082f4667f386f403c21a10d045c3c5657` (#3). The orchestrator fetched it, and every sha256 matches the Cockpit Engineer's list.
- **What this version does:**
  - **Fetch:** https only, no redirects, headers sent unredirected, bodies of at most 8 MiB (STEGO's review sec-109, L1).
  - **Runner-cache guard:** it exits 2 when `PATH`, `HOME`, `PYTHONPATH`, `TMPDIR`, `LD_PRELOAD`, `LD_LIBRARY_PATH`, `BASH_ENV`, `ENV`, `OPENSSL_CONF`, `OPENSSL_MODULES`, `SSL_CERT_FILE`, `SSL_CERT_DIR` or the temp dir names or resolves into `/cache`, or when `PATH` has an empty or relative entry. It runs `/usr/bin/openssl`.
  - **No shipped file names a host.** `SDLC_COCKPIT` comes from the repository variable, and the scripts exit 2 before any token request or network call unless its sha256 is `COCKPIT_SHA256` (`ca7dcc46…`: the sha256 of the tracker's https URL, with no trailing slash; the repository variable holds that URL).
- **Copied:** 2026-12-04.
- **Not vendored:** the generated shared workflow, its template, `build.py` and `README.md`. STEGO runs its own workflows, and the upstream tests that read those files skip when they aren't next to the tests.

| File | sha256 |
|---|---|
| `verify_signed_pass.py` | `98f1aeecc34bb686de8909873a85fbd30319a466ec17984f94140b62fa144c63` |
| `verify_signed_pass_test.py` | `64bd4c54ebaec385106b1176b147fec495d53b1012a30d5a24ad6fedc9b06b89` |
| `first_parent_drift.py` | `c5c7abdb896c0bf3353d3d721357a511b2a7ce2a6f1a5db43fbf42ebb4e401d6` |
| `first_parent_drift_test.py` | `d3bdf7ffe77e09da513143131788e3254396cfcee802c0779c24d0170868cfd3` |
| `publish_settings.py` | `7251084aba63f09e193c125b8cbaec25e38f013cdb561bacef091c012f13f553` |
| `publish_settings_test.py` | `9abb3c4dd31d47f64f38ea02171c0960d1c6d9e9f3c455a78547073940cc1bfc` |
| `signers.pinned.json` | `76ea252cd593201d73e25193be9ed2ef2df24d4ef5273acc5749bf6cce873010` |

`signers.pinned.json` holds no keys yet, so every signed-pass run and every nightly fails closed ("no signer keys are pinned yet") until infra creates the OpenBao transit keys and a founder-reviewed change pins them. The upstream test `test_repo_pinned_file_is_empty_for_now` must change in that same change. The keys come only from this file (`SDLC_PINNED_SIGNERS_FILE`); no environment variable stands in for it.

**Who runs what.** Every step calls `/usr/bin/python3 -I`, never a `python3` found on `PATH`.
- `.github/workflows/sdlc-signed-pass.yml` runs `verify_signed_pass.py` from the default branch.
- `.github/workflows/sdlc-nightly.yml` runs `first_parent_drift.py`, and `scripts/sdlc-signed-pass.py verdict` for main's tree. The verdict uses this verifier's `env_guard`, `cockpit_url` (the same pin) and `fetch`.
- `.github/workflows/sdlc-pass.yml` runs `publish_settings.py` on every push to main and daily. Cockpit takes settings only from a job whose `job_workflow_ref` is the repository's own `.github/workflows/sdlc-pass.yml` on main.
