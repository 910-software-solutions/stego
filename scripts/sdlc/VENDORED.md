# Vendored: Cockpit's shared signed-pass verifier

These files are Cockpit's shared verifier (the draft for `910-software-solutions/.github`, which implements security
amendments A1 to A3 of Cockpit's attestation contract). They are copied **unchanged**. Don't edit them here: change
them upstream and copy them again, with new digests below.

| File | Source | sha256 |
|---|---|---|
| `verify_signed_pass.py` | `910-software-solutions/cockpit`, branch `feat/sdlc-g`, `.github/sdlc/verify_signed_pass.py`, last changed in `781291ae1d408afb155354248df72760e7d8f58e` (2026-12-04 10:24 UTC) | `1d42e37e2d77da279e9fa764450f77b2a85b4a0f1fe0c450a10a54d47bab5179` |
| `first_parent_drift.py` | the same branch, `.github/sdlc/first_parent_drift.py`, last changed in `3d3f2397cbbcb273102a9bd1913cebf79d27b6b5` (2026-12-04 11:13 UTC) | `cece0491939f0752c66fa399c79a38a2465a723a34baa5824992ff4d590a8faa` |
| `../../.github/sdlc-signers.json` | the shared verifier's `signers.pinned.json` (empty `keys`: every check fails closed until infra's OpenBao transit keys exist and a founder-reviewed change pins them) | `76ea252cd593201d73e25193be9ed2ef2df24d4ef5273acc5749bf6cce873010` |

- **The tests are upstream.** The shared verifier's own tests (`verify_signed_pass_test.py`, 30 tests, and `first_parent_drift_test.py`, 22 tests) passed against these exact files on 2026-12-04. They stay in Cockpit's repository. STEGO's tests (`scripts/test_sdlc_signed_pass.py`) run the vendored files through `scripts/sdlc-signed-pass.py`.
- **What STEGO adds:** `scripts/sdlc-signed-pass.py` replaces the verifier's `fetch` at run time. It refuses redirects, sends headers unredirected (so the OIDC token never crosses a redirect), and allows https only (security review sec-109, L1). Upstream should take the same change. Then this wrapper can go.
