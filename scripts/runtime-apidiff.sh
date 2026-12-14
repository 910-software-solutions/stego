#!/usr/bin/env bash
# runtime-apidiff.sh compares the API of the runtime library github.com/910-software-solutions/stego/registry/runtime
# with the last tag of the same major module path, with apidiff, and fails on an incompatible change
# (ST-STD-RUNTIME-R03). runtime-library.yml runs it in the step "Compare the API with the last tag".
#
# Usage: scripts/runtime-apidiff.sh <scratch folder>
#
# Run it from the root of a checkout that holds the module's tags (registry/runtime/vX.Y.Z). APIDIFF_VERSION names the
# pinned apidiff that it installs into <scratch folder>/bin. The tag pattern is registry/runtime/v<major>.* for a
# module path that ends in /v<major>, else registry/runtime/v[01].*. Before the first tag of that pattern, apidiff has
# no base: the script says so and passes. When the module path at the base tag differs (a new major module path),
# the script says so and passes. Else an incompatible change fails, with the changes apidiff names.
# set -e, as the bash -e of a step of GitHub Actions with no shell named.
set -e

if [ "$#" -ne 1 ]; then
  echo "usage: scripts/runtime-apidiff.sh <scratch folder>" >&2
  exit 2
fi
scratch="$1"
: "${APIDIFF_VERSION:?APIDIFF_VERSION names the pinned apidiff}"

module="$(cd registry/runtime && go list -m)"
major="$(printf '%s\n' "$module" | sed -n 's|.*/v\([0-9][0-9]*\)$|\1|p')"
pattern="registry/runtime/v${major:-[01]}.*"
base="$(git tag --list "$pattern" --sort=-version:refname | head -n 1)"
if [ -z "$base" ]; then
  echo "No tag matches $pattern yet: apidiff has no base, so the check is skipped."
  exit 0
fi
echo "Comparing $module with $base."
git worktree add --detach "$scratch/runtime-base" "$base"
if [ "$(cd "$scratch/runtime-base/registry/runtime" && go list -m)" != "$module" ]; then
  echo "The module path differs at $base: a new major module path has no base, so the check is skipped."
  exit 0
fi
GOBIN="$scratch/bin" go install "golang.org/x/exp/cmd/apidiff@$APIDIFF_VERSION"
(cd "$scratch/runtime-base/registry/runtime" && "$scratch/bin/apidiff" -m -w "$scratch/base.export" "$module")
incompatible="$(cd registry/runtime && "$scratch/bin/apidiff" -m -incompatible "$scratch/base.export" "$module")"
if [ -n "$incompatible" ]; then
  echo "The API is not compatible with $base (ST-STD-RUNTIME-R03). Ship a breaking change as a new major module path." >&2
  echo "$incompatible" >&2
  exit 1
fi
echo "The API is compatible with $base."
