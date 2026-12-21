#!/usr/bin/env bash
# release-vulnscan.sh runs govulncheck over every Go module at the commit, as the plan job of release.yml does in the
# step "Scan every Go module for known vulnerabilities": a known vulnerability, or a module that does not build, stops
# the release. The modules are those of vulnerability-scan.yml (every tracked go.mod outside testdata).
#
# Usage, from the root of a checkout: scripts/release-vulnscan.sh <govulncheck> <scratch folder>
#
# A module that requires the runtime library github.com/910-software-solutions/stego/registry/runtime (the examples)
# names the version that this release is about to tag: the publish job creates registry/runtime/vX.Y.Z only after the
# plan, so the version cannot be fetched yet ("unknown revision"). Such a module is scanned against the runtime of this
# commit: a go.work in <scratch folder>, with the module and a replace of the runtime by the absolute path of
# registry/runtime, given to govulncheck as GOWORK. The go.work and its go.work.sum live only in the scratch folder:
# nothing in the checkout changes, so the later steps of the job (runtime-apidiff.sh, release-plan.py) see the commit as
# it is. Every other module is scanned as before, with GOWORK as the job sets it (off).
# set -e, as the bash -e of a step of GitHub Actions with no shell named.
set -euo pipefail

if [ "$#" -ne 2 ]; then
  echo "usage: scripts/release-vulnscan.sh <govulncheck> <scratch folder>" >&2
  exit 2
fi
govulncheck="$(cd "$(dirname "$1")" && pwd)/$(basename "$1")"
mkdir -p "$2"
scratch="$(cd "$2" && pwd)"
root="$(pwd)"
runtime_module=github.com/910-software-solutions/stego/registry/runtime
runtime="$root/registry/runtime"

# requires_runtime MODULE: the module's go.mod requires the runtime library (and the module is not the runtime).
requires_runtime() {
  [ "$1" != registry/runtime ] && [ -d "$runtime" ] &&
    go mod edit -json "$1/go.mod" | jq -e --arg path "$runtime_module" 'any(.Require[]?; .Path == $path)' > /dev/null
}

failed=""
for module in $(git ls-files -- 'go.mod' '*/go.mod' | grep -v '/testdata/' | xargs -n 1 dirname | sort); do
  echo "::group::$module"
  if requires_runtime "$module"; then
    work="$scratch/$(printf '%s' "$module" | tr '/' '_').work"
    rm -f "$work" "$work.sum"
    echo "$module requires $runtime_module: scanned with the runtime of this commit ($work)."
    if ! (cd "$module" && GOWORK="$work" go work init "$root/$module" &&
          GOWORK="$work" go work edit -replace="$runtime_module=$runtime" &&
          GOWORK="$work" "$govulncheck" ./...); then
      failed="$failed $module"
    fi
  elif ! (cd "$module" && "$govulncheck" ./...); then
    failed="$failed $module"
  fi
  echo "::endgroup::"
done
if [ -n "$failed" ]; then
  echo "::error::Known vulnerabilities in the modules:$failed. Nothing is released."
  exit 1
fi
