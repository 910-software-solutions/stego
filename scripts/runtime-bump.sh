#!/usr/bin/env bash
# runtime-bump.sh gives the runtime library in registry/runtime its next version after a change to it, also to a test
# of it: the module zip of a version holds each file of the folder, so any change gives a new h1, and the sdlc.yaml
# check runtime-h1 (scripts/runtime-h1.go -check) refuses the old pin.
#
# Usage, from the root of a checkout: scripts/runtime-bump.sh [--level auto|patch|minor|major] "NOTE" [SCRATCH_DIR]
#
# The level of the new version is computed (ST-STD-RUNTIME-R03, John, D3, 2026-12-18): the pinned apidiff (the
# APIDIFF_VERSION of .github/workflows/runtime-library.yml) compares registry/runtime in the working tree with its code
# at the commit that pinned the old version. An incompatible change is a major version (a minor one while the major
# version is 0), a compatible addition is a minor version, and anything else is a patch version. --level may raise the
# level, never lower it; auto (the default) takes the computed one. The work item that bumps should say the same with a
# Release: trailer when it raises the level.
#
# NOTE completes the sentence "Runtime vNEW is vOLD with NOTE", such as "a test of the package audit changed (the
# test roles get a per-run suffix and are dropped)". The script writes it in docs/upgrade.md and in the comment of the
# entry in internal/migrationidentity. Both say that no package source changes and that Parts and WorkerParts are
# those of vOLD: when the change touches package source, correct those texts and the classification by hand.
# SCRATCH_DIR holds the stego binary and the logs; with none, the script makes a temporary folder and removes it.
#
# The script moves, together:
#   - the runtime version vX.Y.Z to the next version of its level, and its h1 (scripts/runtime-h1.go), in the three
#     archetypes, and the
#     archetype versions 3.R.0 (rest-crud) and 1.R.0 (browser-service, rpc-service) to R+1;
#   - the pin of internal/appbuild/download.go and the versions that its tests and cmd/stego/build_test.go name;
#   - the version that internal/registry/archetype_test.go names;
#   - a new entry of internal/migrationidentity/migration_identity.go and a new row of docs/upgrade.md;
#   - examples/user-management and examples/user-management-rhsso, with stego validate, apply, deps and apply.
# It fails when an old version stays in the Go sources, when a local path gets into the examples, or when
# scripts/runtime-h1.go -check or the tests of internal/registry, internal/appbuild and internal/migrationidentity
# fail. It commits nothing.
set -euo pipefail

requested=auto
if [ "${1:-}" = --level ]; then
  requested="${2:-}"
  shift 2 || true
fi
case "$requested" in
  auto|patch|minor|major) ;;
  *) echo "runtime-bump: --level must be auto, patch, minor or major" >&2; exit 2 ;;
esac
if [ "$#" -lt 1 ] || [ "$#" -gt 2 ] || [ -z "$1" ]; then
  echo 'usage: scripts/runtime-bump.sh [--level auto|patch|minor|major] "NOTE" [SCRATCH_DIR]' >&2
  exit 2
fi
note="$1"
if [ ! -f scripts/runtime-h1.go ] || [ ! -d registry/runtime ]; then
  echo "runtime-bump: run it from the root of a STEGO checkout" >&2
  exit 2
fi
root="$PWD"
if [ "$#" -eq 2 ]; then
  mkdir -p "$2"
  scratch="$(cd "$2" && pwd)"
  own_scratch=0
else
  scratch="$(mktemp -d)"
  own_scratch=1
fi
cleanup() {
  git worktree remove --force "$scratch/runtime-old" 2>/dev/null || true
  if [ "$own_scratch" = 1 ]; then rm -rf "$scratch"; fi
}
trap cleanup EXIT
export GOWORK=off

rest=registry/archetypes/rest-crud/archetype.yaml
browser=registry/archetypes/browser-service/archetype.yaml
old_version="$(awk '/^  version: v[0-9]/ {print $2; exit}' "$rest")"
old_sum="$(awk '/^  sum: h1:/ {print $2; exit}' "$rest")"
old_rest="$(awk '/^version: / {print $2; exit}' "$rest")"
old_browser="$(awk '/^version: / {print $2; exit}' "$browser")"
if ! [[ "$old_version" =~ ^v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$ ]]; then
  echo "runtime-bump: $rest pins the runtime version '$old_version', not vX.Y.Z" >&2
  exit 1
fi
old_major="${BASH_REMATCH[1]}" old_minor="${BASH_REMATCH[2]}" old_patch="${BASH_REMATCH[3]}"
r="$(printf '%s\n' "$old_rest" | cut -d. -f2)"
if [ "$old_rest" != "3.$r.0" ] || [ "$old_browser" != "1.$r.0" ]; then
  echo "runtime-bump: the archetype versions are out of step: $old_rest and $old_browser" >&2
  exit 1
fi
# The computed level: apidiff of the working tree against the code of the old version, at the commit that pinned it.
apidiff_version="$(awk '/^  APIDIFF_VERSION: / {print $2; exit}' .github/workflows/runtime-library.yml)"
pinned_at="$(git log -1 --format=%H -S"  version: $old_version" -- "$rest")"
if [ -z "$apidiff_version" ] || [ -z "$pinned_at" ]; then
  echo "runtime-bump: no APIDIFF_VERSION in runtime-library.yml, or no commit pinned $old_version" >&2
  exit 1
fi
module="$(cd registry/runtime && go list -m)"
git worktree add --quiet --detach "$scratch/runtime-old" "$pinned_at"
GOBIN="$scratch/bin" go install "golang.org/x/exp/cmd/apidiff@$apidiff_version"
if ! (cd "$scratch/runtime-old/registry/runtime" && "$scratch/bin/apidiff" -m -w "$scratch/old.export" "$module") \
    2>"$scratch/apidiff-old.err"; then
  echo "runtime-bump: apidiff could not export the API of $old_version:" >&2
  grep -v '^Ignoring internal package' "$scratch/apidiff-old.err" >&2 || true
  exit 1
fi
# apidiff fails when it cannot load the module; its output decides the level, and a failure with no
# "Incompatible changes:" heading (a load error on standard error) stops the bump.
status=0
changes="$(cd registry/runtime && "$scratch/bin/apidiff" -m "$scratch/old.export" "$module" 2>"$scratch/apidiff.err")" || status=$?
if [ "$status" != 0 ] && ! printf '%s\n' "$changes" | grep -q '^Incompatible changes:$'; then
  echo "runtime-bump: apidiff failed on registry/runtime:" >&2
  grep -v '^Ignoring internal package' "$scratch/apidiff.err" >&2 || true
  exit 1
fi
if printf '%s\n' "$changes" | grep -q '^Incompatible changes:$'; then
  computed=major
elif printf '%s\n' "$changes" | grep -q '^Compatible changes:$'; then
  computed=minor
else
  computed=patch
fi
level="$computed"
rank() { case "$1" in patch) echo 0 ;; minor) echo 1 ;; major) echo 2 ;; esac; }
if [ "$requested" != auto ]; then
  if [ "$(rank "$requested")" -lt "$(rank "$computed")" ]; then
    echo "runtime-bump: apidiff asks for a $computed version; --level $requested may not lower it" >&2
    exit 1
  fi
  level="$requested"
fi
case "$level" in
  major) if [ "$old_major" = 0 ]; then new_version="v0.$((old_minor + 1)).0"; else
           echo "runtime-bump: an incompatible change of v$old_major ships as a new major module path (ST-STD-RUNTIME-R03)" >&2
           exit 1
         fi ;;
  minor) new_version="v$old_major.$((old_minor + 1)).0" ;;
  patch) new_version="v$old_major.$old_minor.$((old_patch + 1))" ;;
esac
echo "runtime-bump: apidiff against $old_version (at ${pinned_at:0:12}) asks for a $computed version; the level is $level"
new_rest="3.$((r + 1)).0"
new_browser="1.$((r + 1)).0"
new_sum="$(go run -mod=readonly scripts/runtime-h1.go -version "$new_version")"
case "$new_sum" in
  h1:*) ;;
  *) echo "runtime-bump: no h1 for $new_version: $new_sum" >&2; exit 1 ;;
esac
echo "runtime $old_version $old_sum -> $new_version $new_sum; archetypes $old_rest -> $new_rest, $old_browser -> $new_browser"

for archetype in registry/archetypes/rest-crud registry/archetypes/browser-service registry/archetypes/rpc-service; do
  sed -i -e "s|^version: 1\.$r\.0\$|version: $new_browser|" -e "s|^version: 3\.$r\.0\$|version: $new_rest|" \
    -e "s|^  version: $old_version\$|  version: $new_version|" -e "s|^  sum: $old_sum\$|  sum: $new_sum|" \
    "$archetype/archetype.yaml"
done
sed -i "s|\"$old_version\": \"$old_sum\"|\"$new_version\": \"$new_sum\"|" internal/appbuild/download.go
sed -i "s|const version = \"$old_version\"|const version = \"$new_version\"|" internal/appbuild/download_test.go \
  cmd/stego/build_test.go
sed -i "s|\"$old_rest\"|\"$new_rest\"|g" internal/registry/archetype_test.go

OLD_VERSION="$old_version" OLD_SUM="$old_sum" NEW_VERSION="$new_version" NEW_SUM="$new_sum" OLD_REST="$old_rest" \
  NEW_REST="$new_rest" NEW_BROWSER="$new_browser" NOTE="$note" python3 -B - <<'PYTHON'
import os
import sys
import textwrap

e = os.environ
path = "internal/migrationidentity/migration_identity.go"
text = open(path, encoding="utf-8").read()
anchor = '\t"%s": "%s",\n' % (e["OLD_VERSION"], e["OLD_SUM"])
if text.count(anchor) != 1:
    sys.exit("runtime-bump: %s has no single entry for %s" % (path, e["OLD_VERSION"]))
comment = "%s is %s with %s; no package source changes. Parts and WorkerParts are those of %s." % (
    e["NEW_VERSION"], e["OLD_VERSION"], e["NOTE"], e["OLD_VERSION"])
entry = "".join("\t// %s\n" % line for line in textwrap.wrap(comment, 112))
entry += '\t"%s": "%s",\n' % (e["NEW_VERSION"], e["NEW_SUM"])
open(path, "w", encoding="utf-8").write(text.replace(anchor, anchor + entry))

path = "docs/upgrade.md"
lines = open(path, encoding="utf-8").read().split("\n")
rows = [i for i, line in enumerate(lines) if line.startswith("| %s |" % e["OLD_REST"])]
if len(rows) != 1:
    sys.exit("runtime-bump: %s has no single row for %s" % (path, e["OLD_REST"]))
lines.insert(rows[0] + 1, (
    "| {new_rest} | {new_browser} | {new_browser} | Runtime {new_version}. It holds each change of {old_rest} too. "
    "The archetypes pin `github.com/910-software-solutions/stego/registry/runtime` {new_version} at {new_sum}. "
    "Runtime {new_version} is {old_version} with {note}; no package of the runtime changes. |").format(
        new_rest=e["NEW_REST"], new_browser=e["NEW_BROWSER"], new_version=e["NEW_VERSION"], old_rest=e["OLD_REST"],
        new_sum=e["NEW_SUM"], old_version=e["OLD_VERSION"], note=e["NOTE"]))
open(path, "w", encoding="utf-8").write("\n".join(lines))
PYTHON

if grep -rn -e "\"$old_version\"" -e "\"$old_rest\"" --include='*.go' cmd internal | grep -v '^internal/migrationidentity/'; then
  echo "runtime-bump: the Go sources above still name $old_version or $old_rest" >&2
  exit 1
fi

go build -mod=readonly -o "$scratch/stego" ./cmd/stego
export STEGO_REGISTRY="$root/registry"
for project in user-management user-management-rhsso; do
  for step in validate apply deps apply; do
    log="$scratch/regenerate-$project-$step.log"
    if ! (cd "examples/$project" && "$scratch/stego" "$step") >"$log" 2>&1; then
      echo "runtime-bump: stego $step failed in examples/$project:" >&2
      tail -n 20 "$log" >&2
      exit 1
    fi
  done
done
if git diff -- examples | grep -n -F -e "$root" -e "$scratch" -e "$HOME"; then
  echo "runtime-bump: a local path got into the examples (above)" >&2
  exit 1
fi
for project in user-management user-management-rhsso; do
  if ! grep -q -F "github.com/910-software-solutions/stego/registry/runtime $new_version $new_sum" "examples/$project/go.sum"; then
    echo "runtime-bump: examples/$project/go.sum has no line for $new_version $new_sum" >&2
    exit 1
  fi
done

go run -mod=readonly scripts/runtime-h1.go -check
go test -count=1 -mod=readonly ./internal/registry/... ./internal/appbuild/... ./internal/migrationidentity/...
echo "runtime-bump: $new_version $new_sum, archetypes $new_rest and $new_browser. Review git diff and commit it."
