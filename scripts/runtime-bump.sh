#!/usr/bin/env bash
# runtime-bump.sh gives the runtime library in registry/runtime its next version after a change to it, also to a test
# of it: the module zip of a version holds each file of the folder, so any change gives a new h1, and the sdlc.yaml
# check runtime-h1 (scripts/runtime-h1.go -check) refuses the old pin.
#
# Usage, from the root of a checkout: scripts/runtime-bump.sh "NOTE" [SCRATCH_DIR]
#
# NOTE completes the sentence "Runtime vNEW is vOLD with NOTE", such as "a test of the package audit changed (the
# test roles get a per-run suffix and are dropped)". The script writes it in docs/upgrade.md and in the comment of the
# entry in internal/migrationidentity. Both say that no package source changes and that Parts and WorkerParts are
# those of vOLD: when the change touches package source, correct those texts and the classification by hand.
# SCRATCH_DIR holds the stego binary and the logs; with none, the script makes a temporary folder and removes it.
#
# The script moves, together:
#   - the runtime version v0.N.0 to v0.N+1.0 and its h1 (scripts/runtime-h1.go) in the three archetypes, and the
#     archetype versions 3.R.0 (rest-crud) and 1.R.0 (browser-service, rpc-service) to R+1;
#   - the pin of internal/appbuild/download.go and the versions that its tests and cmd/stego/build_test.go name;
#   - the version that internal/registry/archetype_test.go names;
#   - a new entry of internal/migrationidentity/migration_identity.go and a new row of docs/upgrade.md;
#   - examples/user-management and examples/user-management-rhsso, with stego validate, apply, deps and apply.
# It fails when an old version stays in the Go sources, when a local path gets into the examples, or when
# scripts/runtime-h1.go -check or the tests of internal/registry, internal/appbuild and internal/migrationidentity
# fail. It commits nothing.
set -euo pipefail

if [ "$#" -lt 1 ] || [ "$#" -gt 2 ] || [ -z "$1" ]; then
  echo 'usage: scripts/runtime-bump.sh "NOTE" [SCRATCH_DIR]' >&2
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
else
  scratch="$(mktemp -d)"
  trap 'rm -rf "$scratch"' EXIT
fi
export GOWORK=off

rest=registry/archetypes/rest-crud/archetype.yaml
browser=registry/archetypes/browser-service/archetype.yaml
old_version="$(awk '/^  version: v0\./ {print $2; exit}' "$rest")"
old_sum="$(awk '/^  sum: h1:/ {print $2; exit}' "$rest")"
old_rest="$(awk '/^version: / {print $2; exit}' "$rest")"
old_browser="$(awk '/^version: / {print $2; exit}' "$browser")"
case "$old_version" in
  v0.*.0) ;;
  *) echo "runtime-bump: $rest pins the runtime version '$old_version', not v0.N.0" >&2; exit 1 ;;
esac
n="${old_version#v0.}"
n="${n%.0}"
r="$(printf '%s\n' "$old_rest" | cut -d. -f2)"
if [ "$old_rest" != "3.$r.0" ] || [ "$old_browser" != "1.$r.0" ]; then
  echo "runtime-bump: the archetype versions are out of step: $old_rest and $old_browser" >&2
  exit 1
fi
new_version="v0.$((n + 1)).0"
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
