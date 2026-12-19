#!/bin/sh
# Load the dependency and compiler caches that STEGO's CI image seeds in /opt/stego-seed (ci/Containerfile) into the cache folders of
# the user that runs the checks: the first step of sdlc.yaml's setup. A cold run in the image then downloads no Go
# module, checksum database entry, localtest module or npm tarball that the locks name; a module that the seed lacks
# still comes from its proxy or registry as before.
#
# It only copies. The go command checks each module against go.sum or the checksum database when it extracts it,
# internal/localtest checks every module it takes from its cache (ST-STD-LOCAL-R03), and npm checks each tarball
# against the integrity of its lock, so a seeded file is held to the same checks as a downloaded one. A file that is
# already in a cache folder is kept.
#
# Where there is no seed (the gateway's workspace, GitHub's runners), it does nothing.
set -eu

seed="/opt/stego-seed"
if [ ! -d "$seed" ]; then
	echo "seed-caches: no $seed, so nothing to load"
	exit 0
fi

# copy FROM TO: each file of the folder FROM into the folder TO, keeping a file that TO already holds.
copy() {
	if [ -d "$1" ]; then
		mkdir -p "$2"
		cp -R --update=none "$1/." "$2/"
		echo "seed-caches: $1 -> $2"
	fi
}

gopath="$(go env GOPATH)"
# The three destinations are separate. Copy the downloads and the
# compiler files at the same time. Check every copy before setup ends.
(
	set -e
	modules="$(go env GOMODCACHE)"
	npm_cache="$(npm config get cache)"
	test -n "$modules" && test -n "$npm_cache" || exit 1
	copy "$seed/go/pkg/mod/cache/download" "$modules/cache/download"
	copy "$seed/go/pkg/sumdb" "$gopath/pkg/sumdb"
	copy "$seed/npm" "$npm_cache"
) &
downloads=$!
# internal/localtest keeps its module cache in STEGO_TEST_RUNS, else in the user cache folder (os.UserCacheDir), and
# its checksum database state in localtest-gopath beside it.
runs="${STEGO_TEST_RUNS:-${XDG_CACHE_HOME:-$HOME/.cache}}"
(
	set -e
	copy "$seed/localtest-modules/cache/download" "$runs/localtest-modules/cache/download"
	copy "$seed/localtest-gopath/pkg/sumdb" "$runs/localtest-gopath/pkg/sumdb"
) &
checked=$!

# Use the compiler artifacts from the signed image only in an empty job
# cache. The job owns its copy. No test result or application build moves
# between jobs. Older images have only the download caches.
load_objects() {
	if [ ! -d "$seed/go-build" ]; then
		return 0
	fi
	objects="$(go env GOCACHE)"
	case "$objects" in
		/*)
			if [ ! -e "$objects" ] || [ -z "$(ls -A "$objects")" ]; then
				# Each top-level entry has a separate destination. Copy
				# four groups at a time on the hub. A failed list or a
				# failed copy stops setup before any compiler starts.
				if [ "${SDLC_RUNNER:-}" = 1 ]; then
					mkdir -p "$objects"
					names=$(mktemp)
					trap 'rm -f "$names"' EXIT
					find "$seed/go-build" -mindepth 1 -maxdepth 1 -print0 >"$names"
					xargs -0 -r -P 4 -n 16 -a "$names" cp -R --update=none -t "$objects" --
					echo "seed-caches: $seed/go-build -> $objects"
				else
					copy "$seed/go-build" "$objects"
				fi
			fi
			;;
	esac
}
(set -e; load_objects) &
compiler=$!

failed=0
wait "$downloads" || failed=1
wait "$checked" || failed=1
wait "$compiler" || failed=1
exit "$failed"
