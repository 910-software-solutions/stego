#!/bin/sh
# Load the dependency and compiler caches that STEGO's CI image seeds in /opt/stego-seed (ci/Containerfile) into the cache folders of
# the user that runs the checks: the first step of sdlc.yaml's setup. A cold run in the image then downloads no Go
# module, checksum database entry, localtest module or npm tarball that the locks name; a module that the seed lacks
# still comes from its proxy or registry as before.
#
# The go command checks each module against go.sum or the checksum database when it extracts it,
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

# The two signed images of a hub job have the same base. Use the
# image directly for read-only module zip files and compiler data.
# Each Go index, lock, checksum, extraction and new build is private
# to this run. Only download folders can contain links to zip files.
# The check of extracted module folders in localtest stays the same.
load_cache() {
	if [ "${SDLC_RUNNER:-}" != 1 ] || [ "${STEGO_IMAGE_CACHE:-}" != 1 ]; then
		copy "$1" "$2"
		return
	fi
	python3 -I - "$1" "$2" "$3" <<'CACHE'
import os
import re
import shutil
import sys
import time

source, target, kind = sys.argv[1:]
total = 0


def load(folder, dest):
    global total
    os.makedirs(dest, exist_ok=True)
    with os.scandir(folder) as files:
        for item in files:
            path = os.path.join(dest, item.name)
            if item.is_symlink() or os.path.islink(path):
                sys.exit("Unexpected cache link at " + item.name)
            if item.is_dir(follow_symlinks=False):
                load(item.path, path)
                continue
            if not item.is_file(follow_symlinks=False):
                sys.exit("Unexpected cache entry " + item.name)
            if os.path.exists(path):
                continue
            data = (re.fullmatch("[a-f0-9]{64}-d", item.name) if kind == "build"
                    else item.name.endswith(".zip"))
            if data and not os.access(item.path, os.W_OK):
                os.symlink(item.path, path)
                total += item.stat().st_size
            else:
                shutil.copyfile(item.path, path)


load(source, target)
if kind == "build":
    # This job starts with a new index. The age of the image files
    # does not indicate when this job last used them.
    with open(os.path.join(target, "trim.txt"), "w", encoding="ascii") as f:
        print(int(time.time()), file=f)
print(f"seed-caches: {target} reads {total // (1 << 20)} MiB from {source}")
CACHE
}

load_checked() {
	# These downloads are for the test processes. The setup builds
	# need only the downloads of the main Go modules.
	runs="${STEGO_TEST_RUNS:-${XDG_CACHE_HOME:-$HOME/.cache}}"
	load_cache "$seed/localtest-modules/cache/download" "$runs/localtest-modules/cache/download" modules
	copy "$seed/localtest-gopath/pkg/sumdb" "$runs/localtest-gopath/pkg/sumdb"
}

load_downloads() {
	gopath="$(go env GOPATH)"
	modules="$(go env GOMODCACHE)"
	npm_cache="$(npm config get cache)"
	test -n "$gopath" && test -n "$modules" && test -n "$npm_cache" || exit 1
	load_cache "$seed/go/pkg/mod/cache/download" "$modules/cache/download" modules
	copy "$seed/go/pkg/sumdb" "$gopath/pkg/sumdb"
	copy "$seed/npm" "$npm_cache"
}

# Use the compiler artifacts from the signed image only in an empty job
# cache. No test result or application build moves between jobs.
# Older images have only the download caches.
load_objects() {
	if [ ! -d "$seed/go-build" ]; then
		return 0
	fi
	objects="$(go env GOCACHE)"
	case "$objects" in
		/*)
			if [ ! -e "$objects" ] || [ -z "$(ls -A "$objects")" ]; then
				load_cache "$seed/go-build" "$objects" build
			fi
			;;
	esac
}

# The hub can start the builds while the checked modules load.
# With no argument, load all caches and wait for each copy.
case "${1:-all}" in
	checked) load_checked; exit 0 ;;
	build) checked= ;;
	all) (set -e; load_checked) & checked=$! ;;
	*) echo "usage: seed-caches.sh [all|build|checked]" >&2; exit 2 ;;
esac
(set -e; load_downloads) &
downloads=$!
(set -e; load_objects) &
compiler=$!

failed=0
wait "$downloads" || failed=1
wait "$compiler" || failed=1
if [ -n "$checked" ]; then
	wait "$checked" || failed=1
fi
exit "$failed"
