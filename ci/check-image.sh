#!/usr/bin/env bash
# Check a build of STEGO's CI image on the runner that built it: ci/check-image.sh IMAGE ARCH (amd64 or arm64).
# .github/workflows/ci-image.yml runs it in each build job, before the image is saved for the publish job.
#
# It runs the image as the batch Job runs it: as uid 65532, with a read-only root and no network. The tree of HEAD and
# Lathe at proof-run.yml's LATHE_REF are put in a work folder first (this needs the network, on the runner); the image
# then loads its seeds and resolves every dependency of the checks offline (ci/check-offline.sh).
set -euo pipefail

image="$1"
arch="$2"
case "$arch" in amd64 | arm64) ;; *) echo "check-image: no such architecture: $arch" >&2; exit 2 ;; esac

platform="$(docker image inspect --format '{{.Os}}/{{.Architecture}}' "$image")"
if [ "$platform" != "linux/$arch" ]; then
	echo "check-image: $image is $platform, not linux/$arch" >&2
	exit 1
fi

work="$(mktemp -d "${RUNNER_TEMP:-/tmp}/stego-ci-offline.XXXXXX")"
trap 'rm -rf "$work" 2>/dev/null || sudo rm -rf "$work"' EXIT
mkdir "$work/stego" "$work/home" "$work/tmp"
git archive --format=tar HEAD | tar -x -C "$work/stego"
ref="$(sed -n 's/^  LATHE_REF: //p' .github/workflows/proof-run.yml)"
test -n "$ref"
git clone --quiet --filter=blob:none https://github.com/Jared4Robertson/lathe "$work/lathe"
git -C "$work/lathe" checkout --quiet --detach "$ref"
# The image's user is another uid than the runner's: it may write anywhere in the work folder.
chmod -R a+rwX "$work"

# The SDLC runners' job containers (runner internal/agent/docker.go): no capabilities and no privilege gain as well.
docker run --rm --network=none --user 65532:65532 --read-only --tmpfs /tmp \
	--cap-drop ALL --security-opt no-new-privileges \
	--volume "$work:/work" --workdir /work/stego \
	--env HOME=/work/home --env TMPDIR=/work/tmp --env ARCH="$arch" \
	--env XDG_CACHE_HOME=/work/cache --env GOMODCACHE=/work/cache/gomod \
	"$image" bash ci/check-offline.sh
