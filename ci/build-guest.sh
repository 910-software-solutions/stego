#!/usr/bin/env bash
# Based on runner v0.4.0. Use the image store of the CI host for the archives.
# Build a repo's microVM guest image (the runner's `docker` capability): its pinned CI image plus a Docker daemon,
# with every image its docker checks run preloaded, so nothing is pulled from a rate-limited registry in the guest.
#
#   build-guest.sh CI_IMAGE@sha256:... PRELOAD_LIST TAG
#
# PRELOAD_LIST: the repo's list of images its docker checks use, one name[:tag]@sha256:digest per line ('#'
# comments), e.g. ci/guest-images.txt. The list includes the job Postgres (runner internal/pgjob DefaultImage). Each is
# saved as an OCI archive whose index names it name@digest (io.containerd.image.name), which the guest's dockerd
# (containerd image store) loads at boot under that name. TAG is the image to build (pushed and cosign-signed by the
# calling workflow; the hub pins that workflow's identity per repo, and sdlc.yaml pins the digest as
# batch.guest_image). Needs Docker with the containerd image store and Python 3.
# dockerd, iptables and ip are linked into /usr/bin: a CI image's PATH often has no sbin (stego-ci's hasn't), and
# the check runs with the image's PATH.
set -euo pipefail
ci=${1:?CI image}; list=${2:?preload list}; tag=${3:?tag}
case "$ci" in *@sha256:*) ;; *) echo "the CI image must be pinned by digest: $ci" >&2; exit 1 ;; esac
w=$(mktemp -d)
trap 'rm -rf "$w"' EXIT
mkdir -p "$w/images"
# The job has a Docker engine on a disposable runner. Use its image store
# to preserve the manifests and the digest of each image.
has_containerd_store() {
  docker info --format '{{json .DriverStatus}}' | grep -q 'io.containerd.snapshotter.v1'
}
# Only the disposable runner of this image job can change its daemon.
# Local runs and self-hosted runners require an existing image store.
if ! has_containerd_store; then
  if [[ ${RUNNER_ENVIRONMENT:-} != github-hosted || ${GITHUB_ACTIONS:-} != true ||
        ${GITHUB_WORKFLOW_REF:-} != 910-software-solutions/stego/.github/workflows/ci-image.yml@* ]]; then
    echo 'The guest build needs the containerd image store of Docker' >&2
    exit 1
  fi
  daemon=/etc/docker/daemon.json
  settings='{}'
  if sudo test -s "$daemon"; then settings="$(sudo cat "$daemon")"; fi
  jq '.features["containerd-snapshotter"] = true' <<< "$settings" | sudo tee "$daemon" >/dev/null
  sudo systemctl restart docker
  has_containerd_store
fi
n=0
grep -Ev '^\s*(#|$)' "$list" | sort -u | while read -r ref; do
  case "$ref" in *@sha256:*) ;; *) echo "$list: $ref isn't pinned by digest" >&2; exit 1 ;; esac
  name=${ref%@*}; dig=${ref#*@}
  name=${name%:*}  # tag dropped: the digest is the pin
  case "$name" in */*/*) full=$name ;; */*) full=docker.io/$name ;; *) full=docker.io/library/$name ;; esac
  n=$((n+1)); f="$w/images/$(printf '%02d' $n)-$(basename "$full").tar"
  docker pull -q --platform linux/amd64 "$full@$dig" >/dev/null
  docker save -o "$f.raw" "$full@$dig"
  t="$w/t"; rm -rf "$t"; mkdir -p "$t"; tar -xf "$f.raw" -C "$t"; rm -f "$f.raw"
  python3 - "$t/index.json" "$full" <<'P'
import json, sys
p, name = sys.argv[1], sys.argv[2]
d = json.load(open(p))
for m in d["manifests"]:
    a = m.setdefault("annotations", {})
    a["io.containerd.image.name"] = name + "@" + m["digest"]
    a["org.opencontainers.image.ref.name"] = name + "@" + m["digest"]
json.dump(d, open(p, "w"))
P
  (cd "$t" && tar -cf "$f" .)
  rm -rf "$t" "$f.raw"
  echo "preload $full@$dig -> $(basename "$f")"
done
cat > "$w/Containerfile" <<D
FROM $ci
USER 0
RUN set -e; . /etc/os-release; apt-get update -qq; \\
    apt-get install -y -qq --no-install-recommends docker.io docker-cli docker-compose iptables iproute2 ca-certificates >/dev/null || \\
    apt-get install -y -qq --no-install-recommends docker.io iptables iproute2 ca-certificates >/dev/null; \\
    rm -rf /var/lib/apt/lists/*; \\
    update-alternatives --set iptables /usr/sbin/iptables-legacy; update-alternatives --set ip6tables /usr/sbin/ip6tables-legacy; \\
    for b in dockerd iptables ip6tables ip; do [ -e /usr/bin/\$b ] || ln -s "\$(PATH=/usr/sbin:/sbin:\$PATH command -v \$b)" /usr/bin/\$b; done; \\
    PATH=/usr/bin:/bin command -v dockerd docker containerd >/dev/null
COPY images/ /opt/runner/images/
D
docker build -q -t "$tag" -f "$w/Containerfile" "$w"
echo "built $tag"
