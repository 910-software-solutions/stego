#!/usr/bin/env bash
# Vendored from 910-software-solutions/runner tooling/guest/build-guest.sh (runner v0.4.0); keep in step.
# Build a repo's microVM guest image (the runner's `docker` capability): its pinned CI image plus a Docker daemon,
# with every image its docker checks run preloaded, so nothing is pulled from a rate-limited registry in the guest.
#
#   build-guest.sh CI_IMAGE@sha256:... PRELOAD_LIST TAG
#
# PRELOAD_LIST: the repo's list of images its docker checks use, one name[:tag]@sha256:digest per line ('#'
# comments), e.g. ci/guest-images.txt. The job Postgres (runner internal/pgjob DefaultImage) is always added. Each is
# saved as an OCI archive whose index names it name@digest (io.containerd.image.name), which the guest's dockerd
# (containerd image store) loads at boot under that name. TAG is the image to build (pushed and cosign-signed by the
# calling workflow; the hub pins that workflow's identity per repo, and sdlc.yaml pins the digest as
# batch.guest_image). Needs docker with the containerd image store (or a dind sidecar), python3.
# dockerd, iptables and ip are linked into /usr/bin: a CI image's PATH often has no sbin (stego-ci's hasn't), and
# the check runs with the image's PATH.
set -euo pipefail
ci=${1:?CI image}; list=${2:?preload list}; tag=${3:?tag}
case "$ci" in *@sha256:*) ;; *) echo "the CI image must be pinned by digest: $ci" >&2; exit 1 ;; esac
PG=docker.io/pgvector/pgvector@sha256:c29f30688a9ad961691bdf0ec1650717cc132a5814619d80f80463d6e4c42e47
w=$(mktemp -d); trap 'rm -rf "$w"; docker rm -f guest-build-dind >/dev/null 2>&1 || true' EXIT
mkdir -p "$w/images"
# A throwaway dockerd with the containerd image store: pull by digest, save by digest.
docker run -d --privileged --name guest-build-dind docker:27.3.1-dind@sha256:6ca9a6811085e2cf769cbac04bc47daf66629102990391caab7cf37426e939da --feature containerd-snapshotter=true >/dev/null
for i in $(seq 1 60); do docker exec guest-build-dind docker info >/dev/null 2>&1 && break; sleep 1; done
n=0
{ grep -Ev '^\s*(#|$)' "$list" || true; echo "$PG"; } | sort -u | while read -r ref; do
  case "$ref" in *@sha256:*) ;; *) echo "$list: $ref isn't pinned by digest" >&2; exit 1 ;; esac
  name=${ref%@*}; dig=${ref#*@}
  name=${name%:*}  # tag dropped: the digest is the pin
  case "$name" in */*/*) full=$name ;; */*) full=docker.io/$name ;; *) full=docker.io/library/$name ;; esac
  n=$((n+1)); f="$w/images/$(printf '%02d' $n)-$(basename "$full").tar"
  docker exec guest-build-dind docker pull -q --platform linux/amd64 "$full@$dig" >/dev/null
  docker exec guest-build-dind docker save -o /out.tar "$full@$dig"
  docker cp guest-build-dind:/out.tar "$f.raw"
  docker exec guest-build-dind rm -f /out.tar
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
