#!/bin/sh
# Install the pinned Buf binary as <folder>/buf: sh ci/install-buf.sh <folder>. The pin is internal/registry/buf.pin
# (BUF_PIN names another path, for the CI image): its version, and the sha256 of the release asset buf-<platform> of
# each platform. stego registry release and declare-slot run this binary on slot contracts (ST-SUP-INV14) and refuse
# any other buf. The setup step of sdlc.yaml and ci/Containerfile install it with this script.
#
# A buf already at <folder>/buf with the pinned sha256 is kept. Else the asset is downloaded from Buf's GitHub
# release, checked against the pinned sha256, and only then moved into place.
#
# One network fault must not fail a CI run (Proof run 49887781004: a 504 from GitHub, curl exit 22 in three parts). So
# curl tries the download up to five times, on any error (--retry-all-errors: also an HTTP error such as a 504), with
# 3 seconds between tries, and each try has its own limits: 20 seconds to connect and 180 seconds in all. A retry
# starts the file again from the start. The sha256 check below is the same for any try: it reads the final file.
set -eu

folder="${1:?usage: sh ci/install-buf.sh <folder>}"
pin="${BUF_PIN:-$(dirname "$0")/../internal/registry/buf.pin}"
version="$(sed -n 's/^version \([0-9][0-9.]*\)$/\1/p' "$pin")"
case "$(uname -s)-$(uname -m)" in
	Linux-x86_64 | Linux-amd64) platform=Linux-x86_64 ;;
	Linux-aarch64 | Linux-arm64) platform=Linux-aarch64 ;;
	Darwin-x86_64) platform=Darwin-x86_64 ;;
	Darwin-arm64) platform=Darwin-arm64 ;;
	*) echo "install-buf: $pin pins no Buf for $(uname -s)-$(uname -m)" >&2; exit 1 ;;
esac
sum="$(sed -n "s/^sha256 $platform \([0-9a-f]\{64\}\)$/\1/p" "$pin")"
if [ -z "$version" ] || [ -z "$sum" ]; then
	echo "install-buf: $pin holds no version or no sha256 of buf-$platform" >&2
	exit 1
fi

sha256() {
	if command -v sha256sum >/dev/null 2>&1; then sha256sum "$1"; else shasum -a 256 "$1"; fi | cut -d ' ' -f 1
}

mkdir -p "$folder"
if [ -f "$folder/buf" ] && [ "$(sha256 "$folder/buf")" = "$sum" ]; then
	echo "install-buf: $folder/buf is Buf $version (buf-$platform, sha256 $sum)"
	exit 0
fi
download="$(mktemp "$folder/.buf.XXXXXX")"
trap 'rm -f "$download"' EXIT
curl --fail --silent --show-error --location --proto '=https' --tlsv1.2 \
	--retry 4 --retry-all-errors --retry-delay 3 --connect-timeout 20 --max-time 180 --output "$download" \
	"https://github.com/bufbuild/buf/releases/download/v$version/buf-$platform"
got="$(sha256 "$download")"
if [ "$got" != "$sum" ]; then
	echo "install-buf: buf-$platform $version has the sha256 $got, not the pinned $sum" >&2
	exit 1
fi
chmod 0755 "$download"
mv -f "$download" "$folder/buf"
trap - EXIT
test "$("$folder/buf" --version)" = "$version"
echo "install-buf: installed Buf $version as $folder/buf (buf-$platform, sha256 $sum)"
