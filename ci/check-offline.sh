#!/usr/bin/env bash
# The check of STEGO's CI image inside it, as ci/check-image.sh starts it: as uid 65532, with a read-only root, no
# network, the tree in /work/stego (the working folder) and Lathe in /work/lathe. It checks the tools, loads the seeds
# (ci/seed-caches.sh), and then resolves every dependency of the checks with no network: the Go modules of the four
# modules and the two examples, govulncheck, the npm installs of setup, and the fill of internal/localtest, whose time
# it prints. Any download it would need fails here.
set -euo pipefail

echo "== tools"
go version | grep -F "go1.26.12 linux/$ARCH"
case "$ARCH" in
	amd64) test "${STEGO_TEST_PINNED_GO:-}" = /opt/go/bin/go ;;
	arm64) test -z "${STEGO_TEST_PINNED_GO:-}" ;;
esac
node --version | grep -x v24.18.1
npm --version
python3 -c "import yaml"
git --version
# ssh-keygen: the fill sign-off tests of cmd/stego (TestBuildRefusesUnqualifiedFill and the others) make SSH keys and
# sign and verify with it.
command -v ssh-keygen
# As the checks' uid (65532), ssh-keygen finds its user and makes a key (it exits 255 for a uid with no passwd entry).
ssh-keygen -q -t ed25519 -N '' -C check-image -f "$TMPDIR/check-image-key"
rm -f "$TMPDIR/check-image-key" "$TMPDIR/check-image-key.pub"
# gpg, gpgv and gpgconf as the checks' uid, in a GNUPGHOME of their own as the tests make (HOME is not used): a key, a
# detached signature, gpgv's check of it against the exported key, and the agent stopped.
gnupg_home="$(mktemp -d "$TMPDIR/check-image-gnupg.XXXXXX")"
GNUPGHOME="$gnupg_home" gpg --batch --passphrase '' --quick-gen-key 'check-image <check-image@example.com>' ed25519 sign never
echo check-image > "$gnupg_home/data"
GNUPGHOME="$gnupg_home" gpg --batch --pinentry-mode loopback --passphrase '' -u check-image@example.com \
  --detach-sign -o "$gnupg_home/data.sig" "$gnupg_home/data"
GNUPGHOME="$gnupg_home" gpg --batch --export check-image@example.com > "$gnupg_home/keyring.gpg"
gpgv --homedir "$gnupg_home" --keyring "$gnupg_home/keyring.gpg" "$gnupg_home/data.sig" "$gnupg_home/data"
GNUPGHOME="$gnupg_home" gpgconf --kill gpg-agent
rm -rf "$gnupg_home"
# strace as fleet_test runs it, under the container's default seccomp profile: it follows a child and records its
# execve.
strace -f -qq -e trace=execve,socket,connect -o "$TMPDIR/check-image-trace" sh -c true
grep -q 'execve(' "$TMPDIR/check-image-trace"
rm -f "$TMPDIR/check-image-trace"
# jq, as the gate tests' workflow steps run it.
test "$(printf '{"a":[1,2]}' | jq -r '.a | map(tostring) | join(" ")')" = "1 2"
gcc --version | head -1
govulncheck -version
test "$(buf --version)" = "$(sed -n 's/^version //p' internal/registry/buf.pin)"
test "$(id -u)" = 65532
touch "$HOME/writable"

# Test the hub path with a fresh job folder. Keep the ordinary copy
# and all its offline checks below. The image has a read-only root.
echo "== hub cache, offline"
(
	work="$(mktemp -d "$TMPDIR/hub-cache.XXXXXX")"
	export GOCACHE="$work/go-build" GOMODCACHE="$work/gomod" GOPATH="$work/go"
	export STEGO_TEST_RUNS="$work" npm_config_cache="$work/npm"
	SDLC_RUNNER=1 STEGO_IMAGE_CACHE=1 sh ci/seed-caches.sh
	# An exported archive must resolve to the image. Go must still
	# have a private, writable index and private module metadata.
	archive="$(GOWORK=off GOPROXY=off go list -C registry/runtime -mod=readonly -export -f '{{.Export}}' net/http)"
	test -L "$archive"
	test -r "$archive"
	case "$(readlink "$archive")" in
		/opt/stego-seed/go-build/*-d) ;;
		*) echo "Unexpected compiler archive" >&2; exit 1 ;;
	esac
	test -w "$GOCACHE"
	for dir in "$GOMODCACHE" "$work/localtest-modules"; do
		zip="$(find "$dir/cache/download" -type l -name '*.zip' -print -quit)"
		test -r "$zip"
		test -f "${zip}hash"
		test -w "${zip}hash"
		test ! -L "${zip}hash"
	done
	index_link="$(find "$GOCACHE" -type l ! -name '*-d' -print -quit)"
	if [ -n "$index_link" ]; then
		echo "The compiler index must be private" >&2
		exit 1
	fi
)

echo "== seeds"
sh ci/seed-caches.sh

# Probe with the same cache locations and flags as the hub. With an
# empty or incompatible cache the -x log would show a compiler command.
echo "== Go compiler artifacts, offline"
test -d /opt/stego-seed/go-build
test -w "$(go env GOCACHE)"
for flags in "" -trimpath -race; do
	GOWORK=off GOPROXY=off go build -C registry/runtime -mod=readonly -x $flags \
		-o /dev/null net/http github.com/jackc/pgx/v5 2>"$TMPDIR/compiler.log" ||
		{ cat "$TMPDIR/compiler.log"; exit 1; }
	if grep -Eq '/compile[[:space:]].*-p (net/http|github.com/jackc/pgx/v5) ' "$TMPDIR/compiler.log"; then
		echo "Missing compiler artifacts for go build $flags" >&2
		cat "$TMPDIR/compiler.log" >&2
		exit 1
	fi
done
echo "== Go modules, offline"
export GOWORK=off GOPROXY=off
for module in . internal/assure cmd/assure registry/runtime; do
	(cd "$module" && go mod download && go mod verify && go list -mod=readonly -deps -test ./... >/dev/null)
	echo "resolved $module"
done
# The examples take registry/runtime from the tree (scripts/runtime-workspace.sh), as their pin can name a runtime
# version that is not released yet.
for module in examples/user-management examples/user-management-rhsso; do
	scripts/runtime-workspace.sh "$module" "$TMPDIR/examples.work"
	(cd "$module" && GOWORK="$TMPDIR/examples.work" go mod download &&
		GOWORK="$TMPDIR/examples.work" go list -mod=readonly -deps -test ./... >/dev/null)
	echo "resolved $module"
done
# go run pkg@version also asks the proxy for the module's deprecation (its latest version); offline, the seeded
# download folder answers as the proxy.
GOPROXY="file://$(go env GOMODCACHE)/cache/download" go run golang.org/x/vuln/cmd/govulncheck@v1.4.0 -version

echo "== npm, offline"
(cd ../lathe/lathe && npm ci --offline --ignore-scripts --no-audit --no-fund && ./node_modules/.bin/tsc -p tsconfig.build.json)
npm ci --offline --ignore-scripts --no-audit --no-fund
npm ci --offline --prefix internal/generator/typescriptsdk/testdata --ignore-scripts --no-audit --no-fund
npm ci --offline --prefix internal/generator/browsertelemetry/testdata --ignore-scripts --no-audit --no-fund

echo "== localtest fill, offline"
# The fill takes proxy.golang.org when GOPROXY is off; with no network, a module that the seed lacks fails it.
unset GOPROXY
# The subtest's time on its PASS line is the fill's: the fill runs in it (RequireModules), and the build of the test
# binary is before it. A run that matches no test is no pass.
start="$(date +%s)"
go test -count=1 -mod=readonly -timeout=20m -v -run '^TestModuleCacheTakesOnlyCheckedModules$/ST-STD-LOCAL-R03-T10' \
	./internal/localtest 2>&1 | tee "$TMPDIR/localtest.log"
grep -F -- '--- PASS: TestModuleCacheTakesOnlyCheckedModules/ST-STD-LOCAL-R03-T10' "$TMPDIR/localtest.log"
echo "localtest: $(($(date +%s) - start)) s with the build of the test binary"
