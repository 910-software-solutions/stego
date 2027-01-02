// Package localtest gives the tests of one test binary of the root module the local services and the module cache
// that ST-STD-LOCAL asks for. It is test support: only tests and their tools import it, and no generated code does.
//
// A package's TestMain calls Main. A test then calls PostgresDSN for the superuser URL of a local PostgreSQL server,
// and GoEnv for the environment of a go command in a generated module.
//
// PostgreSQL (ST-STD-LOCAL-R04): the server is the one that STEGO_TEST_POSTGRES_DSN names, a superuser URL, when the
// variable is set, as CI sets it for its job service; else one container of PostgresImage per test binary, which the
// first test that needs it starts and which Main removes when the tests end. The container runs with podman when
// podman is on PATH and can start it, else with docker: as the image's own unprivileged user, with no capabilities
// and no new privileges, with 2 GiB of memory, two CPUs and at most 1024 processes, its data on a tmpfs, published on
// 127.0.0.1 at a free port only, and with a time limit (the binary's -test.timeout and one minute, else one hour). A
// reaper process in a process group of its own removes it when the test binary is killed (ST-STD-LOCAL-R05), as the
// reaper of the runtime module's pgtest does. When neither podman nor docker is on PATH, each test that needs the
// server fails with the reason: a missing result is not a pass. OwnPostgresDSN starts a container of the same image
// for one test alone, whatever the variable names, for a test that changes the settings of the whole server.
//
// SpiceDB (ST-STD-LOCAL-R04): SpiceDB starts one container of SpiceDBImage for each test that calls it, with podman
// first and docker next, as the PostgreSQL container does: as the image's own unprivileged user (65532), with no
// capabilities and no new privileges, with 512 MiB of memory, one CPU and at most 512 processes, published on
// 127.0.0.1 at a free port only. The check of the generated file service, which writes and removes the relationships of
// 4,000 rows, used 213 MiB (docker stats), and SpiceDB refuses requests when its memory is nearly full. The image holds only the spicedb and grpc_health_probe programs, so it has no timeout
// program for an entrypoint. Its time limit is the --timeout of podman, and for both tools the reaper, which removes
// the container when the time limit ends. The cleanup of the test, Main and the reaper remove it (ST-STD-LOCAL-R05).
// When neither podman nor docker is on PATH, the test fails with the reason.
//
// Modules (ST-STD-LOCAL-R03): localtest keeps a module cache of its own, apart from the GOMODCACHE of the developer,
// which other tools and tests fill with modules that no sum database checked. It is the folder localtest-modules in
// STEGO_TEST_RUNS when that variable names a folder, else in the user cache folder (os.UserCacheDir); never in the
// shared GOMODCACHE and never in the temporary folder. The first call of GoEnv fills it, once per test binary, with each
// module that testdata/modules, testdata/modules-other and the build of ./cmd/stego need: through the module proxy
// of the environment, with the sum database sum.golang.org on and GONOSUMDB, GOPRIVATE, GONOPROXY, GOINSECURE and
// GOSUMDB set, not read from the environment or the go env file, so the go command checks each module against go.sum
// or the sum database before it writes it. Each go command of a generated module then has that cache as its
// GOMODCACHE and its download folder as its only module proxy (GOPROXY=file://...,off), with no sum database
// (GOSUMDB=off, as no host can be reached), no private or insecure module and no version control, so it reaches no
// host. CheckSums is the second check: after a go mod tidy of a generated module, it fails the test when the module's
// go.sum holds a line that the go.sum files of testdata and of the root module do not hold. The fill checks of stego
// (internal/fill) take the same checked lines as their sum database in a test (TestModuleSources), so they reach no
// host either.
package localtest

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"net"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"golang.org/x/mod/modfile"
	"golang.org/x/mod/module"
	"golang.org/x/mod/sumdb/dirhash"
)

// PostgresImage is the pinned PostgreSQL server image: postgres:18.6-alpine, by the digest of the image that the CI job
// services of STEGO run.
const PostgresImage = "docker.io/library/postgres@sha256:d3e1620b530c944afa6e887d22eb899824da68e19c52024bf98f5220c88a65b2"

// PostgresVersion is one PostgreSQL server of the version tests of the provisioning lifecycle: the variable that
// gives its superuser URL, its pinned image and the initdb arguments that give it its own server settings.
type PostgresVersion struct{ Variable, Image, InitdbArgs string }

// postgresVersions are the servers of the version tests (ST-SUP-RC19-OC18-T01, T03, ST-SUP-Q229): PostgreSQL 16 and
// the newest major version, with data checksums on and off, and PostgreSQL 15, which the lifecycle refuses. Each
// image is the alpine image of its version by digest, the image of the services of the postgres-provisioning CI job.
// The list is an array that no other package can change: PostgresVersions gives a copy (sec-45 L2).
var postgresVersions = [...]PostgresVersion{
	{Variable: "STEGO_TEST_POSTGRES16_DSN", InitdbArgs: "--data-checksums", // postgres:16.16-alpine
		Image: "docker.io/library/postgres@sha256:f2f98726820d0342055351c6e9d36e705f5bfffb3dd53ff556325114b08afb6d"},
	{Variable: "STEGO_TEST_POSTGRES_NEWEST_DSN", InitdbArgs: "--no-data-checksums", // postgres:19.0-alpine
		Image: "docker.io/library/postgres@sha256:cac45fb483caee3668946088a1c0532db89d5285c28dbfeac889b4068296e06f"},
	{Variable: "STEGO_TEST_POSTGRES15_DSN", // postgres:15.20-alpine
		Image: "docker.io/library/postgres@sha256:e18480a22d6e48f4d816a6696769b1ec09ac73a824c5649e49c7d8b684913f3d"},
}

// PostgresVersions gives a copy of the servers of the version tests. A change to the copy changes no server that
// PostgresVersionsEnv starts.
func PostgresVersions() []PostgresVersion {
	return append([]PostgresVersion(nil), postgresVersions[:]...)
}

// pinnedPostgres is the form of each image of the version tests: the official PostgreSQL image, by digest only.
var pinnedPostgres = regexp.MustCompile(`^docker\.io/library/postgres@sha256:[0-9a-f]{64}$`)

// checkPostgresVersions refuses a list that gives other than the three fixed variables, each one time, an image
// that is not pinned by digest, or other initdb arguments. The environment entries of PostgresVersionsEnv are then
// only server addresses (the inner-go allow-list trusts this), and each container is of a pinned image.
func checkPostgresVersions(versions []PostgresVersion) error {
	variables := map[string]bool{"STEGO_TEST_POSTGRES16_DSN": false, "STEGO_TEST_POSTGRES_NEWEST_DSN": false, "STEGO_TEST_POSTGRES15_DSN": false}
	for _, version := range versions {
		if seen, fixed := variables[version.Variable]; !fixed || seen {
			return fmt.Errorf("the version tests give the variable %q, which is not one of the fixed names, or give it two times", version.Variable)
		}
		variables[version.Variable] = true
		if !pinnedPostgres.MatchString(version.Image) {
			return fmt.Errorf("the image %q of %s is not the PostgreSQL image by digest", version.Image, version.Variable)
		}
		if version.InitdbArgs != "" && version.InitdbArgs != "--data-checksums" && version.InitdbArgs != "--no-data-checksums" {
			return fmt.Errorf("the initdb arguments %q of %s are not a data checksums setting", version.InitdbArgs, version.Variable)
		}
	}
	for variable, seen := range variables {
		if !seen {
			return fmt.Errorf("the version tests do not give the variable %s", variable)
		}
	}
	return nil
}

// SpiceDBImage is the pinned SpiceDB image of the local stand-in: version 1.57.0 at its digest, the image of the
// runtime's own SpiceDB tests.
const SpiceDBImage = "authzed/spicedb:v1.57.1@sha256:9ea6df2d3cca23ed63aa7205639cf6babaaf1dc9a264ffb1f50c6455658fd6ba"

const (
	// PostgresVariable names an existing server, a superuser URL; when it is set, no container starts.
	PostgresVariable = "STEGO_TEST_POSTGRES_DSN"
	// startLimit is the time the container has to pull its image and become ready.
	startLimit = 3 * time.Minute
	// defaultLife is the time limit of the container when the test binary has no -test.timeout.
	defaultLife = time.Hour
)

var (
	postgresOnce sync.Once
	dsn          string
	failWhy      string

	versionsOnce sync.Once
	versionsEnv  []string
	versionsWhy  string

	mu sync.Mutex
	// running holds each container that localtest started and did not remove yet, by its name.
	running = map[string]*started{}

	modulesOnce sync.Once
	modulesWhy  string
	// moduleCache is the module cache of localtest, and cacheProxy its download folder, as a file URL.
	moduleCache, cacheProxy string
	// goRoot is the GOROOT of the pinned go command, which the fill and each inner go command take, so a go.env of
	// another GOROOT cannot set a setting that the environment leaves empty (pinnedRoot).
	goRoot string
)

// checkedSumsFile is the file in the module cache of localtest that holds the go.sum lines that its last fill checked.
const checkedSumsFile = "checked-sums.txt"

// Main runs the tests of m, removes each container that a test started, if any, and gives the exit code
// for os.Exit. When a test changed the global Git configuration of the environment (globalGitConfigs), Main names
// the file on standard error and gives 1: a test that runs git config --global sets GIT_CONFIG_GLOBAL to a file of
// its own, as GIT_CONFIG_GLOBAL of the environment wins over HOME and XDG_CONFIG_HOME. It watches no signal: tests
// of the root module send SIGINT and SIGTERM to their own process, as the interrupt tests of stego build download
// do, and a handler would end the binary. A binary that a signal ends is covered by the reaper of the container, in
// its own process group, and by the time limit of the container.
//
//	func TestMain(m *testing.M) { os.Exit(localtest.Main(m)) }
func Main(m *testing.M) int {
	before := readGitConfigs()
	code := m.Run()
	remove()
	if emptyDir != "" {
		_ = os.RemoveAll(emptyDir)
	}
	if sourcesDir != "" {
		_ = os.RemoveAll(sourcesDir)
	}
	for name, state := range before {
		if readGitConfig(name) != state {
			fmt.Fprintln(os.Stderr, "localtest: a test changed the global Git configuration "+name+"; a test that runs git config --global must set GIT_CONFIG_GLOBAL to a file of its own")
			code = 1
		}
	}
	return code
}

// globalGitConfigs gives the files that git config --global reads and writes in the environment of the test binary:
// the file that GIT_CONFIG_GLOBAL names when it is set, else ~/.gitconfig and the git/config file of
// XDG_CONFIG_HOME, or of ~/.config when XDG_CONFIG_HOME is not set.
func globalGitConfigs() []string {
	if name := os.Getenv("GIT_CONFIG_GLOBAL"); name != "" {
		return []string{name}
	}
	var names []string
	home, _ := os.UserHomeDir()
	if home != "" {
		names = append(names, filepath.Join(home, ".gitconfig"))
	}
	if xdg := os.Getenv("XDG_CONFIG_HOME"); xdg != "" {
		names = append(names, filepath.Join(xdg, "git", "config"))
	} else if home != "" {
		names = append(names, filepath.Join(home, ".config", "git", "config"))
	}
	return names
}

// readGitConfigs gives the state of each file of globalGitConfigs, by its name.
func readGitConfigs() map[string]string {
	states := map[string]string{}
	for _, name := range globalGitConfigs() {
		states[name] = readGitConfig(name)
	}
	return states
}

// readGitConfig gives the state of the file name: the SHA-256 of its bytes, "absent" when it does not exist, or the
// error that stopped the read, so a file that becomes readable or unreadable is a change too.
func readGitConfig(name string) string {
	data, err := os.ReadFile(name)
	if errors.Is(err, fs.ErrNotExist) {
		return "absent"
	}
	if err != nil {
		return "error: " + err.Error()
	}
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

// MainModules is Main for a package whose tests run go commands with GoEnv: it fills the module cache of localtest
// first, and when that fails it runs no test, names the reason on standard error and gives 1, so no test of the
// binary runs a go command without the checked cache (security review of PR #510, L4).
//
//	func TestMain(m *testing.M) { os.Exit(localtest.MainModules(m)) }
func MainModules(m *testing.M) int {
	modulesOnce.Do(downloadModules)
	if modulesWhy != "" {
		fmt.Fprintln(os.Stderr, "localtest: the module cache cannot be used, so no test runs: "+modulesWhy)
		return 1
	}
	return Main(m)
}

// PostgresDSN gives the superuser URL of the local server, and starts the container the first time a test of the
// binary asks. It fails the test with the reason when the server cannot start.
func PostgresDSN(t testing.TB) string {
	t.Helper()
	postgresOnce.Do(startPostgres)
	if dsn == "" {
		t.Fatal("localtest: " + failWhy)
	}
	return dsn
}

// PostgresEnv gives the environment entries that hand the local server to the tests of a generated module: the
// superuser URL in STEGO_TEST_POSTGRES_DSN, and STEGO_REQUIRE_POSTGRES=1, so that such a test fails, never skips,
// when it finds no server. It starts the server as PostgresDSN does.
func PostgresEnv(t testing.TB) []string {
	t.Helper()
	return []string{PostgresVariable + "=" + PostgresDSN(t), "STEGO_REQUIRE_POSTGRES=1"}
}

// startPostgres finds the server: the variable, else a new container. It sets dsn, or failWhy.
func startPostgres() {
	if v := os.Getenv(PostgresVariable); v != "" {
		if u, err := url.Parse(v); err != nil || (u.Scheme != "postgres" && u.Scheme != "postgresql") {
			failWhy = PostgresVariable + " must be a postgres:// URL"
			return
		}
		dsn = v
		return
	}
	found := containerTools()
	if len(found) == 0 {
		failWhy = "neither podman nor docker is on PATH, so the PostgreSQL container of the test cannot start; install one, or set " +
			PostgresVariable + " to a local server"
		return
	}
	// podman comes first. When it is there but cannot start the container, as a rootless podman without the cgroup
	// controllers for the limits cannot, docker is tried next.
	var errs []string
	for _, path := range found {
		got, name, err := runPostgres(path)
		if err == nil {
			dsn = got
			return
		}
		removeContainer(name)
		errs = append(errs, err.Error())
	}
	failWhy = "start the PostgreSQL container: " + strings.Join(errs, "; then: ")
}

// OwnPostgresDSN starts a container of PostgresImage for the test alone and gives the superuser URL of its server,
// whatever STEGO_TEST_POSTGRES_DSN names: for a test that changes the settings of the whole server, as a check that
// turns TLS on with ALTER SYSTEM does, so that no other test sees the change and such tests need not run one at a
// time. The container runs as the container of PostgresDSN does (podman first, then docker; unprivileged, limited,
// with a time limit and a reaper), with the smaller memory of ownSize. The cleanup of the test removes it, and Main
// does when the test does not end. It fails the test with the reason when the server cannot start, also when
// neither podman nor docker is on PATH: a missing result is not a pass.
func OwnPostgresDSN(t testing.TB) string {
	t.Helper()
	found := containerTools()
	if len(found) == 0 {
		t.Fatal("localtest: neither podman nor docker is on PATH, so the PostgreSQL container of the test cannot start; install one")
	}
	var errs []string
	for _, path := range found {
		got, name, err := runOwnPostgres(path)
		if name != "" {
			t.Cleanup(func() { removeContainer(name) })
		}
		if err == nil {
			return got
		}
		removeContainer(name)
		errs = append(errs, err.Error())
	}
	t.Fatal("localtest: start the PostgreSQL container of the test: " + strings.Join(errs, "; then: "))
	return ""
}

// PostgresVersionsEnv gives the environment entries that hand the servers of postgresVersions to the tests of a
// generated module, and STEGO_REQUIRE_POSTGRES_VERSIONS=1, so that such a test fails, never skips, when it finds no
// server. A variable that is set names an existing server, and no container starts for it; for each other one, a
// container of its image starts the first time a test of the binary asks. It fails the test with the reason when a
// server cannot start.
func PostgresVersionsEnv(t testing.TB) []string {
	t.Helper()
	versionsOnce.Do(func() { versionsEnv, versionsWhy = startPostgresVersions(postgresVersions[:]) })
	if versionsWhy != "" {
		t.Fatal("localtest: " + versionsWhy)
	}
	return versionsEnv
}

// startPostgresVersions finds or starts each server of the versions after checkPostgresVersions accepts them. It
// gives the environment entries, or the reason why there are none.
func startPostgresVersions(versions []PostgresVersion) ([]string, string) {
	if err := checkPostgresVersions(versions); err != nil {
		return nil, err.Error()
	}
	env := []string{"STEGO_REQUIRE_POSTGRES_VERSIONS=1"}
	for _, version := range versions {
		if value := os.Getenv(version.Variable); value != "" {
			if u, err := url.Parse(value); err != nil || (u.Scheme != "postgres" && u.Scheme != "postgresql") {
				return nil, version.Variable + " must be a postgres:// URL"
			}
			env = append(env, version.Variable+"="+value)
			continue
		}
		found := containerTools()
		if len(found) == 0 {
			return nil, "neither podman nor docker is on PATH, so the PostgreSQL container of the test cannot start; install one, or set " +
				version.Variable + " to a local server"
		}
		var errs []string
		got := ""
		for _, path := range found {
			value, name, err := runPostgresImage(path, version.Image, version.InitdbArgs)
			if err == nil {
				got = value
				break
			}
			removeContainer(name)
			errs = append(errs, err.Error())
		}
		if got == "" {
			return nil, "start the PostgreSQL container of " + version.Variable + ": " + strings.Join(errs, "; then: ")
		}
		env = append(env, version.Variable+"="+got)
	}
	return env, ""
}

// runPostgres starts the container of PostgresImage with the tool, as runPostgresImage does.
func runPostgres(path string) (string, string, error) {
	return runPostgresImage(path, PostgresImage, "")
}

// GlibcPostgresImage is the PostgreSQL server of the job of the runner: pgvector/pgvector of PostgreSQL 18.6 on
// Debian, by digest, whose databases have the glibc locale en_US.utf8 of the libc provider. In that locale one compare
// of two long texts of rare characters costs seconds of CPU, which a test of the code-point order of text measures.
const GlibcPostgresImage = "docker.io/pgvector/pgvector@sha256:c29f30688a9ad961691bdf0ec1650717cc132a5814619d80f80463d6e4c42e47"

// GlibcPostgresVariable names a running server of a glibc locale in place of the container of GlibcPostgresImage.
const GlibcPostgresVariable = "STEGO_TEST_GLIBC_POSTGRES_DSN"

// glibcCPUs is the CPU of the container of GlibcPostgresImage: 0.4 of one CPU, so a statement whose compares of text
// cost seconds runs past a time limit of a test that a statement of the C collation stays far under.
const glibcCPUs = "0.4"

// glibcSize is the container of GlibcPostgresImage: the size of the shared server, the user postgres of the Debian
// image (999) and glibcCPUs.
var glibcSize = postgresSize{memory: "2g", data: "1536m", owner: "999:999", cpus: glibcCPUs}

var (
	glibcOnce sync.Once
	glibcDSN  string
	glibcWhy  string
)

// GlibcPostgresEnv gives the environment entries that hand a server of a glibc locale to the tests of a generated
// module: its superuser URL in GlibcPostgresVariable. When the variable is set, it names the server and no
// container starts; else a container of GlibcPostgresImage starts the first time a test of the binary asks, with
// 0.4 of one CPU. It fails the test with the reason when the server cannot start.
func GlibcPostgresEnv(t testing.TB) []string {
	t.Helper()
	return []string{GlibcPostgresVariable + "=" + GlibcPostgresDSN(t)}
}

// GlibcPostgresDSN gives the superuser URL of the server of a glibc locale that GlibcPostgresEnv hands out: the value of
// GlibcPostgresVariable when it is set, else the server of a container of GlibcPostgresImage that it starts the first
// time a test of the binary asks. A test that gives it to an inner go command writes the entry as
// "STEGO_TEST_GLIBC_POSTGRES_DSN=" + GlibcPostgresDSN(t), a form that the scan of ST-STD-LOCAL-R03 reads.
func GlibcPostgresDSN(t testing.TB) string {
	t.Helper()
	glibcOnce.Do(func() {
		if v := os.Getenv(GlibcPostgresVariable); v != "" {
			if u, err := url.Parse(v); err != nil || (u.Scheme != "postgres" && u.Scheme != "postgresql") {
				glibcWhy = GlibcPostgresVariable + " must be a postgres:// URL"
				return
			}
			glibcDSN = v
			return
		}
		found := containerTools()
		if len(found) == 0 {
			glibcWhy = "neither podman nor docker is on PATH, so the PostgreSQL container of a glibc locale cannot start; install one, or set " +
				GlibcPostgresVariable + " to a local server"
			return
		}
		var errs []string
		for _, path := range found {
			// The user of the image is postgres, 999 in the Debian image.
			got, name, err := runPostgresSized(path, GlibcPostgresImage, "", glibcSize)
			if err == nil {
				glibcDSN = got
				return
			}
			removeContainer(name)
			errs = append(errs, err.Error())
		}
		glibcWhy = "start the PostgreSQL container of a glibc locale: " + strings.Join(errs, "; then: ")
	})
	if glibcDSN == "" {
		t.Fatal("localtest: " + glibcWhy)
	}
	return glibcDSN
}

// postgresSize is the memory of a PostgreSQL container: its memory limit, the size of its data tmpfs and the
// shared_buffers of its server.
type postgresSize struct {
	memory, data, sharedBuffers string
	// owner is the user of the image as uid:gid, and cpus the CPUs of the container; empty for the alpine image of
	// postgres (70:70) and 2 CPUs.
	owner, cpus string
}

// user gives the user of the image of the container of size.
func (s postgresSize) user() string {
	if s.owner == "" {
		return "70:70"
	}
	return s.owner
}

// cpu gives the CPUs of the container of size.
func (s postgresSize) cpu() string {
	if s.cpus == "" {
		return "2"
	}
	return s.cpus
}

// sharedSize is the size of the container that PostgresDSN and PostgresVersionsEnv start, which the tests of a binary
// share: shared_buffers is the server's default.
var sharedSize = postgresSize{memory: "2g", data: "1536m"}

// ownSize is the size of a container of OwnPostgresDSN, which one test alone uses: small, so that the five TLS checks
// of internal/compiler and the shared server fit in the memory of a CI machine at once. Measured with the limits of
// sharedSize (WI 01a2822d), the data of a TLS check peaked at 65 MB and its container at 206 MiB (docker stats, which
// counts the tmpfs pages): the tmpfs and the memory limit hold that with room to spare.
var ownSize = postgresSize{memory: "512m", data: "256m", sharedBuffers: "128MB"}

// runOwnPostgres starts the container of PostgresImage with the tool for one test, with ownSize.
func runOwnPostgres(path string) (string, string, error) {
	return runPostgresSized(path, PostgresImage, "", ownSize)
}

// runPostgresImage starts the container of the image with the tool, with initdbArgs after the authentication
// arguments of initdb, waits until the server accepts TCP connections inside it, and gives the superuser URL on the
// published port and the name of the container.
func runPostgresImage(path, image, initdbArgs string) (string, string, error) {
	return runPostgresSized(path, image, initdbArgs, sharedSize)
}

// runPostgresSized is runPostgresImage with the memory limit, the data tmpfs and the shared_buffers of size.
func runPostgresSized(path, image, initdbArgs string, size postgresSize) (string, string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), startLimit)
	defer cancel()
	password := suffix() + suffix()
	life := lifeLimit()
	name := fmt.Sprintf("stego-localtest-pg-%d-%s", os.Getpid(), suffix())
	// The image's user postgres (uid 70 in the alpine image) owns its data on the tmpfs; the tmpfs folders are open
	// to it with the sticky bit, as the image's own folders are.
	args := []string{"run", "--detach", "--rm", "--name", name,
		"--user", size.user(), "--cap-drop", "ALL", "--security-opt", "no-new-privileges",
		"--memory", size.memory, "--cpus", size.cpu(), "--pids-limit", "1024", "--shm-size", "256m",
		"--tmpfs", "/var/lib/postgresql:rw,size=" + size.data + ",mode=1777",
		"--tmpfs", "/var/run/postgresql:rw,size=8m,mode=1777",
		"--publish", "127.0.0.1::5432",
		// The password is in the environment of the tool, not in its arguments, which any local user can read.
		"--env", "POSTGRES_PASSWORD",
		"--env", strings.TrimSpace("POSTGRES_INITDB_ARGS=--auth-host=scram-sha-256 --auth-local=trust " + initdbArgs),
		"--entrypoint", "timeout",
		image,
		fmt.Sprintf("%ds", int(life.Seconds())), "docker-entrypoint.sh", "postgres",
		"-c", "fsync=off", "-c", "synchronous_commit=off", "-c", "full_page_writes=off", "-c", "max_connections=300"}
	if size.sharedBuffers != "" {
		args = append(args, "-c", "shared_buffers="+size.sharedBuffers)
	}
	if err := runContainer(ctx, path, name, life, append(os.Environ(), "POSTGRES_PASSWORD="+password), args); err != nil {
		return "", name, err
	}
	out, err := command(ctx, path, "port", name, "5432/tcp")
	if err != nil {
		return "", name, err
	}
	host, port, err := net.SplitHostPort(strings.TrimSpace(strings.SplitN(out, "\n", 2)[0]))
	if err != nil {
		return "", name, fmt.Errorf("read the published port from %q: %w", out, err)
	}
	// The image's entrypoint first runs a server for initdb that listens only on its socket; a TCP connection
	// inside the container reaches only the final server.
	for {
		if _, err := command(ctx, path, "exec", name, "pg_isready", "--host", "127.0.0.1", "--username", "postgres", "--timeout", "2"); err == nil {
			break
		}
		select {
		case <-ctx.Done():
			logs, _ := command(context.Background(), path, "logs", "--tail", "40", name)
			return "", name, fmt.Errorf("the server is not ready after %v; its last log lines:\n%s", startLimit, logs)
		case <-time.After(200 * time.Millisecond):
		}
	}
	u := url.URL{Scheme: "postgres", User: url.UserPassword("postgres", password), Host: net.JoinHostPort(host, port),
		Path: "/postgres", RawQuery: "sslmode=disable"}
	return u.String(), name, nil
}

// RunningSpiceDB gives the endpoint and the preshared key of a running SpiceDB server that STEGO_TEST_SPICEDB and
// STEGO_TEST_SPICEDB_KEY name in place of the container of SpiceDB, and false when STEGO_TEST_SPICEDB is empty. The
// checks send the key to it with no TLS, so it fails the test for an endpoint that is not a loopback IP address, the
// rule of the service runtime for STEGO_SPICEDB_INSECURE_LOOPBACK (security review sec-86 N1). The server serves one
// test at a time: the checks write their schemas to it, and a check that reads the schema refuses a server that held
// one before its migration job.
func RunningSpiceDB(t testing.TB) (string, string, bool) {
	t.Helper()
	endpoint := os.Getenv("STEGO_TEST_SPICEDB")
	if endpoint == "" {
		return "", "", false
	}
	host, _, err := net.SplitHostPort(endpoint)
	if ip := net.ParseIP(host); err != nil || ip == nil || !ip.IsLoopback() {
		t.Fatalf("localtest: STEGO_TEST_SPICEDB is %q, not host:port with a loopback IP address; the tests send its preshared key with no TLS", endpoint)
	}
	return endpoint, os.Getenv("STEGO_TEST_SPICEDB_KEY"), true
}

// SpiceDB starts a container of SpiceDBImage for the test and gives its gRPC endpoint, host:port on 127.0.0.1. args
// are the arguments of the spicedb program: serve-testing, or serve with a preshared key and the memory datastore. The
// cleanup of the test removes the container. SpiceDB fails the test with the reason when the container cannot start,
// also when neither podman nor docker is on PATH: a missing result is not a pass.
func SpiceDB(t testing.TB, args ...string) string {
	t.Helper()
	endpoint, name, err := startSpiceDB(args)
	if name != "" {
		t.Cleanup(func() { removeContainer(name) })
	}
	if err != nil {
		t.Fatal("localtest: " + err.Error())
	}
	return endpoint
}

// startSpiceDB starts the SpiceDB container with podman, else with docker, and gives its endpoint and its name. On an
// error, no container of it runs.
func startSpiceDB(args []string) (string, string, error) {
	found := containerTools()
	if len(found) == 0 {
		return "", "", errors.New("neither podman nor docker is on PATH, so the SpiceDB container of the test cannot start; install one")
	}
	var errs []string
	for _, path := range found {
		endpoint, name, err := runSpiceDB(path, args)
		if err == nil {
			return endpoint, name, nil
		}
		removeContainer(name)
		errs = append(errs, err.Error())
	}
	return "", "", errors.New("start the SpiceDB container: " + strings.Join(errs, "; then: "))
}

// spiceDBArguments gives the arguments of the run of the SpiceDB container name with the tool path, with the time
// limit life, for the arguments args of the spicedb program.
func spiceDBArguments(path, name string, life time.Duration, args []string) []string {
	run := []string{"run", "--detach", "--rm", "--name", name,
		"--user", "65532:65532", "--cap-drop", "ALL", "--security-opt", "no-new-privileges",
		"--memory", "512m", "--cpus", "1", "--pids-limit", "512", "--stop-timeout", "1",
		"--publish", "127.0.0.1::50051"}
	// The image has no timeout program; podman ends the container itself at the time limit. For docker, the reaper
	// holds the time limit.
	if filepath.Base(path) == "podman" {
		run = append(run, "--timeout", fmt.Sprintf("%d", int(life.Seconds())))
	}
	return append(append(run, SpiceDBImage), args...)
}

// runSpiceDB starts the SpiceDB container with the tool, and gives the endpoint that it publishes and its name.
func runSpiceDB(path string, args []string) (string, string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), startLimit)
	defer cancel()
	life := lifeLimit()
	name := fmt.Sprintf("stego-localtest-spicedb-%d-%s", os.Getpid(), suffix())
	if err := runContainer(ctx, path, name, life, nil, spiceDBArguments(path, name, life, args)); err != nil {
		return "", name, err
	}
	for {
		out, err := command(ctx, path, "port", name, "50051/tcp")
		if line := strings.TrimSpace(strings.SplitN(out, "\n", 2)[0]); err == nil && line != "" {
			if _, _, err := net.SplitHostPort(line); err != nil {
				return "", name, fmt.Errorf("read the published port from %q: %w", out, err)
			}
			return line, name, nil
		}
		select {
		case <-ctx.Done():
			logs, _ := command(context.Background(), path, "logs", "--tail", "40", name)
			return "", name, fmt.Errorf("the SpiceDB container publishes no port after %v; its last log lines:\n%s", startLimit, logs)
		case <-time.After(200 * time.Millisecond):
		}
	}
}

// containerTools gives the paths of podman and docker on PATH, podman first.
func containerTools() []string {
	var found []string
	for _, name := range []string{"podman", "docker"} {
		if p, err := exec.LookPath(name); err == nil {
			found = append(found, p)
		}
	}
	return found
}

// lifeLimit is the time limit of a container: the -test.timeout of the binary and one minute, else defaultLife.
func lifeLimit() time.Duration {
	if f := flag.Lookup("test.timeout"); f != nil {
		if d, err := time.ParseDuration(f.Value.String()); err == nil && d > 0 {
			return d + time.Minute
		}
	}
	return defaultLife
}

// started is one container that localtest started: its tool, its reaper, and a channel that is closed when the run
// of the tool that creates it has ended.
type started struct {
	tool   string
	reaper *reaper
	ran    chan struct{}
}

// runContainer starts the reaper of the container name, with the time limit life, records the container, and runs
// the tool with args and the environment env (the environment of the test when env is nil).
func runContainer(ctx context.Context, path, name string, life time.Duration, env, args []string) error {
	r, err := newReaper(path, name, life)
	if err != nil {
		return fmt.Errorf("start the reaper of the container: %w", err)
	}
	c := &started{tool: path, reaper: r, ran: make(chan struct{})}
	mu.Lock()
	running[name] = c
	mu.Unlock()
	_, err = commandEnv(ctx, env, path, args...)
	close(c.ran)
	return err
}

// reaperScript removes the container $2 with the tool $1 when the test binary ends, or when the time limit of $3
// seconds ends. It reads one line from its standard input, a pipe whose write end only the test binary holds: the end
// of the binary on any path, also a kill, closes the pipe and ends the read, so no PID is watched. The line done is a
// clean exit, after which localtest removed the container itself. After any other end, it removes the container, and
// again every $4 seconds, $5 more times: a run of the tool that the binary started and that did not end before the
// binary ended can create the container after the first removal. A timer in the background removes the container at
// the time limit, also while the binary runs. At the end, the reaper stops its process group, which holds the timer,
// so it leaves no process.
const reaperScript = `( sleep "$3"; "$1" rm --force "$2" >/dev/null 2>&1 ) &
read -r line
if [ "$line" != done ]; then
	n=0
	while :; do
		"$1" rm --force "$2" >/dev/null 2>&1
		[ "$n" -ge "$5" ] && break
		n=$((n + 1))
		sleep "$4"
	done
fi
trap '' TERM
kill -TERM 0 2>/dev/null
exit 0
`

// reaperEvery and reaperTimes are the removals of the reaper after an end that is not clean: every five seconds for
// the start limit of a container.
var (
	reaperEvery = 5 * time.Second
	reaperTimes = int(startLimit / (5 * time.Second))
)

// reaper is one reaper process: the write end of the pipe that it reads, and its process ID, which is also the ID of
// its process group.
type reaper struct {
	stop *os.File
	pid  int
}

// newReaper starts the reaper of the container name of the tool path, with the time limit life, in a process group
// of its own, so that a kill of the group of the test binary, as an interrupt of the terminal sends, does not take it
// too.
func newReaper(path, name string, life time.Duration) (*reaper, error) {
	read, write, err := os.Pipe()
	if err != nil {
		return nil, err
	}
	cmd := exec.Command("sh", "-c", reaperScript, "reaper", path, name, fmt.Sprintf("%d", max(int(life.Seconds()), 1)),
		fmt.Sprintf("%d", max(int(reaperEvery.Seconds()), 1)), fmt.Sprintf("%d", reaperTimes))
	cmd.Stdin = read
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	if err := cmd.Start(); err != nil {
		_ = read.Close()
		_ = write.Close()
		return nil, err
	}
	_ = read.Close()
	go func() { _ = cmd.Wait() }()
	return &reaper{stop: write, pid: cmd.Process.Pid}, nil
}

// remove removes each container that localtest started and did not remove yet. It is safe to call more than once.
func remove() {
	mu.Lock()
	var names []string
	for name := range running {
		names = append(names, name)
	}
	mu.Unlock()
	for _, name := range names {
		removeContainer(name)
	}
}

// removeContainer removes the container name, if localtest started it, and stops its reaper. It first waits, up to
// removeWait, for the end of the run of the tool that creates the container: the SIGINT path of Main can come while a
// test starts it, and a run that ends after the removal creates the container. A removal that fails, or that did not
// wait for the end of the run, leaves the reaper, which removes the container again when the binary ends (security
// review of PR #7, N4). It is safe to call more than once, and with an empty name.
func removeContainer(name string) {
	mu.Lock()
	c := running[name]
	delete(running, name)
	mu.Unlock()
	if c == nil {
		return
	}
	ended := true
	select {
	case <-c.ran:
	case <-time.After(removeWait):
		ended = false
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	if _, err := command(ctx, c.tool, "rm", "--force", name); err != nil {
		fmt.Fprintf(os.Stderr, "localtest: remove the container %s: %v\n", name, err)
		return
	}
	if !ended {
		fmt.Fprintf(os.Stderr, "localtest: the run of the container %s did not end; its reaper removes it again when the tests end\n", name)
		return
	}
	_, _ = c.reaper.stop.WriteString("done\n")
	_ = c.reaper.stop.Close()
}

// removeWait is the time that removeContainer waits for the end of the run of a container: its start limit.
var removeWait = startLimit

// GoEnv gives the environment of a go command in a generated module, and of a stego command that runs one: the
// environment of the test with no work file, no toolchain switch, GOFLAGS cleared and the go env file not read
// (GOENV=off); the module cache of localtest as GOMODCACHE and its download folder as the only module proxy, no sum
// database, no private, insecure or direct module and no version control, as internal/fill sets them; the test module
// sources of a test build of stego (TestModuleSources); then the entries extra. The first call fills the module cache,
// once per test binary. It takes no test, so a build in a goroutine can call it: a failed fill is written to standard
// error, and RequireModules fails a test with it.
func GoEnv(extra ...string) []string {
	modulesOnce.Do(downloadModules)
	// When the module cache of localtest could not be made or filled, a go command gets no module at all: an empty
	// module cache of its own and no proxy. It never falls back to the shared GOMODCACHE, which an empty GOMODCACHE
	// would name through GOPATH (security review of PR #510, L4).
	cache, proxy := moduleCache, cacheProxy+",off"
	if modulesWhy != "" || moduleCache == "" {
		cache, proxy = emptyCache(), "off"
	}
	env := GoEnvWith(cache, proxy)
	if sourceProxy, sums, err := TestModuleSources(); err == nil {
		env = append(env, "STEGO_TEST_MODULE_PROXY="+sourceProxy, "STEGO_TEST_MODULE_SUMS="+sums)
	}
	return append(env, extra...)
}

// TestModuleSources gives the test module sources of the fill checks of stego (internal/fill UseTestModuleSources, and
// the test build of stego, go build -tags stegotestmodules, through STEGO_TEST_MODULE_PROXY and
// STEGO_TEST_MODULE_SUMS): the download folder of the module cache of localtest as a file URL, and a file of this test
// binary that holds each checked go.sum line, the lines that CheckSums takes (the go.sum files of the repository, the
// runtime pins of the shipped registry, and the lines that the fill of the cache checked against go.sum or
// sum.golang.org). A fill check then takes each module from the checked cache and each hash from the checked lines,
// and reaches no network; a module or a hash that neither gives is refused (ST-STD-LOCAL-R03-T34). It fills the cache
// as GoEnv does, and gives an error when the cache cannot be used.
func TestModuleSources() (proxy, sumsFile string, err error) {
	modulesOnce.Do(downloadModules)
	if modulesWhy != "" || moduleCache == "" {
		return "", "", errors.New("the module cache of localtest cannot be used: " + modulesWhy)
	}
	sourcesOnce.Do(writeSourceSums)
	if sourcesWhy != "" {
		return "", "", errors.New(sourcesWhy)
	}
	return cacheProxy, sourcesFile, nil
}

// writeSourceSums writes the checked go.sum lines of TestModuleSources into a new file in the temporary folder of this
// test binary, private to the user, which Main removes. The file is of this binary and this checkout: the cache is
// shared between checkouts, whose go.sum files differ. It sets sourcesFile, or sourcesWhy.
func writeSourceSums() {
	lines, err := checkedLines()
	if err != nil {
		sourcesWhy = "the checked go.sum lines of the test module sources: " + err.Error()
		return
	}
	dir, err := os.MkdirTemp("", "localtest-sums-")
	if err != nil {
		sourcesWhy = "the checked go.sum lines of the test module sources: " + err.Error()
		return
	}
	sourcesDir = dir
	sorted := slices.Sorted(maps.Keys(lines))
	name := filepath.Join(dir, "go.sum")
	if err := os.WriteFile(name, []byte(strings.Join(sorted, "\n")+"\n"), 0o600); err != nil {
		sourcesWhy = "the checked go.sum lines of the test module sources: " + err.Error()
		return
	}
	sourcesFile = name
}

var (
	sourcesOnce sync.Once
	// sourcesDir is the folder of sourcesFile, which Main removes, and sourcesWhy the reason when it was not written.
	sourcesDir, sourcesFile, sourcesWhy string
)

// GoEnvWith is the environment of GoEnv with the module cache cache and the module proxy proxy, and no fill.
func GoEnvWith(cache, proxy string) []string {
	env := []string{}
	for _, entry := range os.Environ() {
		key, _, _ := strings.Cut(entry, "=")
		if innerSettings[key] {
			continue
		}
		env = append(env, entry)
	}
	env = append(env, "GOMODCACHE="+cache, "GOPROXY="+proxy, "GOSUMDB=off", "GONOSUMDB=none", "GONOSUMCHECK=",
		"GOPRIVATE=", "GONOPROXY=none", "GOINSECURE=", "GOVCS=*:off", "GOAUTH=off", "GIT_TERMINAL_PROMPT=0", "GOENV=off",
		"GOFLAGS=", "GOWORK=off", "GOTOOLCHAIN=local")
	if goRoot != "" {
		env = append(env, "GOROOT="+goRoot)
	}
	return env
}

// fillSettings and innerGoSettings are the settings that the go command must take in effect for the fill and for an
// inner go command: go env -json gives GOENV as "" when it is off.
var (
	fillSettings = map[string]string{"GOENV": "", "GOSUMDB": "sum.golang.org", "GONOSUMDB": "", "GOPRIVATE": "", "GOINSECURE": "",
		"GOFLAGS": "", "GOTOOLCHAIN": "local", "GOWORK": "off"}
	innerGoSettings = map[string]string{"GOENV": "", "GOSUMDB": "off", "GONOSUMDB": "none", "GOPRIVATE": "", "GOINSECURE": "",
		"GONOPROXY": "none", "GOFLAGS": "", "GOTOOLCHAIN": "local", "GOWORK": "off", "GOVCS": "*:off"}
)

// pinnedRoot gives the GOROOT of the go command goTool itself: the GOROOT that it takes with no GOROOT entry in the
// environment of the test, no go env file (GOENV=off) and no toolchain switch (GOTOOLCHAIN=local), so neither a
// GOROOT nor a GOTOOLCHAIN of the go env file or of the environment can name another root. It refuses a root whose
// bin/go is not goTool (security review after the merge of PR #19, F1).
func pinnedRoot(goTool string) (string, error) {
	command := exec.Command(goTool, "env", "GOROOT")
	command.Env = ownGoEnv("GOROOT")
	out, err := command.Output()
	if err != nil {
		return "", fmt.Errorf("find the GOROOT of %s: %v", goTool, err)
	}
	root := strings.TrimSpace(string(out))
	if root == "" {
		return "", fmt.Errorf("%s gives no GOROOT", goTool)
	}
	found, err := exec.LookPath(goTool)
	if err != nil {
		return "", fmt.Errorf("find the go command %s: %v", goTool, err)
	}
	tool, err := os.Stat(found)
	if err != nil {
		return "", fmt.Errorf("read the go command %s: %v", goTool, err)
	}
	if own, err := os.Stat(filepath.Join(root, "bin", "go")); err != nil || !os.SameFile(tool, own) {
		return "", fmt.Errorf("the GOROOT %s that %s gives does not hold that go command as bin/go", root, goTool)
	}
	return root, nil
}

// ownGoEnv is the environment of the test with no entry of the names drop, no GOENV and no GOTOOLCHAIN, then
// GOENV=off and GOTOOLCHAIN=local: a go command of localtest that reads a setting reads neither the go env file nor
// another toolchain.
func ownGoEnv(drop ...string) []string {
	var env []string
	for _, entry := range os.Environ() {
		if key, _, _ := strings.Cut(entry, "="); key != "GOENV" && key != "GOTOOLCHAIN" && !slices.Contains(drop, key) {
			env = append(env, entry)
		}
	}
	return append(env, "GOENV=off", "GOTOOLCHAIN=local")
}

// checkEffective refuses the environment env when the go command goTool does not take each setting of want in effect,
// or takes a GOROOT other than goRoot. The go command reads GOROOT/go.env also with GOENV=off, and takes from it each
// setting that env leaves empty, so a setting of env alone is not enough (PR #8 builder, decided 2026-11-27).
func checkEffective(goTool string, env []string, want map[string]string) error {
	keys := []string{"GOROOT"}
	for key := range want {
		keys = append(keys, key)
	}
	slices.Sort(keys)
	command := exec.Command(goTool, append([]string{"env", "-json"}, keys...)...)
	command.Env = env
	command.Dir = os.TempDir()
	var stderr bytes.Buffer
	command.Stderr = &stderr
	out, err := command.Output()
	if err != nil {
		return fmt.Errorf("read the settings in effect with %s: %v: %s", goTool, err, stderr.Bytes())
	}
	got := map[string]string{}
	if err := json.Unmarshal(out, &got); err != nil {
		return err
	}
	if goRoot != "" && got["GOROOT"] != goRoot {
		return fmt.Errorf("the go command takes the GOROOT %s, not the GOROOT %s of the pinned go command", got["GOROOT"], goRoot)
	}
	for _, key := range keys {
		if key == "GOROOT" {
			continue
		}
		if got[key] != want[key] {
			return fmt.Errorf("the go command takes %s=%q, not %q, so a check of a module can be off", key, got[key], want[key])
		}
	}
	return nil
}

// RuntimeWorkspace gives the GOWORK entry of a go command of GoEnv in the module folder that takes the runtime library
// from this checkout's registry/runtime folder: the work file that scripts/runtime-workspace.sh writes for the folder,
// in a temporary folder of the test. Give it after the other entries of GoEnv, whose GOWORK=off it replaces. It
// fails the test unless the work file uses only the module folder and registry/runtime and replaces only the runtime
// module with registry/runtime, so the work file changes no module source but that one (ST-STD-LOCAL-R03).
func RuntimeWorkspace(t testing.TB, module string) string {
	t.Helper()
	root := filepath.Join(filepath.Dir(ModulesFolder()), "..", "..", "..")
	work := filepath.Join(t.TempDir(), "runtime.work")
	if err := runtimeWork(root, module, work); err != nil {
		t.Fatal("localtest: " + err.Error())
	}
	return "GOWORK=" + work
}

// TracingRuntimeCopy gives a copy of the telemetry runtime of this checkout, registry/runtime/tracing, as the files of
// the folder dir of a generated module, by their paths in the module, for a test that needs the unexported parts of
// the runtime, such as a span recorder in place of the provider, from code in the package. importPath is the import
// path of dir. The copy holds the packages of registry/runtime/internal that the files import, at dir/internal: a module
// outside the runtime library cannot import an internal package of it. With tests, it holds the test files and testdata
// of the package too, and the line form logline that they import.
func TracingRuntimeCopy(t testing.TB, dir, importPath string, tests bool) map[string][]byte {
	t.Helper()
	const internal = "github.com/910-software-solutions/stego/registry/runtime/internal/"
	root := filepath.Join(filepath.Dir(ModulesFolder()), "..", "..", "..", "registry", "runtime")
	source := filepath.Join(root, "tracing")
	files := map[string][]byte{}
	err := filepath.WalkDir(source, func(name string, entry fs.DirEntry, err error) error {
		if err != nil || entry.IsDir() {
			return err
		}
		relative, err := filepath.Rel(source, name)
		if err != nil {
			return err
		}
		if !tests && (strings.HasSuffix(name, "_test.go") || strings.HasPrefix(relative, "testdata"+string(filepath.Separator))) {
			return nil
		}
		data, err := os.ReadFile(name)
		if err != nil {
			return err
		}
		files[filepath.ToSlash(filepath.Join(dir, relative))] = bytes.ReplaceAll(data, []byte(`"`+internal), []byte(`"`+importPath+`/internal/`))
		return nil
	})
	if err != nil {
		t.Fatal("localtest: copy the telemetry runtime: " + err.Error())
	}
	packages := []string{"badsetting", "processid"}
	if tests {
		packages = append(packages, "logline")
	}
	for _, name := range packages {
		source, err := os.ReadFile(filepath.Join(root, "internal", name, name+".go"))
		if err != nil {
			t.Fatal("localtest: copy the package " + name + ": " + err.Error())
		}
		files[filepath.ToSlash(filepath.Join(dir, "internal", name, name+".go"))] = source
	}
	return files
}

// RuntimeRequirement gives the lines of a go.mod of a generated module that require the runtime library and replace
// it with this checkout's registry/runtime folder, for a module whose code imports a package of the runtime library,
// such as the telemetry runtime registry/runtime/tracing.
func RuntimeRequirement(t testing.TB) string {
	t.Helper()
	root, err := filepath.Abs(filepath.Join(filepath.Dir(ModulesFolder()), "..", "..", "..", "registry", "runtime"))
	if err != nil {
		t.Fatal("localtest: " + err.Error())
	}
	return "require github.com/910-software-solutions/stego/registry/runtime v0.2.0\nreplace github.com/910-software-solutions/stego/registry/runtime => " + root + "\n"
}

// runtimeWork writes the work file with scripts/runtime-workspace.sh of root and checks it with checkRuntimeWork.
func runtimeWork(root, module, work string) error {
	script := exec.Command(filepath.Join(root, "scripts", "runtime-workspace.sh"), module, work)
	if out, err := script.CombinedOutput(); err != nil {
		return fmt.Errorf("runtime-workspace.sh: %v\n%s", err, out)
	}
	if why := checkRuntimeWork(root, module, work); why != "" {
		return errors.New(why)
	}
	return nil
}

// runtimeModule is the module path of the runtime library in registry/runtime.
const runtimeModule = "github.com/910-software-solutions/stego/registry/runtime"

// checkRuntimeWork gives the reason why the work file is not one that uses only the module folder and the
// registry/runtime folder of root and replaces only the runtime module with that folder, or "".
func checkRuntimeWork(root, module, work string) string {
	root, _ = filepath.Abs(root)
	module, _ = filepath.Abs(module)
	real := func(name string) string {
		if !filepath.IsAbs(name) {
			// A relative folder of a work file is relative to the folder of the work file.
			name = filepath.Join(filepath.Dir(work), name)
		}
		if resolved, err := filepath.EvalSymlinks(name); err == nil {
			name = resolved
		}
		absolute, _ := filepath.Abs(name)
		return absolute
	}
	runtimeDir := real(filepath.Join(root, "registry", "runtime"))
	allowed := map[string]bool{real(module): true, runtimeDir: true}
	data, err := os.ReadFile(work)
	if err != nil {
		return err.Error()
	}
	file, err := modfile.ParseWork(work, data, nil)
	if err != nil {
		return err.Error()
	}
	if len(file.Use) == 0 {
		return "the work file " + work + " uses no folder"
	}
	for _, use := range file.Use {
		if !allowed[real(use.Path)] {
			return fmt.Sprintf("the work file %s uses %s, which is not the module folder or registry/runtime", work, use.Path)
		}
	}
	for _, replace := range file.Replace {
		if replace.Old.Path != runtimeModule || real(replace.New.Path) != runtimeDir {
			return fmt.Sprintf("the work file %s replaces %s with %s, not only the runtime module with registry/runtime", work, replace.Old.Path, replace.New.Path)
		}
	}
	return ""
}

// emptyCache gives an empty module cache of this process, made once in the temporary folder, for the go commands of
// GoEnv when the module cache of localtest is not there. Main removes it when the tests end.
func emptyCache() string {
	emptyOnce.Do(func() {
		dir, err := os.MkdirTemp("", "localtest-empty-modules-")
		if err != nil {
			// A path that cannot exist: the go command then finds no module in it either.
			dir = filepath.Join(string(filepath.Separator), "nonexistent", "localtest-empty-modules")
		}
		emptyDir = dir
	})
	return emptyDir
}

var (
	emptyOnce sync.Once
	emptyDir  string
)

// innerSettings are the go settings that GoEnv sets, which it takes from no other source.
var innerSettings = map[string]bool{"GOMODCACHE": true, "GOPROXY": true, "GOSUMDB": true, "GONOSUMDB": true, "GONOSUMCHECK": true,
	"GOPRIVATE": true, "GONOPROXY": true, "GOINSECURE": true, "GOVCS": true, "GOAUTH": true, "GIT_TERMINAL_PROMPT": true,
	"GOENV": true, "GOFLAGS": true, "GOWORK": true, "GOTOOLCHAIN": true, "GOROOT": true}

// CheckSums fails the test when the go.sum of the generated module in dir holds a line that is not checked: no go.sum
// of testdata/modules, testdata/modules-other, the root module or registry/runtime holds it, and the fill of the
// module cache of localtest did not check it against go.sum or sum.golang.org (checkedSumsFile). It is the second check of the module cache, after a go mod tidy in
// dir.
func CheckSums(t testing.TB, dir string) {
	t.Helper()
	if err := SumsChecked(dir); err != nil {
		t.Fatal("localtest: " + err.Error())
	}
}

// SumsChecked is CheckSums as an error, for a step that runs in a goroutine of its own.
func SumsChecked(dir string) error {
	known, err := checkedLines()
	if err != nil {
		return err
	}
	data, err := os.ReadFile(filepath.Join(dir, "go.sum"))
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("read the go.sum of %s: %w", dir, err)
	}
	var unknown []string
	for _, line := range strings.Split(string(data), "\n") {
		if line = strings.TrimSpace(line); line != "" && !known[line] {
			unknown = append(unknown, line)
		}
	}
	if len(unknown) > 0 {
		return fmt.Errorf("the go.sum of %s holds lines that no checked go.sum of the repository holds, so their modules came from the module cache unchecked:\n%s",
			dir, strings.Join(unknown, "\n"))
	}
	return nil
}

// checkedLines gives each checked go.sum line: the lines of the repository (repositoryLines) and the lines that the
// last fill of the module cache of localtest checked against go.sum or sum.golang.org (checkedSumsFile).
func checkedLines() (map[string]bool, error) {
	root := filepath.Join(filepath.Dir(ModulesFolder()), "..", "..", "..")
	known, err := repositoryLines(root)
	if err != nil {
		return nil, err
	}
	if moduleCache != "" {
		data, err := os.ReadFile(filepath.Join(moduleCache, checkedSumsFile))
		if err != nil {
			return nil, fmt.Errorf("read the checked lines of the module cache of localtest: %w", err)
		}
		for _, line := range strings.Split(string(data), "\n") {
			if line = strings.TrimSpace(line); line != "" {
				known[line] = true
			}
		}
	}
	return known, nil
}

// repositoryLines gives the checked go.sum lines of the repository in root: the lines of the go.sum of testdata/
// modules, testdata/modules-other, the root module and registry/runtime, and the lines of the runtime pins of the
// shipped registry. stego deps stages a pin from registry/runtime, whose zip hash the archetype states and whose
// go.mod hash is that of registry/runtime/go.mod, and a test serves the same folder.
func repositoryLines(root string) (map[string]bool, error) {
	known := map[string]bool{}
	for _, name := range []string{filepath.Join(ModulesFolder(), "go.sum"), filepath.Join(filepath.Dir(ModulesFolder()), "modules-other", "go.sum"),
		filepath.Join(root, "go.sum"), filepath.Join(root, "registry", "runtime", "go.sum")} {
		data, err := os.ReadFile(name)
		if err != nil {
			return nil, fmt.Errorf("read %s: %w", name, err)
		}
		for _, line := range strings.Split(string(data), "\n") {
			if line = strings.TrimSpace(line); line != "" {
				known[line] = true
			}
		}
	}
	pins, err := runtimePins(root)
	if err != nil {
		return nil, err
	}
	for _, line := range pins {
		known[line] = true
	}
	return known, nil
}

// cacheDirs gives each extracted module folder of the module cache cache that dirs does not name and whose zip has a
// checked hash in lines (go.sum lines "path version h1:..."), with that hash. Such a folder is in the cache from an
// earlier fill, or from a go command of a test, and the go command builds from it with no new hash when a go.sum
// names its version, so verifyDirs must hash it too (security review of PR #7, round 3, I4). A folder whose version
// has no checked hash is not given: a build from it needs a go.sum line for it, which CheckSums refuses. The walk
// does not go into the download folder (cache/download) or into a module folder. A temporary folder of the go
// command, such as lib@v1.0.0.tmp-1, has no checked hash, so it is not given.
//
// It fails on a symbolic link below the cache and outside cache/download, and on a folder whose name is not a valid
// escaped module path, or path and version (security review of PR #14, L1). The go command never makes either. The
// walk does not follow a link, so a module folder, or a folder of a path such as example.com, that is a link to a
// changed copy was never hashed, and the go command built from it. A name that does not unescape, such as
// Example.com, was skipped, but a file system that ignores case opens it for example.com.
func cacheDirs(cache string, dirs []fillDir, lines map[string]bool) ([]fillDir, error) {
	sums := map[string]string{}
	for line := range lines {
		if fields := strings.Fields(line); len(fields) == 3 && !strings.HasSuffix(fields[1], "/go.mod") {
			sums[fields[0]+"@"+fields[1]] = fields[2]
		}
	}
	named := map[string]bool{}
	for _, d := range dirs {
		if d.Dir != "" && d.Sum != "" {
			named[filepath.Clean(d.Dir)] = true
		}
	}
	// WalkDir does not go into a root that is a symbolic link, so a cache that a user moved to another disk and
	// linked back would give no folder, and no unlisted folder would be hashed (security review sec-21-14c, L-14a).
	// The walk starts at the folder that the link names, and gives each folder below cache, as the go command does.
	walkRoot, err := filepath.EvalSymlinks(cache)
	if err != nil {
		return nil, err
	}
	var found []fillDir
	err = filepath.WalkDir(walkRoot, func(name string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if name == walkRoot {
			return nil
		}
		rel, err := filepath.Rel(walkRoot, name)
		if err != nil {
			return err
		}
		name = filepath.Join(cache, rel)
		rel = filepath.ToSlash(rel)
		if entry.Type()&fs.ModeSymlink != 0 {
			return fmt.Errorf("the module cache %s holds the symbolic link %s, which no go command makes: remove the cache", cache, rel)
		}
		if !entry.IsDir() {
			return nil
		}
		if rel == "cache" {
			return filepath.SkipDir
		}
		escapedPath, escapedVersion, ok := strings.Cut(rel, "@")
		if !ok {
			// A folder of the start of a module path, such as gonum.org/v1, which need not be a module path itself.
			if !escapedName(rel) {
				return fmt.Errorf("the module cache %s holds the folder %s, which is not an escaped module path: remove the cache", cache, rel)
			}
			return nil
		}
		path, pathErr := module.UnescapePath(escapedPath)
		version, versionErr := module.UnescapeVersion(escapedVersion)
		if pathErr != nil || versionErr != nil {
			return fmt.Errorf("the module cache %s holds the folder %s, which is not an escaped module path and version: remove the cache", cache, rel)
		}
		if !named[filepath.Clean(name)] {
			if sum, ok := sums[path+"@"+version]; ok {
				found = append(found, fillDir{Path: path, Version: version, Sum: sum, Dir: name})
			}
		}
		return filepath.SkipDir
	})
	return found, err
}

// escapedName tells whether name is in the escaped form of a module path: no upper-case letter, and each ! before a
// lower-case letter, which stands for its upper case.
func escapedName(name string) bool {
	for i := 0; i < len(name); i++ {
		switch c := name[i]; {
		case 'A' <= c && c <= 'Z':
			return false
		case c == '!' && (i+1 == len(name) || name[i+1] < 'a' || name[i+1] > 'z'):
			return false
		}
	}
	return true
}

// ModuleCache gives the module cache of localtest, and fills it as the first call of GoEnv does. A test that copies
// modules out of a module cache, such as the local proxy of Building, takes them from this one: each module in it is
// checked.
func ModuleCache(t testing.TB) string {
	t.Helper()
	RequireModules(t)
	return moduleCache
}

// FillEnv gives the environment of a go command that downloads modules into the module cache of localtest with the
// sum database on, as its fill does: sum.golang.org, no private, insecure or unchecked module, the go env file not
// read.
func FillEnv(t testing.TB) []string {
	t.Helper()
	RequireModules(t)
	return fillEnvironment()
}

// RequireModules downloads the modules of testdata/modules, as the first call of GoEnv does, and fails the test with
// the reason when the download failed.
func RequireModules(t testing.TB) {
	t.Helper()
	modulesOnce.Do(downloadModules)
	if modulesWhy != "" {
		t.Fatal("localtest: " + modulesWhy)
	}
}

// GeneratedChecks vets a generated module and builds its test package once.
// Each call of the returned function starts a new process in the package folder.
// The caller checks the exit status and the pass line of its own test record.
func GeneratedChecks(t testing.TB, dir, pkg, timeout string, services []string) func(string) ([]byte, error) {
	t.Helper()
	tool := os.Getenv("STEGO_TEST_PINNED_GO")
	if tool == "" {
		tool = filepath.Join(runtime.GOROOT(), "bin", "go")
	}
	env := GoEnv(append([]string{"GOFLAGS=-mod=mod"}, services...)...)
	binary := filepath.Join(t.TempDir(), filepath.Base(pkg)+".test")
	for _, args := range [][]string{
		{"vet", "-trimpath", "./..."},
		{"test", "-trimpath", "-c", "-ldflags=-w", "-o", binary, "./" + pkg},
	} {
		cmd := exec.Command(tool, args...)
		cmd.Dir, cmd.Env = dir, env
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("go %v in %s: %v\n%s", args, dir, err, out)
		}
	}
	return func(pattern string) ([]byte, error) {
		cmd := exec.Command(binary, "-test.count=1", "-test.timeout="+timeout, "-test.v", "-test.run", pattern)
		cmd.Dir, cmd.Env = filepath.Join(dir, pkg), env
		return cmd.CombinedOutput()
	}
}

// CompileTests compiles the packages of the module in dir, with their
// test files and the build flags of the timed run. The Go build cache
// holds the compiled packages. Let the timed go test do the link once,
// as it must make a new binary for the run. The caller limits the
// compile. Return the time it took and show the Go output on a failure.
func CompileTests(t testing.TB, dir string, env []string, buildFlags ...string) time.Duration {
	t.Helper()
	started := time.Now()
	cmd := exec.Command("go", append(append([]string{"list", "-export", "-test"}, buildFlags...), "./...")...)
	cmd.Dir = dir
	cmd.Env = env
	if output, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("localtest: compiling the tests of %s: %v\n%s", dir, err, output)
	}
	return time.Since(started)
}

// ModulesFolder is the folder of the module whose go.sum pins each module that the code STEGO generates can import.
func ModulesFolder() string {
	_, source, _, _ := runtime.Caller(0)
	if !filepath.IsAbs(source) {
		// A build with trimmed paths. The test starts in its own folder of the repository.
		return filepath.Join(startRoot, "internal", "localtest", "testdata", "modules")
	}
	return filepath.Join(filepath.Dir(source), "testdata", "modules")
}

// startRoot is the folder above the start folder of the test that holds internal/localtest.
var startRoot = func() string {
	dir, _ := os.Getwd()
	for dir != filepath.Dir(dir) {
		if _, err := os.Stat(filepath.Join(dir, "internal", "localtest")); err == nil {
			return dir
		}
		dir = filepath.Dir(dir)
	}
	return ""
}()

// The generator tests need the same list of packages of the two test
// modules. Include the selection of module paths in their test binaries.
// No value from the environment or from the module cache sets this list.
// Every binary still runs go mod tidy -diff, reads the graph, asks the Go
// tool to check each module, and checks all the extracted folders.
var generatorSelection string // Set by the linker for this group only.

type moduleSelection struct {
	Inputs string
	Paths  []string
}

var selectedModules map[string]moduleSelection

// GeneratorModules runs the fill before the group starts. It returns only
// the paths of the modules whose packages need archives, with a digest of
// their inputs. It supplies no files, test results or module checksums.
func GeneratorModules() (string, error) {
	modulesOnce.Do(func() {
		selectedModules = make(map[string]moduleSelection)
		downloadModules()
	})
	if modulesWhy != "" {
		return "", errors.New(modulesWhy)
	}
	if len(selectedModules) != 2 {
		return "", errors.New("missing generator module selection")
	}
	data, err := json.Marshal(selectedModules)
	return base64.RawURLEncoding.EncodeToString(data), err
}

// The test modules import a local copy of the runtime. Changes to that
// copy, the test module or the module graph require a new selection.
func selectionInputs(root, folder string, list, graph []byte) (string, error) {
	h := sha256.New()
	fmt.Fprintln(h, runtime.Version(), runtime.GOOS, runtime.GOARCH)
	for _, dir := range []string{folder, filepath.Join(root, "registry", "runtime")} {
		sum, err := dirhash.HashDir(dir, "", dirhash.Hash1)
		if err != nil {
			return "", err
		}
		fmt.Fprintln(h, sum)
	}
	fmt.Fprintf(h, "%x\n%x\n", sha256.Sum256(list), sha256.Sum256(graph))
	return hex.EncodeToString(h.Sum(nil)), nil
}

func selectedArchives(encoded, name, inputs string) (map[string]bool, error) {
	data, err := base64.RawURLEncoding.DecodeString(encoded)
	if err != nil {
		return nil, err
	}
	var selections map[string]moduleSelection
	if err := json.Unmarshal(data, &selections); err != nil {
		return nil, err
	}
	entry := selections[name]
	if entry.Inputs != inputs || len(entry.Paths) == 0 {
		return nil, fmt.Errorf("missing or stale generator module selection for %s", name)
	}
	zip := make(map[string]bool)
	for _, path := range entry.Paths {
		if path == "" || zip[path] {
			return nil, fmt.Errorf("empty or repeated module path for %s", name)
		}
		zip[path] = true
	}
	return zip, nil
}

// ModulesVariable names a download folder of modules that were checked against testdata/modules/go.sum. A build
// without a network sets it. No fill runs then.
const ModulesVariable = "STEGO_TEST_MODULES"

// useModules takes the modules from folder into a new module cache. The go command checks each one against the go.sum
// of the generated module, and CheckSums accepts only lines that a go.sum of the repository holds.
func useModules(folder string) error {
	if !filepath.IsAbs(folder) {
		return fmt.Errorf("%s must be an absolute path", ModulesVariable)
	}
	var err error
	if moduleCache, err = os.MkdirTemp("", "localtest-modules-"); err != nil {
		return err
	}
	cacheProxy = (&url.URL{Scheme: "file", Path: filepath.ToSlash(folder)}).String()
	return os.WriteFile(filepath.Join(moduleCache, checkedSumsFile), nil, 0o600)
}

// downloadModules downloads each module that testdata/modules needs, with the go command of the test binary and the
// proxy of the environment, and checks that its go.mod and go.sum are tidy. It sets modulesWhy on a failure.
func downloadModules() {
	goTool := os.Getenv("STEGO_TEST_PINNED_GO")
	if goTool == "" {
		goTool = filepath.Join(runtime.GOROOT(), "bin", "go")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
	defer cancel()
	pinned, err := pinnedRoot(goTool)
	if err != nil {
		modulesWhy = err.Error()
		fmt.Fprintln(os.Stderr, "localtest: "+modulesWhy)
		return
	}
	goRoot = pinned
	if folder := os.Getenv(ModulesVariable); folder != "" {
		if err := useModules(folder); err != nil {
			modulesWhy = err.Error()
		}
		return
	}
	folder, err := cacheFolder(goTool)
	if err != nil {
		modulesWhy = err.Error()
		fmt.Fprintln(os.Stderr, "localtest: "+modulesWhy)
		return
	}
	moduleCache = folder
	cacheProxy = (&url.URL{Scheme: "file", Path: filepath.ToSlash(filepath.Join(moduleCache, "cache", "download"))}).String()
	fillEnv := fillEnvironment()
	// The settings in effect, as the go command takes them, also from a go.env: each check of the fill and of the
	// inner go commands must hold.
	for _, c := range []struct {
		name string
		env  []string
		want map[string]string
	}{
		{"the fill", fillEnv, fillSettings},
		{"an inner go command", GoEnvWith(moduleCache, cacheProxy+",off"), innerGoSettings},
	} {
		if err := checkEffective(goTool, c.env, c.want); err != nil {
			modulesWhy = c.name + ": " + err.Error()
			fmt.Fprintln(os.Stderr, "localtest: "+modulesWhy)
			return
		}
	}
	// testdata/modules pins the runtime library's modules and each module that a generator requires; testdata/
	// modules-other pins the modules that a test writes into a generated module at another version.
	//
	// A generated module that requires fewer modules selects older versions of some of them, such as an older
	// golang.org/x/text, and the go.mod of such a version can require a version of another module that the build of
	// these folders never reaches, because the go command prunes the module graph. So the cache takes, for each module
	// of the build list of a folder (go list -m all), each version of it in the module graph, and each version of it
	// that the go.mod of such a version requires.
	// dirs are the module folders that the fill extracted, each with the hash that the go command checked for it.
	var dirs []fillDir
	fail := func(folder string, err error, output []byte) {
		modulesWhy = fmt.Sprintf("download the modules of %s: %v\n%s", folder, err, output)
		fmt.Fprintln(os.Stderr, "localtest: "+modulesWhy)
	}
	// The tests build the stego binary of this commit (./cmd/stego) with GoEnv too, so the cache also takes each module
	// that provides a package of that build, in the root module.
	root := filepath.Join(filepath.Dir(ModulesFolder()), "..", "..", "..")
	list := exec.CommandContext(ctx, goTool, "list", "-mod=readonly", "-deps", "-f", "{{with .Module}}{{if not .Main}}{{.Path}}@{{.Version}}{{end}}{{end}}", "./cmd/stego")
	list.Dir, list.Env = root, append(fillEnv, "GOFLAGS=")
	if out, err := list.Output(); err != nil {
		fail(root, err, out)
		return
	} else if versions := strings.Fields(string(out)); len(versions) > 0 {
		// The list has one line per package. Download each module version once.
		slices.Sort(versions)
		versions = slices.Compact(versions)
		output, stderr, err, _ := retryTransport(ctx, func() ([]byte, []byte, error) {
			download := exec.CommandContext(ctx, goTool, append([]string{"mod", "download", "-json"}, versions...)...)
			download.Dir, download.Env = root, list.Env
			var stderr bytes.Buffer
			download.Stderr = &stderr
			output, err := download.Output()
			return output, stderr.Bytes(), err
		}, time.Sleep)
		if err != nil {
			fail(root, err, append(output, stderr...))
			return
		}
		decoder := json.NewDecoder(bytes.NewReader(output))
		for decoder.More() {
			var module fillDir
			if err := decoder.Decode(&module); err != nil {
				fail(root, err, output)
				return
			}
			dirs = append(dirs, module)
		}
	}
	var checked []string
	defer func() {
		if modulesWhy != "" {
			return
		}
		// The checked lines of this fill, for SumsChecked. The file is written whole each run, so it holds only the
		// lines of the last fill, whose go command checked each one.
		if err := writeAtomic(filepath.Join(moduleCache, checkedSumsFile), []byte(strings.Join(checked, "\n")+"\n")); err != nil {
			fail(moduleCache, err, nil)
		}
	}()
	for _, folder := range []string{ModulesFolder(), filepath.Join(filepath.Dir(ModulesFolder()), "modules-other")} {
		env := append(append([]string(nil), fillEnv...), "GOFLAGS=-mod=mod")
		// Only a go mod download runs again on a transport fault (retryTransport); each other go command runs once.
		output := func(args ...string) ([]byte, bool) {
			run := func() ([]byte, []byte, error) {
				cmd := exec.CommandContext(ctx, goTool, args...)
				cmd.Dir, cmd.Env = folder, env
				var stderr bytes.Buffer
				cmd.Stderr = &stderr
				out, err := cmd.Output()
				return out, stderr.Bytes(), err
			}
			var out, stderr []byte
			var err error
			if len(args) > 1 && args[0] == "mod" && args[1] == "download" {
				out, stderr, err, _ = retryTransport(ctx, run, time.Sleep)
			} else {
				out, stderr, err = run()
			}
			if err != nil {
				fail(folder, err, append(out, stderr...))
				return nil, false
			}
			return out, true
		}
		// The commands after the check of go.mod and go.sum run on a copy of them (-modfile), so that they add no line
		// to the go.sum of testdata, also with an empty module cache.
		scratch, err := os.MkdirTemp("", "localtest-modules-")
		if err != nil {
			fail(folder, err, nil)
			return
		}
		defer os.RemoveAll(scratch)
		for _, name := range []string{"go.mod", "go.sum"} {
			data, err := os.ReadFile(filepath.Join(folder, name))
			if err != nil {
				fail(folder, err, nil)
				return
			}
			if err := os.WriteFile(filepath.Join(scratch, name), data, 0o600); err != nil {
				fail(folder, err, nil)
				return
			}
		}
		if _, ok := output("mod", "tidy", "-diff"); !ok {
			return
		}
		modFile := "-modfile=" + filepath.Join(scratch, "go.mod")
		list, ok := output("list", modFile, "-m", "-f", "{{if not .Replace}}{{.Path}}{{end}}", "all")
		if !ok {
			return
		}
		paths := map[string]bool{}
		for _, path := range strings.Fields(string(list)) {
			paths[path] = true
		}
		graph, ok := output("mod", "graph", modFile)
		if !ok {
			return
		}
		seen := map[string]bool{}
		var next []string
		take := func(version string) {
			if path, _, found := strings.Cut(version, "@"); found && paths[path] && !seen[version] {
				seen[version] = true
				next = append(next, version)
			}
		}
		for _, line := range strings.Split(string(graph), "\n") {
			if fields := strings.Fields(line); len(fields) == 2 {
				take(fields[1])
			}
		}
		// A version of a module that provides a package that go mod tidy loads (go list -deps -test all) gets its zip: a
		// generated module can build it. Every other version gets only its go.mod and info, which a go command needs to
		// load the module graph. Two rounds: the versions of the module graph, and the versions that their go.mod files
		// require; a further round would take the whole history of each module.
		// A module of the build list whose path is a prefix of the path of such a package, such as google.golang.org/
		// genproto for google.golang.org/genproto/googleapis/rpc/status, gets its zip too: in workspace mode
		// (localtest.RuntimeWorkspace) the go command reads it to check that the import is not ambiguous, also when
		// no go.sum holds its hash.
		name := filepath.Base(folder)
		var inputs string
		if generatorSelection != "" || selectedModules != nil {
			inputs, err = selectionInputs(root, folder, list, graph)
			if err != nil {
				fail(folder, err, nil)
				return
			}
		}
		var zip map[string]bool
		if generatorSelection != "" {
			zip, err = selectedArchives(generatorSelection, name, inputs)
			if err != nil {
				fail(folder, err, nil)
				return
			}
		} else {
			built, ok := output("list", modFile, "-e", "-deps", "-test", "-f", "{{with .Module}}{{.Path}} {{$.ImportPath}}{{end}}", "all")
			if !ok {
				return
			}
			zip = map[string]bool{}
			for _, line := range strings.Split(string(built), "\n") {
				fields := strings.Fields(line)
				if len(fields) != 2 {
					continue
				}
				zip[fields[0]] = true
				for prefix := fields[1]; strings.Contains(prefix, "/"); {
					prefix = prefix[:strings.LastIndex(prefix, "/")]
					if paths[prefix] {
						zip[prefix] = true
					}
				}
			}
			if selectedModules != nil {
				selectedModules[name] = moduleSelection{Inputs: inputs, Paths: slices.Sorted(maps.Keys(zip))}
			}
		}
		for round := 0; round < 2 && len(next) > 0; round++ {
			var zips, mods []string
			for _, version := range next {
				if path, _, _ := strings.Cut(version, "@"); zip[path] {
					zips = append(zips, version)
				} else {
					mods = append(mods, version)
				}
			}
			next = nil
			var found []byte
			for _, part := range [][]string{
				append([]string{"mod", "download", "-json", modFile}, zips...),
				append([]string{"list", "-json", modFile, "-m"}, mods...),
			} {
				if part[0] == "mod" && len(zips) == 0 || part[0] == "list" && len(mods) == 0 {
					continue
				}
				out, ok := output(part...)
				if !ok {
					return
				}
				found = append(found, out...)
			}
			decoder := json.NewDecoder(bytes.NewReader(found))
			for decoder.More() {
				var module struct{ Path, Version, Sum, GoModSum, GoMod, Dir string }
				if err := decoder.Decode(&module); err != nil {
					fail(folder, err, found)
					return
				}
				dirs = append(dirs, fillDir{Path: module.Path, Version: module.Version, Sum: module.Sum, Dir: module.Dir})
				// The go command gives the hashes that it checked against go.sum or sum.golang.org before it wrote the
				// module; they are the checked lines of a version that no go.sum of the repository names.
				if module.Sum != "" {
					checked = append(checked, module.Path+" "+module.Version+" "+module.Sum)
				}
				if module.GoModSum != "" {
					checked = append(checked, module.Path+" "+module.Version+"/go.mod "+module.GoModSum)
				}
				data, err := os.ReadFile(module.GoMod)
				if err != nil {
					fail(folder, err, nil)
					return
				}
				file, err := modfile.ParseLax(module.GoMod, data, nil)
				if err != nil {
					fail(folder, err, data)
					return
				}
				for _, require := range file.Require {
					take(require.Mod.Path + "@" + require.Mod.Version)
				}
			}
		}
	}
	// The go command does not hash an extracted folder again when it finds it in the cache, so a file that a tool
	// or a writable cache (-modcacherw) put into the folder of a checked module would build with no error. Each folder
	// is hashed again, on each fill and on each reuse of the cache, as go mod verify does (security review of PR #7).
	// So is each other folder of the cache whose version has a checked hash: the fill of this run did not list it, but
	// a go command of GoEnv builds from it when a go.sum names its version (security review of PR #7, round 3, I4).
	if err := verifyFilled(moduleCache, root, dirs, checked); err != nil {
		fail(moduleCache, err, nil)
	}
}

// verifyFilled is the check of the module cache cache at the end of a fill: verifyCache over the folders dirs of
// the fill and over each other folder of the cache whose zip has a checked hash, in the go.sum files of the
// repository root or in checked, the lines that the fill checked (security review of PR #14, I1).
func verifyFilled(cache, root string, dirs []fillDir, checked []string) error {
	lines, err := repositoryLines(root)
	if err != nil {
		return err
	}
	for _, line := range checked {
		lines[line] = true
	}
	return verifyCache(cache, dirs, lines)
}

// verifyCache hashes the folders of the module cache cache as verifyDirs does: each folder of dirs, and each other
// module folder of the cache whose zip has a checked hash in lines (cacheDirs). Its stamps are in verifiedFile of
// the cache.
func verifyCache(cache string, dirs []fillDir, lines map[string]bool) error {
	others, err := cacheDirs(cache, dirs, lines)
	if err != nil {
		return err
	}
	return verifyDirs(append(slices.Clip(dirs), others...), filepath.Join(cache, verifiedFile))
}

// fillDir is a module that the fill downloaded: its path, its version, the hash of its zip that the go command
// checked against go.sum or sum.golang.org, and its extracted folder in the module cache.
type fillDir struct{ Path, Version, Sum, Dir string }

// verifiedDirs is the number of module folders that the last fill checked, and hashedDirs the number of them that it
// hashed again, as their stamp changed.
var verifiedDirs, hashedDirs int

// verifiedFile is the file in the module cache of localtest that holds, for each module folder that a fill hashed with
// the checked hash, a stamp of its files: their names, sizes, modes and modification times.
const verifiedFile = "verified-dirs.json"

// dirStamp gives the stamp of the files of the folder dir: a hash of the name, size, mode and modification time of
// each entry. A file that is added, removed or written changes it.
func dirStamp(dir string) (string, error) {
	h := sha256.New()
	// Keep the stamp format. Reuse the buffer for each file of the module.
	line := make([]byte, 0, 256)
	err := filepath.WalkDir(dir, func(name string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		info, err := entry.Info()
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(dir, name)
		// The go command extracts only folders and regular files. A link, which Lstat sees and the hash of dirhash
		// follows, would let a stamp stay the same while the file it names changes (security review of PR #7, I2).
		if !entry.IsDir() && !info.Mode().IsRegular() {
			return fmt.Errorf("%s holds %s, which is not a regular file or a folder", dir, rel)
		}
		line = strconv.AppendQuote(line[:0], rel)
		line = strconv.AppendInt(append(line, ' '), info.Size(), 10)
		line = strconv.AppendUint(append(line, ' '), uint64(info.Mode()), 8)
		line = strconv.AppendInt(append(line, ' '), info.ModTime().UnixNano(), 10)
		h.Write(append(line, '\n'))
		return nil
	})
	return hex.EncodeToString(h.Sum(nil)), err
}

// firstHash lets one process make the first set of directory stamps.
// Other processes can then check the stamps against their own list
// and hashes. The lock only saves work. If a lock is unavailable or
// the first writer takes too long, each process hashes as usual.
func firstHash(stamps string) *os.File {
	if _, err := os.Stat(stamps); !errors.Is(err, os.ErrNotExist) {
		return nil
	}
	folder, err := os.Open(filepath.Dir(stamps))
	if err != nil {
		return nil
	}
	until := time.Now().Add(10 * time.Second)
	for {
		err := syscall.Flock(int(folder.Fd()), syscall.LOCK_EX|syscall.LOCK_NB)
		if err == nil {
			return folder
		}
		if err != syscall.EWOULDBLOCK || time.Now().After(until) {
			break
		}
		time.Sleep(50 * time.Millisecond)
		if _, err := os.Stat(stamps); !errors.Is(err, os.ErrNotExist) {
			break
		}
	}
	folder.Close()
	return nil
}

// verifyDirs hashes each extracted module folder of dirs, as go mod verify does, and fails with each module whose
// folder does not have the checked hash of its zip: "dir has been modified". A module with no folder or no hash, such
// as a version of which only the go.mod was read, is not hashed. A folder whose stamp (dirStamp) and checked hash are
// those that verifiedFile holds from an earlier hash is not hashed again: its files did not change since then. Only
// a deliberate edit that also sets the size and the modification time of each file back gets past the stamp.
//
// stampsFile is the file of the stamps, verifiedFile in the module cache of localtest.
func verifyDirs(dirs []fillDir, stampsFile string) error {
	seen := map[string]bool{}
	var todo []fillDir
	for _, d := range dirs {
		if d.Dir == "" || d.Sum == "" || seen[d.Dir] {
			continue
		}
		seen[d.Dir] = true
		todo = append(todo, d)
	}
	type record struct{ Sum, Stamp string }
	if lock := firstHash(stampsFile); lock != nil {
		defer lock.Close()
	}
	known := map[string]record{}
	if data, err := os.ReadFile(stampsFile); err == nil {
		_ = json.Unmarshal(data, &known)
	}
	var (
		wg       sync.WaitGroup
		failedMu sync.Mutex
		failed   []string
		hashed   int
		passed   = map[string]record{}
	)
	work := make(chan fillDir)
	for range max(runtime.NumCPU(), 1) {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for d := range work {
				stamp, err := dirStamp(d.Dir)
				if err != nil {
					// A folder that cannot be stamped, such as one that holds a link, is refused, not hashed.
					failedMu.Lock()
					failed = append(failed, fmt.Sprintf("%s %s: %v", d.Path, d.Version, err))
					failedMu.Unlock()
					continue
				}
				why := ""
				if known[d.Dir] == (record{d.Sum, stamp}) {
					failedMu.Lock()
					passed[d.Dir] = record{d.Sum, stamp}
					failedMu.Unlock()
					continue
				}
				got, err := dirhash.HashDir(d.Dir, d.Path+"@"+d.Version, dirhash.Hash1)
				switch {
				case err != nil:
					why = fmt.Sprintf("%s %s: hash its folder %s: %v", d.Path, d.Version, d.Dir, err)
				case got != d.Sum:
					why = fmt.Sprintf("%s %s: dir has been modified (%s): its hash is %s, not the checked %s", d.Path, d.Version, d.Dir, got, d.Sum)
				}
				failedMu.Lock()
				hashed++
				if why != "" {
					failed = append(failed, why)
				} else if stamp != "" {
					passed[d.Dir] = record{d.Sum, stamp}
				}
				failedMu.Unlock()
			}
		}()
	}
	for _, d := range todo {
		work <- d
	}
	close(work)
	wg.Wait()
	verifiedDirs, hashedDirs = len(todo), hashed
	if data, err := json.Marshal(passed); err == nil {
		_ = writeAtomic(stampsFile, data)
	}
	if len(failed) > 0 {
		slices.Sort(failed)
		return errors.New("the module cache of localtest holds changed module folders:\n" + strings.Join(failed, "\n"))
	}
	return nil
}

// fillEnvironment is the environment of the fill of the module cache of localtest. It reads modules through the
// module proxy of the environment, and each module is checked: against the go.sum of the folder, else against
// sum.golang.org. No setting of the environment or of the go env file can turn a check off: GOENV=off, and each sum
// and private setting is set here.
func fillEnvironment() []string {
	fillEnv := []string{}
	for _, entry := range os.Environ() {
		key, _, _ := strings.Cut(entry, "=")
		if innerSettings[key] {
			continue
		}
		fillEnv = append(fillEnv, entry)
	}
	proxy := os.Getenv("GOPROXY")
	if proxy == "" || proxy == "off" {
		proxy = "https://proxy.golang.org"
	}
	// GOPATH of its own, beside the module cache: the go command writes the state of the sum database into
	// GOPATH/pkg/sumdb, and never into the GOPATH of the developer (security review of PR #8).
	return append(fillEnv, "GOPATH="+filepath.Join(filepath.Dir(moduleCache), "localtest-gopath"), "GOMODCACHE="+moduleCache, "GOPROXY="+proxy, "GOSUMDB=sum.golang.org", "GONOSUMDB=", "GONOSUMCHECK=",
		"GOPRIVATE=", "GONOPROXY=", "GOINSECURE=", "GOVCS=*:off", "GOAUTH=off", "GIT_TERMINAL_PROMPT=0", "GOENV=off", "GOWORK=off",
		"GOTOOLCHAIN=local", "GOROOT="+goRoot)
}

// runtimePins gives the go.sum lines of each runtime pin of the archetypes of the shipped registry in root: the zip
// hash that the archetype states, and the hash of the go.mod of registry/runtime at that version.
func runtimePins(root string) ([]string, error) {
	archetypes, err := filepath.Glob(filepath.Join(root, "registry", "archetypes", "*", "archetype.yaml"))
	if err != nil {
		return nil, err
	}
	modData, err := os.ReadFile(filepath.Join(root, "registry", "runtime", "go.mod"))
	if err != nil {
		return nil, err
	}
	modSum, err := dirhash.Hash1([]string{"go.mod"}, func(string) (io.ReadCloser, error) { return io.NopCloser(bytes.NewReader(modData)), nil })
	if err != nil {
		return nil, err
	}
	pin := regexp.MustCompile(`(?m)^runtime:\s*\n\s+module:\s*(\S+)\s*\n\s+version:\s*(\S+)\s*\n\s+sum:\s*(\S+)`)
	var lines []string
	for _, name := range archetypes {
		data, err := os.ReadFile(name)
		if err != nil {
			return nil, err
		}
		for _, match := range pin.FindAllStringSubmatch(string(data), -1) {
			lines = append(lines, match[1]+" "+match[2]+" "+match[3], match[1]+" "+match[2]+"/go.mod "+modSum)
		}
	}
	return lines, nil
}

// writeAtomic writes data to name through a new file in the same folder and a rename, so a reader never sees a part
// of it.
func writeAtomic(name string, data []byte) error {
	file, err := os.CreateTemp(filepath.Dir(name), filepath.Base(name)+".*")
	if err != nil {
		return err
	}
	_, err = file.Write(data)
	if closeErr := file.Close(); err == nil {
		err = closeErr
	}
	if err == nil {
		err = os.Chmod(file.Name(), 0o644)
	}
	if err == nil {
		err = os.Rename(file.Name(), name)
	}
	if err != nil {
		_ = os.Remove(file.Name())
	}
	return err
}

// cacheFolder gives the module cache of localtest, and makes it: localtest-modules in STEGO_TEST_RUNS when that
// variable names a folder, else in the user cache folder. It refuses a folder in the temporary folder, and the
// GOMODCACHE of the go command, which other tools fill unchecked.
func cacheFolder(goTool string) (string, error) {
	base := os.Getenv("STEGO_TEST_RUNS")
	if base == "" {
		cache, err := os.UserCacheDir()
		if err != nil {
			return "", fmt.Errorf("find the user cache folder for the module cache of localtest: %w; set STEGO_TEST_RUNS", err)
		}
		base = cache
	}
	folder, err := filepath.Abs(filepath.Join(base, "localtest-modules"))
	if err != nil {
		return "", err
	}
	tmp, _ := filepath.Abs(os.TempDir())
	if tmp != "" && (folder == tmp || strings.HasPrefix(folder, tmp+string(filepath.Separator))) {
		return "", fmt.Errorf("the module cache of localtest %s is in the temporary folder %s; set STEGO_TEST_RUNS to a persistent folder", folder, tmp)
	}
	// The shared GOMODCACHE is read with no toolchain switch: once with no go env file, as the inner go commands read
	// it, and once with the go env file of the user, which can name the cache that the go commands of the user fill
	// (security review after the merge of PR #19, F1).
	var userEnv []string
	for _, entry := range os.Environ() {
		if key, _, _ := strings.Cut(entry, "="); key != "GOTOOLCHAIN" {
			userEnv = append(userEnv, entry)
		}
	}
	for _, env := range [][]string{ownGoEnv(), append(userEnv, "GOTOOLCHAIN=local")} {
		command := exec.Command(goTool, "env", "GOMODCACHE")
		command.Env = env
		shared, err := command.Output()
		if err != nil {
			return "", fmt.Errorf("read the shared GOMODCACHE with %s: %v", goTool, err)
		}
		if abs, err := filepath.Abs(strings.TrimSpace(string(shared))); err == nil && (abs == folder || strings.HasPrefix(folder, abs+string(filepath.Separator))) {
			return "", fmt.Errorf("the module cache of localtest %s is in the shared GOMODCACHE %s", folder, abs)
		}
	}
	if _, err := os.Stat(folder); errors.Is(err, fs.ErrNotExist) {
		if err := firstFill(folder, os.Stderr, freeSpace); err != nil {
			return "", err
		}
	}
	if err := os.MkdirAll(folder, 0o755); err != nil {
		return "", fmt.Errorf("make the module cache of localtest %s: %w", folder, err)
	}
	return folder, nil
}

// cacheSize is about the size of the module cache of localtest when it is full: the modules of testdata/modules,
// testdata/modules-other and the build of ./cmd/stego.
const cacheSize = 3 << 30

// freeSpace gives the bytes that the file system of the path has free for this user.
var freeSpace = func(path string) (uint64, error) {
	var st syscall.Statfs_t
	if err := syscall.Statfs(path, &st); err != nil {
		return 0, err
	}
	return st.Bavail * uint64(st.Bsize), nil
}

// firstFill is the step before the first fill of the module cache of localtest in folder, which does not exist yet:
// it writes one notice line with the folder, its size when full and how to keep it elsewhere or remove it, and
// refuses the fill when the file system of the folder has less than two times that size free (owner disk note,
// 2026-11-27). free gives the free bytes of the nearest folder that exists.
func firstFill(folder string, out io.Writer, free func(string) (uint64, error)) error {
	fmt.Fprintf(out, "localtest: the first fill writes the checked module cache, about %d GB, to %s; set STEGO_TEST_RUNS to a folder to keep it there, or remove the folder to free the space\n", cacheSize>>30, folder)
	existing := filepath.Dir(folder)
	for {
		if _, err := os.Stat(existing); err == nil || filepath.Dir(existing) == existing {
			break
		}
		existing = filepath.Dir(existing)
	}
	available, err := free(existing)
	if err != nil {
		return fmt.Errorf("find the free space for the module cache of localtest at %s: %w", existing, err)
	}
	if available < 2*cacheSize {
		return fmt.Errorf("the module cache of localtest needs about %d GB at %s, and its file system has %d MB free, less than %d GB; free space there, or set STEGO_TEST_RUNS to a folder on a file system with more free space", cacheSize>>30, folder, available>>20, 2*cacheSize>>30)
	}
	return nil
}

// command runs the tool and gives its standard output, or an error with its standard error.
func command(ctx context.Context, path string, args ...string) (string, error) {
	return commandEnv(ctx, nil, path, args...)
}

// commandEnv is command with the environment env, or the environment of the test when env is nil.
func commandEnv(ctx context.Context, env []string, path string, args ...string) (string, error) {
	var stdout, stderr bytes.Buffer
	cmd := exec.CommandContext(ctx, path, args...)
	cmd.Env = env
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	if err := cmd.Run(); err != nil {
		var exit *exec.ExitError
		if errors.As(err, &exit) || stderr.Len() > 0 {
			return "", fmt.Errorf("%s %s: %v: %s", path, args[0], err, strings.TrimSpace(stderr.String()))
		}
		return "", fmt.Errorf("%s %s: %w", path, args[0], err)
	}
	return stdout.String(), nil
}

// suffix is 12 random hexadecimal digits.
func suffix() string {
	var b [6]byte
	if _, err := rand.Read(b[:]); err != nil {
		panic(err)
	}
	return hex.EncodeToString(b[:])
}

// downloadTries is the most runs of one go mod download of the fill, and downloadWait the wait before the second run;
// each further run waits one downloadWait more.
const (
	downloadTries = 4
	downloadWait  = 2 * time.Second
)

// The text of a go mod download that failed tells a transport fault of proxy.golang.org or sum.golang.org (an HTTP/2
// stream error, a connection reset, a timeout, an HTTP 5xx, each on a line that names the https URL that the go command
// read) from an answer: a checksum mismatch (SECURITY ERROR), a 404 or a 410. Any other error is no transport fault. An answer always wins: a run whose text holds one is not run again, also when another module of the
// run had a transport fault. A go command that only could not read the sum database prints "verifying module:" or
// "verifying go.mod:" too, before the read that failed (batch-1122); "verifying" alone tells nothing. proxytest
// (Building) keeps the same rule: Building does not import Supplying (ST-STD-CODE-R03).
var (
	transportFault = regexp.MustCompile(`https://.*(stream error|connection reset|i/o timeout|TLS handshake timeout|Client\.Timeout exceeded|timeout awaiting response headers|connection timed out|: 5[0-9][0-9] [A-Z][a-z])`)
	downloadAnswer = regexp.MustCompile(`SECURITY ERROR|checksum mismatch|: (404|410) `)
)

// retryTransport runs one go mod download -json of the fill (run gives its output, its standard error and its error)
// and runs it again, up to downloadTries runs with a short wait (sleep) before each, while it fails only by a transport
// fault: its error text (downloadFailure) matches transportFault and not downloadAnswer, and ctx is not done. It gives
// the result of the last run, which the fill checks as before, and the number of runs. The environment of the run does
// not change: GOSUMDB stays on, and each run checks each module against go.sum or the sum database again.
func retryTransport(ctx context.Context, run func() ([]byte, []byte, error), sleep func(time.Duration)) ([]byte, []byte, error, int) {
	for try := 1; ; try++ {
		output, stderr, err := run()
		text, failed := downloadFailure(output, stderr, err)
		if !failed || try == downloadTries || ctx.Err() != nil || !transportFault.MatchString(text) || downloadAnswer.MatchString(text) {
			return output, stderr, err, try
		}
		sleep(time.Duration(try) * downloadWait)
	}
}

// downloadFailure gives the text of the errors of one go mod download -json, its standard error and the Error of each
// module of its output, not the paths of the modules, and whether the run failed. An output that does not decode gives
// no text: the fill fails on it.
func downloadFailure(output, stderr []byte, err error) (string, bool) {
	failed := err != nil
	text := []string{string(stderr)}
	decoder := json.NewDecoder(bytes.NewReader(output))
	for decoder.More() {
		var result struct{ Error string }
		if decoder.Decode(&result) != nil {
			return "", true
		}
		if result.Error != "" {
			failed = true
			text = append(text, result.Error)
		}
	}
	return strings.Join(text, "\n"), failed
}
