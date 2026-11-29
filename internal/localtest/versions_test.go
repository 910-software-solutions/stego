package localtest

import (
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
)

// TestPostgresVersionsFixed: a test cannot change the servers of the version tests, and a list with other variables,
// an image that is not pinned by digest, or other initdb arguments starts no server (sec-45 L2, ST-SUP-Q229).
func TestPostgresVersionsFixed(t *testing.T) {
	t.Run("ST-STD-LOCAL-R04-T06 The PostgreSQL servers of the version tests are fixed: three named variables, each image by digest", func(t *testing.T) {
		first := PostgresVersions()
		if len(first) != 3 {
			t.Fatalf("the version tests give %d servers, want 3", len(first))
		}
		first[0].Image = "postgres:16"
		first[1].Variable = "GOFLAGS"
		if again := PostgresVersions(); again[0].Image == "postgres:16" || again[1].Variable == "GOFLAGS" || postgresVersions[0].Image == "postgres:16" {
			t.Fatal("a change to the copy of PostgresVersions changes the servers of the version tests")
		}
		// Each server has an address, so only the check can refuse a list.
		for _, version := range PostgresVersions() {
			t.Setenv(version.Variable, "postgres://127.0.0.1:1/postgres")
		}
		if err := checkPostgresVersions(PostgresVersions()); err != nil {
			t.Fatal("the servers of the version tests are refused:", err)
		}
		for name, change := range map[string]func([]PostgresVersion) []PostgresVersion{
			"a go setting":           func(v []PostgresVersion) []PostgresVersion { v[1].Variable = "GOFLAGS"; return v },
			"another server address": func(v []PostgresVersion) []PostgresVersion { v[0].Variable = "STEGO_TEST_POSTGRES_DSN"; return v },
			"a variable two times":   func(v []PostgresVersion) []PostgresVersion { v[2].Variable = v[0].Variable; return v },
			"a fourth server":        func(v []PostgresVersion) []PostgresVersion { return append(v, v[0]) },
			"a server less":          func(v []PostgresVersion) []PostgresVersion { return v[:2] },
			"an image by tag":        func(v []PostgresVersion) []PostgresVersion { v[0].Image = "postgres:16"; return v },
			"a tag and a digest": func(v []PostgresVersion) []PostgresVersion {
				v[0].Image = strings.Replace(v[0].Image, "postgres@", "postgres:16@", 1)
				return v
			},
			"another registry": func(v []PostgresVersion) []PostgresVersion {
				v[0].Image = strings.Replace(v[0].Image, "docker.io/library/", "example.com/", 1)
				return v
			},
			"a digest and more":      func(v []PostgresVersion) []PostgresVersion { v[0].Image += "0"; return v },
			"a short digest":         func(v []PostgresVersion) []PostgresVersion { v[0].Image = v[0].Image[:len(v[0].Image)-1]; return v },
			"another initdb setting": func(v []PostgresVersion) []PostgresVersion { v[2].InitdbArgs = "--auth=trust"; return v },
		} {
			versions := change(PostgresVersions())
			if checkPostgresVersions(versions) == nil {
				t.Errorf("the check accepts %s", name)
			}
			// The check comes first: a refused list starts no container and reads no variable.
			if env, why := startPostgresVersions(versions); why == "" || env != nil {
				t.Errorf("a list with %s starts the servers", name)
			}
		}
	})
}

// TestWorkflowPostgresDigests: the PostgreSQL images of the CI job services are the images of localtest, and the
// other way round, so the local runs and CI test the same servers (sec-45 L4).
func TestWorkflowPostgresDigests(t *testing.T) {
	t.Run("ST-STD-LOCAL-R04-T07 The PostgreSQL images of the CI job services are the pinned images of localtest", func(t *testing.T) {
		digest := regexp.MustCompile(`postgres(?::[^@\s]+)?@(sha256:[0-9a-f]{64})`)
		want := []string{digest.FindStringSubmatch(PostgresImage)[1]}
		for _, version := range PostgresVersions() {
			want = append(want, digest.FindStringSubmatch(version.Image)[1])
		}
		slices.Sort(want)
		for _, workflow := range []string{"checks.yml", "postgres-recovery.yml"} {
			data, err := os.ReadFile(filepath.Join("..", "..", ".github", "workflows", workflow))
			if err != nil {
				t.Fatal(err)
			}
			var got []string
			for _, match := range digest.FindAllStringSubmatch(string(data), -1) {
				got = append(got, match[1])
			}
			slices.Sort(got)
			got = slices.Compact(got)
			if !slices.Equal(got, want) {
				t.Errorf("the PostgreSQL digests of %s are %v, but localtest gives %v", workflow, got, want)
			}
			// An image by tag only in a workflow is not pinned.
			if tagged := regexp.MustCompile(`image:\s*postgres:[^@\s]+\s`).FindString(string(data)); tagged != "" {
				t.Errorf("%s gives a PostgreSQL image by tag only: %q", workflow, tagged)
			}
		}
	})
}
