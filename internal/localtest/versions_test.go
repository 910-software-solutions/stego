package localtest

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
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
// other way round, so the local runs and CI test the same servers (sec-45 L4). The images are the image values of
// the job services in the parsed workflow (sec-48 L-b): a comment or another key holds no image.
func TestWorkflowPostgresDigests(t *testing.T) {
	t.Run("ST-STD-LOCAL-R04-T07 The PostgreSQL images of the CI job services are the pinned images of localtest", func(t *testing.T) {
		digest := regexp.MustCompile(`postgres(?::[^@\s]+)?@(sha256:[0-9a-f]{64})`)
		want := []string{digest.FindStringSubmatch(PostgresImage)[1]}
		for _, version := range PostgresVersions() {
			want = append(want, digest.FindStringSubmatch(version.Image)[1])
		}
		slices.Sort(want)
		check := func(workflow string, data []byte) []string {
			got, problems := workflowPostgresDigests(data)
			slices.Sort(got)
			got = slices.Compact(got)
			if !slices.Equal(got, want) {
				problems = append(problems, fmt.Sprintf("the PostgreSQL digests of %s are %v, but localtest gives %v", workflow, got, want))
			}
			return problems
		}
		for _, workflow := range []string{"checks.yml", "postgres-recovery.yml"} {
			data, err := os.ReadFile(filepath.Join("..", "..", ".github", "workflows", workflow))
			if err != nil {
				t.Fatal(err)
			}
			for _, problem := range check(workflow, data) {
				t.Error(problem)
			}
			// The check itself: a service image by tag, with no tag, from another repository or by another
			// digest is refused, also when the old digest stays in a comment.
			line := "image: " + strings.TrimPrefix(PostgresVersions()[0].Image, "docker.io/library/")
			if !strings.Contains(string(data), line) {
				t.Fatalf("%s has no service line %q", workflow, line)
			}
			old := strings.TrimPrefix(line, "image: ")
			for _, planted := range []string{
				"image: postgres:16 # was " + old,
				`image: "postgres:16" # was ` + old,
				"image: postgres # was " + old,
				"image: bitnami/postgresql:16 # " + old,
				"image: " + old[:len(old)-1] + "0",
				"image: docker.io/library/" + old,
				"image: " + strings.TrimPrefix(PostgresImage, "docker.io/library/") + " # " + old,
			} {
				if len(check(workflow, []byte(strings.Replace(string(data), line, planted, 1)))) == 0 {
					t.Errorf("the check passes the planted service %q in %s", planted, workflow)
				}
			}
		}
	})
}

// workflowImage is the image of a job service that the PostgreSQL tests use: the postgres repository, an optional
// tag, and a digest.
var workflowImage = regexp.MustCompile(`^postgres(?::[A-Za-z0-9_][A-Za-z0-9_.-]{0,127})?@(sha256:[0-9a-f]{64})$`)

// workflowPostgresDigests gives the digest of each job service image of the GitHub workflow data, and a problem for
// each service whose image is not a postgres image by digest, or for a workflow that does not parse.
func workflowPostgresDigests(data []byte) ([]string, []string) {
	var workflow struct {
		Jobs map[string]struct {
			Services map[string]struct {
				Image string `yaml:"image"`
			} `yaml:"services"`
		} `yaml:"jobs"`
	}
	if err := yaml.Unmarshal(data, &workflow); err != nil {
		return nil, []string{"the workflow does not parse: " + err.Error()}
	}
	var digests, problems []string
	for job, value := range workflow.Jobs {
		for service, container := range value.Services {
			match := workflowImage.FindStringSubmatch(container.Image)
			if match == nil {
				problems = append(problems, fmt.Sprintf("the service %s of the job %s has the image %q, want postgres@sha256:<digest>", service, job, container.Image))
				continue
			}
			digests = append(digests, match[1])
		}
	}
	return digests, problems
}
