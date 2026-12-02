package compiler

import (
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// acceptanceTD02 is the accepted rest-crud declaration of ST-DECL-TD02, without the settings of the runtime data
// path, which no fault of an experimental acceptance needs.
const acceptanceTD02 = `kind: service
name: todo-svc
archetype: rest-crud
language: go
base_path: /api/todo/v1
entities:
  - name: Todo
    fields:
      - {name: title, type: string, min_length: 1, max_length: 255}
      - {name: done, type: bool, default: false}
collections:
  todos:
    entity: Todo
    operations: [create, read, update, delete, list]
`

// rhSSOUse changes ST-DECL-TD02 to use rh-sso-auth: the override of its own port brings it into the active set.
const rhSSOUse = `overrides:
  rh-sso-auth-provider: rh-sso-auth
  rh-sso-auth:
    issuer: https://sso.example.com/auth/realms/example
    audience: todo-svc
`

// acceptanceRegistry writes the registry of ST-DECL-TD01: the registry of the commit under test, with rh-sso-auth at
// the stage given and the sunset 2099-12-31. An experiment owns only its own port (ST-SUP-INV03), so the fixture's
// rh-sso-auth provides the port rh-sso-auth-provider in place of auth-provider, which the ga jwt-auth provides
// (ST-DECL-Q53). The runtime library is left out: checking does not read it.
func acceptanceRegistry(t *testing.T, stage string) string {
	t.Helper()
	source, dir := filepath.Join("..", "..", "registry"), t.TempDir()
	err := filepath.WalkDir(source, func(path string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(source, path)
		if entry.IsDir() {
			if rel == "runtime" {
				return filepath.SkipDir
			}
			return os.MkdirAll(filepath.Join(dir, rel), 0o755)
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		if rel == filepath.Join("components", "rh-sso-auth", "component.yaml") {
			changed := strings.Replace(string(data), "\nstage: ga\n", "\nstage: "+stage+"\nsunset: 2099-12-31\n", 1)
			changed = strings.ReplaceAll(changed, "auth-provider", "rh-sso-auth-provider")
			if !strings.Contains(changed, "stage: "+stage) || !strings.Contains(changed, "rh-sso-auth-provider") {
				t.Fatalf("the shipped rh-sso-auth is not at stage ga")
			}
			data = []byte(changed)
		}
		return os.WriteFile(filepath.Join(dir, rel), data, 0o644)
	})
	if err != nil {
		t.Fatal(err)
	}
	return dir
}

// acceptanceFaultsOf checks the declaration against the registry, as stego validate does, and gives the faults of
// the rule experimental-acceptance.
func acceptanceFaultsOf(t *testing.T, registryDir, declaration string) []ValidationError {
	t.Helper()
	project := t.TempDir()
	writeFile(t, filepath.Join(project, "service.yaml"), declaration)
	result, err := Validate(ReconcilerInput{ProjectDir: project, RegistryDir: registryDir, ModuleName: "example.com/todo-svc", GoVersion: "1.26.11"})
	if err != nil {
		t.Fatal(err)
	}
	var faults []ValidationError
	for _, fault := range result.Errors {
		if fault.Rule == "experimental-acceptance" {
			faults = append(faults, fault)
		}
	}
	return faults
}

// acceptanceOfRHSSO is an experimental_acceptances block with one acceptance of the fields given.
func acceptanceOfRHSSO(fields string) string {
	return "experimental_acceptances:\n  - {" + fields + "}\n"
}

func TestExperimentalAcceptance(t *testing.T) {
	alpha := acceptanceRegistry(t, "alpha")

	t.Run("ST-DECL-INV14-T A component that is not ga is refused unless the declaration accepts it by name, with a reason and a date", func(t *testing.T) {
		atClock(t, "2099-01-01T00:00:00Z")
		with := acceptanceTD02 + rhSSOUse
		refused := map[string]struct {
			registry, declaration string
			lacks                 []string
		}{
			"no acceptance":                     {alpha, with, []string{"does not accept it by name"}},
			"an acceptance of another name":     {alpha, with + acceptanceOfRHSSO("component: jwt-auth, accepted_until: 2099-06-01, reason: pilot"), []string{"does not accept it by name"}},
			"an acceptance with no reason":      {alpha, with + acceptanceOfRHSSO("component: rh-sso-auth, accepted_until: 2099-06-01"), []string{"gives no reason"}},
			"an acceptance with a blank reason": {alpha, with + acceptanceOfRHSSO("component: rh-sso-auth, accepted_until: 2099-06-01, reason: '  '"), []string{"gives no reason"}},
			"an acceptance with no date":        {alpha, with + acceptanceOfRHSSO("component: rh-sso-auth, reason: pilot"), []string{"gives no date", "accepted_until"}},
			"no acceptance, rh-sso-auth beta":   {acceptanceRegistry(t, "beta"), with, []string{"does not accept it by name", "beta"}},
		}
		for name, c := range refused {
			faults := acceptanceFaultsOf(t, c.registry, c.declaration)
			if len(faults) != 1 {
				t.Fatalf("%s: %d faults of the acceptance %v, want one", name, len(faults), faults)
			}
			for _, want := range append([]string{"rh-sso-auth"}, c.lacks...) {
				if !strings.Contains(faults[0].Message, want) {
					t.Errorf("%s: the fault %q does not name %q", name, faults[0].Message, want)
				}
			}
		}
		for name, declaration := range map[string]string{
			"an acceptance of rh-sso-auth with a reason and a date": with + acceptanceOfRHSSO("component: rh-sso-auth, accepted_until: 2099-06-01, reason: the realm of the pilot is on RH-SSO"),
			"TD02 unchanged, with ga components only":               acceptanceTD02,
		} {
			if faults := acceptanceFaultsOf(t, alpha, declaration); len(faults) != 0 {
				t.Errorf("%s: refused with %v", name, faults)
			}
		}
	})

	t.Run("ST-DECL-INV16-T A declaration is accepted to the end of the date of an acceptance it holds in UTC, and refused from the next day in UTC", func(t *testing.T) {
		declaration := acceptanceTD02 + rhSSOUse + acceptanceOfRHSSO("component: rh-sso-auth, accepted_until: 2099-06-01, reason: the realm of the pilot is on RH-SSO")
		instants := []struct {
			at       string
			accepted bool
		}{
			{"2099-05-31T12:00:00Z", true},
			{"2099-06-01T23:59:59Z", true},
			{"2099-06-02T00:00:00Z", false},
			{"2099-06-02T00:30:00+02:00", true},  // 2099-06-01T22:30:00Z
			{"2099-06-01T20:00:00-05:00", false}, // 2099-06-02T01:00:00Z
			{"2099-06-02T12:00:00Z", false},
		}
		// The process time zone is UTC, and then UTC+14, which is a day ahead of UTC for ten hours of each day.
		kiritimati, err := time.LoadLocation("Pacific/Kiritimati")
		if err != nil {
			t.Fatal(err)
		}
		savedLocal, savedClock := time.Local, acceptanceClock
		t.Cleanup(func() { time.Local, acceptanceClock = savedLocal, savedClock })
		for _, zone := range []*time.Location{time.UTC, kiritimati} {
			time.Local = zone
			for _, instant := range instants {
				at, err := time.Parse(time.RFC3339, instant.at)
				if err != nil {
					t.Fatal(err)
				}
				// The clock gives the instant in its own offset, and as the machine's clock does, in the process
				// time zone.
				for _, now := range []time.Time{at, at.In(time.Local)} {
					acceptanceClock = func() time.Time { return now }
					faults := acceptanceFaultsOf(t, alpha, declaration)
					switch {
					case instant.accepted && len(faults) != 0:
						t.Errorf("TZ=%s, at %s: refused with %v", zone, now, faults)
					case !instant.accepted && len(faults) != 1:
						t.Errorf("TZ=%s, at %s: %d faults %v, want one", zone, now, len(faults), faults)
					case !instant.accepted && (!strings.Contains(faults[0].Message, "rh-sso-auth") || !strings.Contains(faults[0].Message, "2099-06-01")):
						t.Errorf("TZ=%s, at %s: the fault %q does not name rh-sso-auth and the date 2099-06-01", zone, now, faults[0].Message)
					}
				}
			}
		}
	})
}
