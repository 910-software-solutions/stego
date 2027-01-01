package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/910-software-solutions/stego/internal/compiler"
	"github.com/910-software-solutions/stego/internal/types"
)

// compatResult is stego compat --json as the test reads it, with no STEGO code.
type compatResult struct {
	BaseRef    string `json:"base_ref"`
	BaseCommit string `json:"base_commit"`
	Faults     []struct {
		Rule    string `json:"rule"`
		Entity  string `json:"entity"`
		Field   string `json:"field"`
		Message string `json:"message"`
		Declare []struct {
			ID    string `json:"id"`
			Kind  string `json:"kind"`
			Field string `json:"field"`
			From  string `json:"from"`
			Needs string `json:"needs"`
			Phase string `json:"phase"`
		} `json:"declare"`
	} `json:"faults"`
	Warnings []struct {
		Entity string `json:"entity"`
		Field  string `json:"field"`
		Stores []struct {
			Store     string `json:"store"`
			Retention string `json:"retention"`
		} `json:"stores"`
	} `json:"warnings"`
}

// exitCode gives the exit status of a finished stego run.
func exitCode(t *testing.T, err error) int {
	t.Helper()
	if err == nil {
		return 0
	}
	var exit *exec.ExitError
	if !errors.As(err, &exit) {
		t.Fatalf("stego did not run: %v", err)
	}
	return exit.ExitCode()
}

// compat runs stego compat in the service folder and gives its output and exit status.
func (s *smallService) compat(t *testing.T, args ...string) (string, int) {
	t.Helper()
	stdout, stderr, err := s.stego(t, append([]string{"compat"}, args...)...)
	return stdout + stderr, exitCode(t, err)
}

func (s *smallService) compatJSON(t *testing.T) (compatResult, int) {
	t.Helper()
	stdout, stderr, err := s.stego(t, "compat", "--base", "HEAD", "--json")
	var result compatResult
	if jsonErr := json.Unmarshal([]byte(stdout), &result); jsonErr != nil {
		t.Fatalf("stego compat --json printed no JSON object: %v\n%s%s", jsonErr, stdout, stderr)
	}
	return result, exitCode(t, err)
}

// noteFields gives the declaration of ST-GEN-TD03 with other fields of Note.
func noteFields(fields string) string {
	return strings.Replace(smallServiceDeclaration, "fields: [{name: title, type: string}]", "fields: "+fields, 1)
}

const (
	renamedTitle = "[{name: heading, type: string}]"
	retypedTitle = "[{name: title, type: int32}]"
	titleRetype  = "schema_changes:\n  - {id: note-title-retype, kind: retype, entity: Note, field: title, from: string, conversion: text_to_integer, inverse_conversion: integer_to_text, fill_value: 0}\nschema_history:\n  - {change: note-title-retype, phase: expand}\n"
	titleUnique  = "invariants:\n  - {name: unique_title, kind: unique, on: Note, by: [title]}\nschema_changes:\n  - {id: note-title-unique, kind: unique, entity: Note, field: unique_title}\nschema_history:\n  - {change: note-title-unique, phase: expand}\n"
)

func TestCompat(t *testing.T) {
	t.Parallel()
	t.Run("ST-GEN-UC14-R01-T01 A base declaration that is not the one its record names is refused", func(t *testing.T) {
		t.Parallel()
		s := newSmallService(t)
		recorded := s.record(t)["last_applied"].(map[string]any)["service_hash"].(string)
		changed := strings.Replace(smallServiceDeclaration, "{name: title, type: string}", "{name: title, type: string, max_length: 80}", 1)
		s.write(t, "service.yaml", changed)
		git(t, s.service, "commit", "-q", "-am", "change max_length without apply")
		commit := git(t, s.service, "rev-parse", "HEAD")
		output, code := s.compat(t, "--base", "HEAD")
		if code != 1 {
			t.Fatalf("exit %d, want 1:\n%s", code, output)
		}
		sum := sha256.Sum256([]byte(changed))
		base := hex.EncodeToString(sum[:])
		for _, want := range []string{"HEAD", commit, recorded, base} {
			if !strings.Contains(output, want) {
				t.Errorf("the fault does not name %q:\n%s", want, output)
			}
		}
		// Plan refuses the same base, and its last line asks for no schema change, as the fault needs none
		// (walkthrough 7, rank 3).
		stdout, stderr, err := s.stego(t, "plan", "--base", "HEAD")
		if code := exitCode(t, err); code == 0 || !strings.Contains(stderr, "correct each fault as its text says") || strings.Contains(stdout+stderr, "declare the schema changes") {
			t.Fatalf("plan gave exit %d, want a refusal that asks to correct each fault and names no schema change:\n%s%s", code, stdout, stderr)
		}
		// The last line also names the flag that takes the release tag, as the base that the author means is often
		// a tag and not the branch (walkthrough 8 and 9, rank 3).
		if !strings.Contains(stderr, "--base <release tag>") {
			t.Fatalf("plan's refusal does not name --base <release tag>:\n%s", stderr)
		}
	})
	t.Run("ST-GEN-INV38-T A changed body of a released migration is refused by compat, plan and apply", func(t *testing.T) {
		t.Parallel()
		s := newSmallService(t)
		// The unchanged head passes.
		if output, code := s.compat(t, "--base", "HEAD"); code != 0 {
			t.Fatalf("compat of the unchanged head gave exit %d:\n%s", code, output)
		}
		// The base is a release whose generator wrote another body of 001_initial: its record lists another digest.
		record := s.read(t, ".stego/state.yaml")
		file := regexp.MustCompile(`(?m)^(\s+)(\S*migrations/001_initial\.sql): ([0-9a-f]{64})$`)
		match := file.FindStringSubmatch(record)
		if match == nil {
			t.Fatalf("the record lists no 001_initial.sql:\n%s", record)
		}
		sum := sha256.Sum256([]byte("CREATE TABLE notes_of_an_earlier_release (id uuid PRIMARY KEY);\n"))
		earlier := hex.EncodeToString(sum[:])
		s.write(t, ".stego/state.yaml", sealRecord(strings.Replace(record, match[0], match[1]+match[2]+": "+earlier, 1)))
		git(t, s.service, "commit", "-q", "-am", "the record of a release with another body of 001_initial")
		// The working folder keeps the record of the head, which apply wrote.
		s.write(t, ".stego/state.yaml", record)
		output, code := s.compat(t, "--base", "HEAD")
		if code != 1 {
			t.Fatalf("compat gave exit %d, want 1:\n%s", code, output)
		}
		for _, want := range []string{"ST-GEN-INV38", "001_initial", match[2], match[3], earlier, "never changes", "new schema step"} {
			if !strings.Contains(output, want) {
				t.Errorf("the fault of compat does not name %q:\n%s", want, output)
			}
		}
		for _, verb := range []string{"plan", "apply"} {
			before := s.read(t, ".stego/state.yaml")
			stdout, stderr, err := s.stego(t, verb, "--base", "HEAD")
			if code := exitCode(t, err); code == 0 || !strings.Contains(stdout+stderr, "ST-GEN-INV38") || !strings.Contains(stdout+stderr, "nothing is written") {
				t.Fatalf("%s gave exit %d, want the refusal of the changed body:\n%s%s", verb, code, stdout, stderr)
			}
			if s.read(t, ".stego/state.yaml") != before {
				t.Fatalf("the refused %s changed the record", verb)
			}
		}
		if _, err := os.Stat(filepath.Join(s.service, ".stego", "plan.yaml")); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("the refused plan saved a plan: %v", err)
		}
	})
	t.Run("ST-GEN-INV38-T compat warns that a committed migrate.go and its digest that a new generation does not give are not the gate, and names plan --base", func(t *testing.T) {
		t.Parallel()
		s := newSmallService(t)
		if output, code := s.compat(t, "--base", "HEAD"); code != 0 || strings.Contains(output, "warning:") || strings.Contains(output, "note: compat did not generate") {
			t.Fatalf("compat of the unchanged head gave exit %d or a warning:\n%s", code, output)
		}
		// An author changes the generated migrate.go by hand and gives the record its new digest: compat checks the
		// committed files, so it warns that a new generation gives other files (security review of PR #476, L1).
		record := s.read(t, ".stego/state.yaml")
		match := regexp.MustCompile(`(?m)^(\s+)(\S*/migrate\.go): ([0-9a-f]{64})$`).FindStringSubmatch(record)
		if match == nil {
			t.Fatalf("the record lists no migrate.go:\n%s", record)
		}
		edited := s.read(t, filepath.Join("out", filepath.FromSlash(match[2]))) + "\n// An edit by hand.\n"
		s.write(t, filepath.Join("out", filepath.FromSlash(match[2])), edited)
		sum := sha256.Sum256([]byte(edited))
		s.write(t, ".stego/state.yaml", sealRecord(strings.Replace(record, match[0], match[1]+match[2]+": "+hex.EncodeToString(sum[:]), 1)))
		output, code := s.compat(t, "--base", "HEAD")
		if code != 0 {
			t.Fatalf("compat gave exit %d, want 0, as the warning changes no exit status:\n%s", code, output)
		}
		for _, want := range []string{"warning: out/" + match[2], "new generation of the head", "stego plan --base HEAD is the gate of ST-GEN-INV38"} {
			if !strings.Contains(output, want) {
				t.Errorf("the warning of compat does not hold %q:\n%s", want, output)
			}
		}
		// The JSON on stdout stays one object, as the warning goes to stderr.
		if result, code := s.compatJSON(t); code != 0 || len(result.Faults) != 0 {
			t.Fatalf("compat --json gave exit %d and %d faults, want 0 and none", code, len(result.Faults))
		}
		// With a registry that does not resolve, compat notes a fixed cause class and never the error text, which can
		// hold a URL with credentials (security review of PR #482, L2).
		s.entries = append(append([]string{}, s.entries...), "STEGO_REGISTRY="+filepath.Join(t.TempDir(), "user:s3cr3t-token@nowhere"))
		output, code = s.compat(t, "--base", "HEAD")
		note := regexp.MustCompile(`(?m)^note: compat did not generate the head \(cause: (registry|generation)\).*$`).FindString(output)
		if code != 0 || note == "" || strings.Contains(note, "s3cr3t-token") || strings.Contains(note, "nowhere") {
			t.Fatalf("compat with a registry that does not resolve gave exit %d and the note %q, want 0 and a note with the cause class and no error text:\n%s", code, note, output)
		}
	})
	t.Run("ST-GEN-INV38-T A seal expand step whose base body holds the seal checkpoints passes compat, plan and apply, and no other body does", func(t *testing.T) {
		t.Parallel()
		s := newHiddenNotes(t)
		s.write(t, "service.yaml", hiddenNotes(noteFields("[{name: title, type: string}, {name: body, type: string, optional: true, sensitivity: pii}]")))
		s.must(t, "apply", "--base", "HEAD")
		git(t, s.service, "add", "-A")
		git(t, s.service, "commit", "-q", "-m", "body in clear")
		sealed := strings.Replace(strings.Replace(s.read(t, "service.yaml"), "sensitivity: pii", "sensitivity: secret", 1),
			"schema_changes:\n", "schema_changes:\n  - {id: note-body-seal, kind: seal, entity: Note, field: body, from: pii}\n", 1) +
			"  - {change: note-body-seal, phase: expand}\n"
		s.write(t, "service.yaml", sealed)
		s.must(t, "apply", "--base", "HEAD")
		git(t, s.service, "add", "-A")
		git(t, s.service, "commit", "-q", "-m", "the release of the seal")
		// The generated migrate.go registers the digests of the bodies that postgres-adapter 6.14.0 to 6.20.0 wrote
		// for the expand step of the seal, with the text of the seal checkpoints in them (ST-SUP-RC01-OC51).
		const expand = "step_0002_note-body-seal_expand"
		call := regexp.MustCompile(`RegisterEarlierDigests\("` + expand + `", "([0-9a-f]{64})"`).FindStringSubmatch(s.read(t, "out/internal/storage/migrate.go"))
		if call == nil {
			t.Fatalf("migrate.go registers no earlier digest of %s", expand)
		}
		earlier := call[1]
		record := s.read(t, ".stego/state.yaml")
		line := func(file string) []string {
			match := regexp.MustCompile(`(?m)^(\s+)(\S*migrations/` + regexp.QuoteMeta(file) + `): ([0-9a-f]{64})$`).FindStringSubmatch(record)
			if match == nil {
				t.Fatalf("the record lists no %s:\n%s", file, record)
			}
			return match
		}
		// base commits a record at the base whose digest of file is digest, as a release of an earlier generator
		// wrote it, and keeps the record of the head, which apply wrote, in the working folder.
		base := func(file, digest string) {
			match := line(file)
			s.write(t, ".stego/state.yaml", sealRecord(strings.Replace(record, match[0], match[1]+match[2]+": "+digest, 1)))
			git(t, s.service, "commit", "-q", "-am", "the record of a release whose "+file+" has the digest "+digest)
			s.write(t, ".stego/state.yaml", record)
		}
		// The release of an earlier adapter wrote the expand step of the seal with the seal checkpoints in its body.
		base(expand+".sql", earlier)
		if output, code := s.compat(t, "--base", "HEAD"); code != 0 || strings.Contains(output, "ST-GEN-INV38") {
			t.Fatalf("compat over the earlier body of the seal step gave exit %d, want 0 and no fault:\n%s", code, output)
		}
		for _, verb := range []string{"plan", "apply"} {
			if stdout, stderr, err := s.stego(t, verb, "--base", "HEAD"); err != nil || strings.Contains(stdout+stderr, "ST-GEN-INV38") {
				t.Fatalf("%s over the earlier body of the seal step: %v, want no fault:\n%s%s", verb, err, stdout, stderr)
			}
		}
		// A file of migrate.go that apply did not write gives no earlier digest: a hand edit that registers the
		// digest of another body does not make compat accept it.
		other := sha256.Sum256([]byte("ALTER TABLE public.\"notes\" ADD COLUMN \"body_sealed\" text;\n"))
		otherDigest := hex.EncodeToString(other[:])
		migrate := s.read(t, "out/internal/storage/migrate.go")
		s.write(t, "out/internal/storage/migrate.go", strings.Replace(migrate, call[0], `RegisterEarlierDigests("`+expand+`", "`+otherDigest+`", "`+earlier+`"`, 1))
		base(expand+".sql", otherDigest)
		if output, code := s.compat(t, "--base", "HEAD"); code != 1 || !strings.Contains(output, "ST-GEN-INV38") || !strings.Contains(output, expand) {
			t.Fatalf("compat over another body of the seal step with a hand-edited migrate.go gave exit %d, want 1 and the fault:\n%s", code, output)
		}
		s.write(t, "out/internal/storage/migrate.go", migrate)
		// Another body of the seal step, and the earlier digest of the seal step as the digest of another migration,
		// are each refused by compat, plan and apply: an earlier digest counts only for its own migration.
		for _, c := range []struct{ file, digest string }{{expand + ".sql", otherDigest}, {"001_initial.sql", earlier}} {
			base(c.file, c.digest)
			name := strings.TrimSuffix(c.file, ".sql")
			if output, code := s.compat(t, "--base", "HEAD"); code != 1 || !strings.Contains(output, "ST-GEN-INV38") || !strings.Contains(output, "the migration "+name+" has another body") {
				t.Fatalf("compat over the digest %s of %s gave exit %d, want 1 and the fault that names it:\n%s", c.digest, name, code, output)
			}
			for _, verb := range []string{"plan", "apply"} {
				stdout, stderr, err := s.stego(t, verb, "--base", "HEAD")
				if code := exitCode(t, err); code == 0 || !strings.Contains(stdout+stderr, "the migration "+name+" has another body") || !strings.Contains(stdout+stderr, "nothing is written") {
					t.Fatalf("%s over the digest %s of %s gave exit %d, want the refusal of the changed body:\n%s%s", verb, c.digest, name, code, stdout, stderr)
				}
			}
		}
	})
	t.Run("ST-GEN-UC14-R02-T01 With no record at the base ref, any stored shape is accepted", func(t *testing.T) {
		t.Parallel()
		s := newSmallService(t)
		fresh := filepath.Join(t.TempDir(), "notes")
		if err := os.MkdirAll(fresh, 0o755); err != nil {
			t.Fatal(err)
		}
		writeFile(t, fresh, "service.yaml", smallServiceDeclaration, 0o644)
		git(t, fresh, "init", "-q")
		git(t, fresh, "add", "-A")
		git(t, fresh, "commit", "-q", "-m", "first declaration, no record")
		writeFile(t, fresh, "service.yaml", noteFields("[{name: heading, type: string}, {name: owner, type: string}]"), 0o644)
		s.service = fresh
		output, code := s.compat(t, "--base", "HEAD")
		if code != 0 || !strings.Contains(output, "No fault: the base holds no record") {
			t.Fatalf("exit %d, want 0 and no fault:\n%s", code, output)
		}
	})
	t.Run("ST-GEN-UC14-R01-T01 A base that cannot be read whole is refused, and the caller's Git variables do not move the check", func(t *testing.T) {
		t.Parallel()
		s := newSmallService(t)
		s.entries = append(append([]string{}, s.entries...), "GIT_DIR="+filepath.Join(s.parent, "no-such-repository"), "GIT_OBJECT_DIRECTORY="+filepath.Join(s.parent, "no-such-objects"))
		if output, code := s.compat(t, "--base", "HEAD"); code != 0 {
			t.Fatalf("with GIT_DIR and GIT_OBJECT_DIRECTORY set: exit %d, want 0:\n%s", code, output)
		}
		big := strings.Repeat("# padding\n", 500_000)
		s.write(t, "service.yaml", smallServiceDeclaration+big)
		git(t, s.service, "commit", "-q", "-am", "a declaration larger than a declaration may be")
		if output, code := s.compat(t, "--base", "HEAD"); code != 2 || !strings.Contains(output, "at most") {
			t.Errorf("an oversized base declaration: exit %d, want 2 and the limit:\n%s", code, output)
		}
		git(t, s.service, "reset", "-q", "--hard", "HEAD~1")
		blob := git(t, s.service, "rev-parse", "HEAD:.stego/state.yaml")
		if err := os.Remove(filepath.Join(s.service, ".git", "objects", blob[:2], blob[2:])); err != nil {
			t.Fatal(err)
		}
		s.write(t, "service.yaml", noteFields(renamedTitle))
		if output, code := s.compat(t, "--base", "HEAD"); code != 2 {
			t.Errorf("an unreadable base record: exit %d, want 2, not a base with no record:\n%s", code, output)
		}
	})
	t.Run("ST-GEN-UC14-R02-T01 A base with no service.yaml at the folder's path is refused while the service has a record", func(t *testing.T) {
		t.Parallel()
		s := newSmallService(t)
		empty := git(t, s.service, "hash-object", "-t", "tree", "-w", "/dev/null")
		base := git(t, s.service, "commit-tree", empty, "-m", "the service is not at this path")
		s.write(t, "service.yaml", noteFields(renamedTitle))
		if output, code := s.compat(t, "--base", base); code != 2 || !strings.Contains(output, "holds no service.yaml at the path") {
			t.Errorf("exit %d, want 2 and a refusal that names the missing service.yaml:\n%s", code, output)
		}
		// The folder moved in the head, and the head's record is gone: the base still holds the record of a release.
		moved := filepath.Join(s.parent, "moved")
		if err := os.MkdirAll(moved, 0o755); err != nil {
			t.Fatal(err)
		}
		git(t, s.service, "checkout", "-q", "--", ".")
		git(t, s.service, "mv", "service.yaml", "moved-service.yaml")
		git(t, s.service, "commit", "-q", "-m", "keep the service at the root only in the base")
		released := git(t, s.service, "rev-parse", "HEAD~1")
		other := *s
		other.service = filepath.Join(s.service, "authz")
		writeFile(t, other.service, "service.yaml", noteFields(renamedTitle), 0o644)
		if output, code := other.compat(t, "--base", released); code != 2 || !strings.Contains(output, "it holds the record of a release in the root") {
			t.Errorf("a moved folder with no record in the head: exit %d, want 2 and the folder of the base's record:\n%s", code, output)
		}
	})
	t.Run("ST-GEN-UC14-R03-T01 Each fault names the entity, the field, the rule and the schema change and phase to declare", func(t *testing.T) {
		t.Parallel()
		s := newSmallService(t)
		heads := []struct {
			name, declaration, field string
			declare                  []string // kind, field, from, needs for each change to declare
		}{
			{"new name with no id", noteFields(renamedTitle), "title", []string{"drop title  the Definition string, first", "require heading  a fill value"}},
			{"retype", noteFields(retypedTitle), "title", []string{"retype title string a conversion and an inverse conversion"}},
			{"require", noteFields("[{name: title, type: string}, {name: owner, type: string}]"), "owner", []string{"require owner  a fill value"}},
			{"unique", smallServiceDeclaration + "invariants:\n  - {name: unique_title, kind: unique, on: Note, by: [title]}\n", "unique_title", []string{"unique unique_title  "}},
			{"drop and add", noteFields("[{name: body, type: string, optional: true}]"), "title", []string{"drop title  the Definition string, first", "add body  "}},
		}
		for _, head := range heads {
			s.write(t, "service.yaml", head.declaration)
			result, code := s.compatJSON(t)
			if code != 1 || len(result.Faults) == 0 {
				t.Errorf("%s: exit %d with %d fault(s), want 1 and a fault: %+v", head.name, code, len(result.Faults), result.Faults)
				continue
			}
			// Each other fault tells that the same change breaks a client of the API, so one run names both
			// (ST-GEN-INV46).
			for _, other := range result.Faults[1:] {
				if other.Rule != "ST-GEN-INV46" || other.Entity != "Note" || len(other.Declare) != 0 {
					t.Errorf("%s: want no second fault but those of the API, got %+v", head.name, other)
				}
			}
			fault := result.Faults[0]
			if fault.Entity != "Note" || fault.Field != head.field || fault.Rule != "ST-GEN-INV33" {
				t.Errorf("%s: the fault names %s.%s and the rule %s, want Note.%s and ST-GEN-INV33", head.name, fault.Entity, fault.Field, fault.Rule, head.field)
			}
			var got []string
			for _, change := range fault.Declare {
				if change.Phase != "expand" {
					t.Errorf("%s: the change %s is at %q, want expand", head.name, change.ID, change.Phase)
				}
				got = append(got, change.Kind+" "+change.Field+" "+change.From+" "+change.Needs)
			}
			if strings.Join(got, "|") != strings.Join(head.declare, "|") {
				t.Errorf("%s: the fault declares %q, want %q", head.name, got, head.declare)
			}
		}
	})
	t.Run("ST-GEN-UC14-R03-T05 A fault for a field or an entity that can only have a new name tells how to keep its values before it names a drop, and that the drop deletes them", func(t *testing.T) {
		t.Parallel()
		s := newSmallService(t)
		// The release before has a plain field, a secret field, two fields of one shape and a second entity.
		const fields = "[{name: title, type: string, max_length: 40}, {name: token, type: string, optional: true, sensitivity: secret}, {name: size, type: int32}, {name: weight, type: int32}]"
		notes := strings.Replace(secondEntityDeclaration, "fields: [{name: title, type: string}]", "fields: "+fields, 1)
		if err := os.RemoveAll(filepath.Join(s.service, ".git")); err != nil {
			t.Fatal(err)
		}
		s.write(t, "service.yaml", notes)
		s.must(t, "apply")
		git(t, s.service, "init", "-q")
		git(t, s.service, "add", "-A")
		git(t, s.service, "commit", "-q", "-m", "notes before the new names")
		const (
			loss        = "deletes them for good"
			dropLine    = "at expand, only when the stored values can go: the contract step of a drop deletes them for good"
			dropRemedy  = "declare the schema changes that it names, but a drop only when its stored values can go"
			plainRemedy = "so nothing is written: declare the schema changes that it names\n"
		)
		label := strings.NewReplacer("name: Tag\n", "name: Label\n", "entity: Tag,", "entity: Label,").Replace
		head := func(from, to string) string {
			if !strings.Contains(notes, from) {
				t.Fatalf("the declaration holds no %q", from)
			}
			return strings.ReplaceAll(notes, from, to)
		}
		for _, c := range []struct {
			name, declaration string
			// says holds the parts of the output in their order.
			says []string
			drop bool
		}{
			{"a plain field with a new name and a new length", head("{name: title, type: string, max_length: 40}", "{name: heading, type: string, max_length: 80}"), []string{
				"fault ST-GEN-INV33 Note.title: ", "If you gave the field a new name, write id: title on the line of its new name, and STEGO keeps the stored values (the one new field is heading)",
				"To remove the field and its values, declare the drop; ", loss, "declare: drop note-title-drop (Note.title)", dropLine}, true},
			{"a secret field with a new name", head("name: token", "name: api_token"), []string{
				"fault ST-GEN-INV33 Note.token: ", "write id: token on the line of its new name",
				"To remove the field and its values, declare the drop; ", loss, "declare: drop note-token-drop (Note.token)", dropLine}, true},
			{"an entity with a new name", label(notes), []string{
				"fault ST-GEN-INV33 Tag: ", "write id: Tag on the line of its new name, and STEGO keeps the stored values (the one new entity is Label)",
				"To remove the entity and its rows, keep it and its collections as they are, with dropped_by: tag-drop; ", loss, "declare: drop tag-drop (Tag)", dropLine}, true},
			{"one field removed and another of its shape with a new name", head("{name: size, type: int32}, {name: weight, type: int32}", "{name: mass, type: int32}, {name: price, type: int32}"), []string{
				"fault ST-GEN-INV33 Note.size: ", "the new ones are mass, price; STEGO does not guess which", loss, "declare: drop note-size-drop",
				"fault ST-GEN-INV33 Note.weight: ", "the new ones are mass, price; STEGO does not guess which", loss, "declare: drop note-weight-drop"}, true},
		} {
			s.write(t, "service.yaml", c.declaration)
			output, code := s.compat(t, "--base", "HEAD")
			if code != 1 {
				t.Errorf("%s: exit %d, want 1:\n%s", c.name, code, output)
			}
			rest := output
			for _, part := range c.says {
				at := strings.Index(rest, part)
				if at < 0 {
					t.Errorf("%s: the output does not say %q in its place:\n%s", c.name, part, output)
					break
				}
				rest = rest[at+len(part):]
			}
			// Plan and apply stop with the remedy, which warns of a drop only when a fault names one.
			for _, command := range []string{"plan", "apply"} {
				stdout, stderr, err := s.stego(t, command, "--base", "HEAD")
				output := stdout + stderr
				want := plainRemedy
				if c.drop {
					want = dropRemedy
				}
				if err == nil || !strings.Contains(output, want) {
					t.Errorf("%s: stego %s: want a refusal with %q, got %v:\n%s", c.name, command, want, err, output)
				}
			}
		}
		// The remedy of each fault is taken, and each run names what the new names show.
		s.write(t, "service.yaml", label(strings.NewReplacer("name: title", "name: heading, id: title, old_names: [{name: title, last_version: 1}]", "name: token", "name: api_token, id: token, old_names: [{name: token, last_version: 1}]", "name: Tag\n", "name: Tag\n    id: Tag\n    old_names: [{name: Tag, last_version: 1}]\n").Replace(notes)))
		for _, command := range []string{"compat", "plan"} {
			stdout, stderr, err := s.stego(t, command, "--base", "HEAD")
			for _, want := range []string{"renamed: Note.heading has the id title", "renamed: Note.api_token has the id token", "renamed: Label has the id Tag"} {
				if err != nil || !strings.Contains(stdout, want) {
					t.Errorf("stego %s with the ids: want %q, got %v:\n%s%s", command, want, err, stdout, stderr)
				}
			}
		}
	})
	t.Run("ST-GEN-UC14-R04-T01 The check names the base ref and its commit with and without a fault", func(t *testing.T) {
		t.Parallel()
		s := newSmallService(t)
		commit := git(t, s.service, "rev-parse", "HEAD")
		output, code := s.compat(t, "--base", "HEAD")
		if code != 0 || !strings.Contains(output, "HEAD") || !strings.Contains(output, commit) {
			t.Errorf("unchanged: exit %d, want 0 and HEAD at %s:\n%s", code, commit, output)
		}
		s.write(t, "service.yaml", noteFields(renamedTitle))
		output, code = s.compat(t, "--base", "HEAD")
		if code != 1 || !strings.Contains(output, "HEAD") || !strings.Contains(output, commit) {
			t.Errorf("new name with no id: exit %d, want 1 and HEAD at %s:\n%s", code, commit, output)
		}
		result, code := s.compatJSON(t)
		if code != 1 || result.BaseRef != "HEAD" || result.BaseCommit != commit {
			t.Errorf("--json: exit %d, base ref %q and base commit %q, want 1, HEAD and %s", code, result.BaseRef, result.BaseCommit, commit)
		}
	})
	t.Run("ST-GEN-UC13-R07-T01 A fill value that a later release adds to a retype at expand is refused", func(t *testing.T) {
		t.Parallel()
		s := newHiddenNotes(t)
		retype := func(fill string) string {
			return hiddenNotes(noteFields("[{name: title, type: int64}]")) + "schema_changes:\n  - {id: note-title-retype, kind: retype, entity: Note, field: title, from: string, conversion: text_to_int64, inverse_conversion: int64_to_text" +
				fill + "}\nschema_history:\n  - {change: note-title-retype, phase: expand}\n"
		}
		// The release of the retype, with its fill value, is the base (decision on ST-GEN-Q24 (c)).
		s.write(t, "service.yaml", retype(", fill_value: 0"))
		s.must(t, "apply", "--base", "HEAD")
		git(t, s.service, "add", "-A")
		git(t, s.service, "commit", "-q", "-m", "the retype at expand")
		for _, fill := range []string{", fill_value: 1", ""} {
			s.write(t, "service.yaml", retype(fill))
			output, code := s.compat(t, "--base", "HEAD")
			if code != 1 || !strings.Contains(output, "ST-GEN-INV33") || !strings.Contains(output, "note-title-retype") || !strings.Contains(output, "also its fill value") {
				t.Errorf("a head with %q in place of the fill value 0: exit %d, want 1 and a fault that names the change and its fill value:\n%s", fill, code, output)
			}
		}
		s.write(t, "service.yaml", retype(", fill_value: 0"))
		if output, code := s.compat(t, "--base", "HEAD"); code != 0 {
			t.Errorf("the head with the fill value of the base: exit %d, want 0:\n%s", code, output)
		}
	})
	t.Run("ST-GEN-UC14-R03-T03 compat refuses a head that the declaration checks of validate refuse, which the base check alone accepts", func(t *testing.T) {
		t.Parallel()
		s := newHiddenNotes(t)
		// Walkthrough 26, P3-CMP: a retype whose conversion is not total over the field before the change, with no
		// fill value. The base check accepts it (it is a declared schema change), and validate, plan and apply refuse
		// it (ST-DECL-INV63).
		s.write(t, "service.yaml", hiddenNotes(noteFields("[{name: title, type: int64}]"))+"schema_changes:\n  - {id: note-title-retype, kind: retype, entity: Note, field: title, from: string, conversion: text_to_int64, inverse_conversion: int64_to_text}\nschema_history:\n  - {change: note-title-retype, phase: expand}\n")
		output, code := s.compat(t, "--base", "HEAD")
		if code != 1 || strings.Contains(output, "No fault") || !strings.Contains(output, "fault ST-DECL-UC01 declaration: stego validate refuses the head: [schema-change-total]") ||
			!strings.Contains(output, "text_to_int64 is not total") {
			t.Fatalf("compat of a head that validate refuses gave exit %d, want 1 and the fault of validate:\n%s", code, output)
		}
		if result, code := s.compatJSON(t); code != 1 || len(result.Faults) != 1 || result.Faults[0].Rule != "ST-DECL-UC01" {
			t.Fatalf("compat --json gave exit %d and the faults %+v, want 1 and one fault of the rule ST-DECL-UC01", code, result.Faults)
		}
		// With a fill value, validate accepts it, and so does compat.
		s.write(t, "service.yaml", hiddenNotes(noteFields("[{name: title, type: int64}]"))+"schema_changes:\n  - {id: note-title-retype, kind: retype, entity: Note, field: title, from: string, conversion: text_to_int64, inverse_conversion: int64_to_text, fill_value: 0}\nschema_history:\n  - {change: note-title-retype, phase: expand}\n")
		if output, code := s.compat(t, "--base", "HEAD"); code != 0 || !strings.Contains(output, "No fault") {
			t.Fatalf("compat of the head with a fill value gave exit %d, want 0:\n%s", code, output)
		}
		// When the checks of validate cannot run, compat says that it checked only the compatibility with the base.
		s.entries = append(append([]string{}, s.entries...), "STEGO_REGISTRY="+filepath.Join(t.TempDir(), "user:s3cr3t-token@nowhere"))
		output, code = s.compat(t, "--base", "HEAD")
		note := regexp.MustCompile(`(?m)^note: compat did not run the declaration checks of stego validate.*$`).FindString(output)
		if code != 0 || !strings.Contains(output, "holds only the compatibility with the base; run stego validate") ||
			!strings.Contains(note, "(cause: registry)") || strings.Contains(note, "s3cr3t-token") {
			t.Fatalf("compat with a registry that does not resolve gave exit %d, want 0 and the plain note:\n%s", code, output)
		}
	})
	t.Run("ST-GEN-UC14-R03-T04 compat exits 2 with a fixed cause class when the declaration checks of validate fail for a cause other than the registry", func(t *testing.T) {
		t.Parallel()
		s := newSmallService(t)
		// Security review of PR #499, L2: a fill manifest that does not parse stopped the checks of validate, and
		// compat said No fault with the note of a registry that does not resolve.
		s.write(t, "service.yaml", smallServiceDeclaration+"slots:\n  - {slot: before_create, collection: notes, gate: [broken]}\n")
		s.write(t, "fills/broken/fill.yaml", "kind: fill\nname: broken\nimplements: rest-api.before_create\ncollection: notes\nMARKED-FILL-TEXT: [\n")
		output, code := s.compat(t, "--base", "HEAD")
		if code != compatUsage || strings.Contains(output, "No fault") || strings.Contains(output, "holds only the compatibility with the base") ||
			!strings.Contains(output, "(cause: fill)") || strings.Contains(output, "MARKED-FILL-TEXT") {
			t.Fatalf("compat with a fill manifest that does not parse gave exit %d, want %d, the cause class fill and no text of the manifest:\n%s", code, compatUsage, output)
		}
		if _, code := s.compat(t, "--base", "HEAD", "--json"); code != compatUsage {
			t.Fatalf("compat --json with a fill manifest that does not parse gave exit %d, want %d", code, compatUsage)
		}
		// The registry stays the one soft cause: the same head with a registry that does not resolve gives the note.
		s.entries = append(append([]string{}, s.entries...), "STEGO_REGISTRY="+filepath.Join(t.TempDir(), "absent"))
		output, code = s.compat(t, "--base", "HEAD")
		if code != 0 || !strings.Contains(output, "(cause: registry)") || !strings.Contains(output, "holds only the compatibility with the base") {
			t.Fatalf("compat with a registry that does not resolve gave exit %d, want 0 and the note of the registry:\n%s", code, output)
		}
	})
	t.Run("ST-GEN-UC14-FL-T A new name with no id is refused against the base, and the same name with its id is accepted", func(t *testing.T) {
		t.Parallel()
		s := newSmallService(t)
		commit := git(t, s.service, "rev-parse", "HEAD")
		s.write(t, "service.yaml", noteFields(renamedTitle))
		output, code := s.compat(t, "--base", "HEAD")
		if code != 1 {
			t.Fatalf("new name with no id: exit %d, want 1:\n%s", code, output)
		}
		for _, want := range []string{"Note.title", "ST-GEN-INV33", "write id: title on the line of its new name", "HEAD", commit} {
			if !strings.Contains(output, want) {
				t.Errorf("new name with no id: the output does not name %q:\n%s", want, output)
			}
		}
		s.write(t, "service.yaml", noteFields("[{name: heading, id: title, old_names: [{name: title, last_version: 1}], type: string}]"))
		output, code = s.compat(t, "--base", "HEAD")
		if code != 0 || !strings.Contains(output, commit) {
			t.Errorf("a new name with its id: exit %d, want 0 and the commit %s:\n%s", code, commit, output)
		}
		fresh := filepath.Join(t.TempDir(), "notes")
		if err := os.MkdirAll(fresh, 0o755); err != nil {
			t.Fatal(err)
		}
		writeFile(t, fresh, "service.yaml", smallServiceDeclaration, 0o644)
		git(t, fresh, "init", "-q")
		git(t, fresh, "add", "-A")
		git(t, fresh, "commit", "-q", "-m", "first release, no record")
		freshCommit := git(t, fresh, "rev-parse", "HEAD")
		writeFile(t, fresh, "service.yaml", noteFields(renamedTitle), 0o644)
		s.service = fresh
		output, code = s.compat(t, "--base", "HEAD")
		if code != 0 || !strings.Contains(output, freshCommit) {
			t.Errorf("first release: exit %d, want 0 and the commit %s:\n%s", code, freshCommit, output)
		}
	})
}

// relaxNotes gives the declaration of ST-GEN-TD03 with the fields of Note before the relax steps: title of at most
// 40 characters, the enum mood, the required size and the optional enum shade.
func relaxNotes(fields string) string {
	return noteFields(fields)
}

const relaxBaseFields = "[{name: title, type: string, min_length: 1, max_length: 40}, {name: mood, type: enum, values: [calm, busy]}, {name: size, type: string, max_length: 8}, {name: shade, type: enum, optional: true, values: [a, b]}]"

func TestCompatRateLimits(t *testing.T) {
	t.Run("ST-DECL-INV124-T compat reads the limits of a base that holds a setting which this STEGO no longer has", func(t *testing.T) {
		base := compiler.BaseSource{Ref: "main", Declaration: []byte("kind: service\nname: notes\narchetype: rest-crud\ntenancy:\n  claim: org_id\n")}
		if err := warnRateLimits(compiler.BaseCheck{Released: true}, base, &types.ServiceDeclaration{Name: "notes"}, new(strings.Builder)); err != nil {
			t.Error(err)
		}
	})
	t.Run("ST-DECL-INV124-T F: stego compat warns of a head that enforces a limit or lowers one, with no fault", func(t *testing.T) {
		t.Parallel()
		s := newSmallService(t)
		if output, code := s.compat(t, "--base", "HEAD"); code != 0 || strings.Contains(output, "429") {
			t.Fatalf("with no change: exit %d, want 0 and no warning:\n%s", code, output)
		}
		s.write(t, "service.yaml", smallServiceDeclaration+"rate_limits: {mode: enforce, caller: {rate: 5/s, burst: 200}}\n")
		stdout, stderr, err := s.stego(t, "compat", "--base", "HEAD", "--json")
		if code := exitCode(t, err); code != 0 {
			t.Fatalf("exit %d, want 0:\n%s%s", code, stdout, stderr)
		}
		for _, want := range []string{"warning: rate_limits.mode changes from report to enforce", "warning: rate_limits.caller is lower: it was 20/s with a burst of 200 and is 5/s with a burst of 200; clients"} {
			if strings.Count(stderr, want) != 1 || strings.Contains(stdout, "rate_limits") {
				t.Errorf("standard error does not hold %q one time, or the JSON object holds it:\n%s%s", want, stderr, stdout)
			}
		}
	})
}

func TestCompatRelax(t *testing.T) {
	t.Run("ST-GEN-UC14-R06-T01 stego compat and stego plan warn of a public field that becomes personal, with each store of its old values and its retention", func(t *testing.T) {
		t.Parallel()
		s := newSmallService(t)
		if err := os.RemoveAll(filepath.Join(s.service, ".git")); err != nil {
			t.Fatal(err)
		}
		fields := func(profile, rest string) string {
			return strings.Replace(noteFields("[{name: title, type: string}, {name: "+profile+", type: jsonb, optional: true"+rest+"}]"), "audit: {level: change}", "audit: {level: change, retention: 7 months}", 1)
		}
		s.write(t, "service.yaml", fields("profile", ""))
		s.must(t, "apply")
		git(t, s.service, "init", "-q")
		git(t, s.service, "add", "-A")
		git(t, s.service, "commit", "-q", "-m", "a public profile")
		stores := []string{"the audit rows (audit_event): 7 months", "the audit sink: 7 months in the default sink", "the outbox (stego_outbox.messages): 7 days after the delivery",
			"the stored answers (idempotency_keys): 24h", "the WAL: ", "the backups and the snapshots of the disk: "}
		warned := func(name, output, field string) {
			t.Helper()
			if !strings.Contains(output, "warning ST-GEN-UC14-R06 Note."+field+": the field was public in the base and is pii now.") {
				t.Errorf("%s does not warn of Note.%s:\n%s", name, field, output)
			}
			for _, store := range stores {
				if !strings.Contains(output, "\n  "+store) {
					t.Errorf("%s does not name %q:\n%s", name, store, output)
				}
			}
			if strings.Contains(output, "the change events") {
				t.Errorf("%s names the change events of a field that no event carries", name)
			}
		}
		if out, code := s.compat(t, "--base", "HEAD"); code != 0 || strings.Contains(out, "warning ST-GEN-UC14-R06") {
			t.Errorf("compat of the unchanged declaration exits %d with\n%s", code, out)
		}
		s.write(t, "service.yaml", fields("profile", ", sensitivity: pii"))
		out, code := s.compat(t, "--base", "HEAD")
		if code != 0 || !strings.Contains(out, "No fault") {
			t.Errorf("a public field that becomes pii exits %d, want 0 and no fault:\n%s", code, out)
		}
		warned("compat", out, "profile")
		result, code := s.compatJSON(t)
		if code != 0 || len(result.Warnings) != 1 || result.Warnings[0].Entity != "Note" || result.Warnings[0].Field != "profile" || len(result.Warnings[0].Stores) != len(stores) {
			t.Errorf("compat --json exits %d with the warnings %+v, want one of Note.profile with %d stores", code, result.Warnings, len(stores))
		}
		stdout, stderr, err := s.stego(t, "plan", "--base", "HEAD")
		if err != nil {
			t.Fatalf("plan: %v\n%s%s", err, stdout, stderr)
		}
		warned("plan", stdout, "profile")
		// A field with a new name in the same change is the field of the base with its ID.
		s.write(t, "service.yaml", fields("about", ", id: profile, sensitivity: pii"))
		out, _ = s.compat(t, "--base", "HEAD")
		warned("compat of a field with a new name", out, "profile")
		if !strings.Contains(out, "Note.about has the id profile") {
			t.Errorf("compat does not say that Note.about is profile:\n%s", out)
		}
	})
	t.Run("ST-GEN-UC14-R03-T02 stego compat accepts each relax of a field of the base and refuses each narrowing", func(t *testing.T) {
		t.Parallel()
		s := newSmallService(t)
		// The release before is a first release with the fields of relaxBaseFields.
		if err := os.RemoveAll(filepath.Join(s.service, ".git")); err != nil {
			t.Fatal(err)
		}
		s.write(t, "service.yaml", relaxNotes(relaxBaseFields))
		s.must(t, "apply")
		git(t, s.service, "init", "-q")
		git(t, s.service, "add", "-A")
		git(t, s.service, "commit", "-q", "-m", "notes before the relax steps")
		field := func(from, to string) string { return strings.Replace(relaxBaseFields, from, to, 1) }
		relaxed := func(fields string, changes ...string) string {
			declaration := relaxNotes(fields) + "schema_changes:\n"
			var steps []string
			for _, change := range changes {
				declaration += "  - " + change + "\n"
				id := strings.SplitN(strings.TrimPrefix(change, "{id: "), ",", 2)[0]
				steps = append(steps, "  - {change: "+id+", phase: expand}\n")
			}
			return declaration + "schema_history:\n" + strings.Join(steps, "")
		}
		const (
			title = "{id: note-title-relax, kind: relax, entity: Note, field: title, definition: max_length 40}"
			mood  = "{id: note-mood-relax, kind: relax, entity: Note, field: mood, definition: values calm busy}"
			size  = "{id: note-size-relax, kind: relax, entity: Note, field: size, definition: \"required, no default\"}"
			kind  = "{id: note-shade-relax, kind: relax, entity: Note, field: shade, definition: \"type enum, values a b\"}"
		)
		longer := field("max_length: 40", "max_length: 80")
		more := field("values: [calm, busy]", "values: [calm, busy, sleepy]")
		optional := field("{name: size, type: string, max_length: 8}", "{name: size, type: string, max_length: 8, optional: true, default: m}")
		text := field("{name: shade, type: enum, optional: true, values: [a, b]}", "{name: shade, type: string, optional: true}")
		all := strings.NewReplacer("max_length: 40", "max_length: 80", "values: [calm, busy]", "values: [calm, busy, sleepy]",
			"{name: shade, type: enum, optional: true, values: [a, b]}", "{name: shade, type: string, optional: true}").Replace(relaxBaseFields)
		for _, c := range []struct{ name, declaration string }{
			{"a longer max_length", relaxed(longer, title)},
			{"a new enum value", relaxed(more, mood)},
			{"an enum made a string in place", relaxed(text, kind)},
			{"all three", relaxed(all, title, mood, kind)},
		} {
			s.write(t, "service.yaml", c.declaration)
			if output, code := s.compat(t, "--base", "HEAD"); code != 0 {
				t.Errorf("%s: exit %d, want 0:\n%s", c.name, code, output)
			}
		}
		for _, c := range []struct{ name, declaration, says string }{
			// The stored shape takes this relax, but a client of the API counts on the field in each answer (ST-GEN-INV46).
			{"a required field made optional with a new default", relaxed(optional, size), "an answer no longer always gives the member Note.size"},
			{"a shorter max_length", relaxed(field("max_length: 40", "max_length: 20"), title), "only makes a max_length longer"},
			{"an enum value taken away", relaxed(field("values: [calm, busy]", "values: [calm]"), mood), "only adds enum values"},
			{"an optional field made required", relaxed(field("{name: shade, type: enum, optional: true, values: [a, b]}", "{name: shade, type: enum, values: [a, b]}"),
				"{id: note-shade-relax, kind: relax, entity: Note, field: shade, definition: required}"), "needs a require"},
			{"a retype that needs a rewrite", relaxed(field("{name: shade, type: enum, optional: true, values: [a, b]}", "{name: shade, type: string, optional: true, max_length: 9}"), kind), "no max_length"},
			{"an undeclared shorter max_length", relaxNotes(field("max_length: 40", "max_length: 20")), "a relax only makes a max_length longer"},
		} {
			s.write(t, "service.yaml", c.declaration)
			output, code := s.compat(t, "--base", "HEAD")
			if code != 1 || !strings.Contains(output, c.says) {
				t.Errorf("%s: exit %d, want 1 and %q:\n%s", c.name, code, c.says, output)
			}
		}
		// An undeclared relax names the relax to declare.
		s.write(t, "service.yaml", relaxNotes(longer))
		result, code := s.compatJSON(t)
		if code != 1 || len(result.Faults) != 1 || len(result.Faults[0].Declare) != 1 || result.Faults[0].Declare[0].Kind != "relax" || result.Faults[0].Declare[0].Needs != "the definition max_length 40" {
			t.Errorf("an undeclared longer max_length: exit %d, faults %+v; want one that declares a relax with the definition max_length 40", code, result.Faults)
		}
	})
}

func TestWarnLostRoles(t *testing.T) {
	t.Run("ST-SUP-RC27-OC24-T10 compat warns of each role that the head takes out of the declaration, and says what to do before the release", func(t *testing.T) {
		tenancy := func(roles map[string]types.MemberRole) *types.ServiceDeclaration {
			return &types.ServiceDeclaration{Tenancy: &types.Tenancy{Provisioning: &types.TenantProvisioning{Admin: "admin"}, Members: &types.TenantMembers{Roles: roles}}}
		}
		base := compiler.BaseSource{Ref: "main", Declaration: []byte("kind: service\nname: notes\narchetype: rest-crud\ntenancy:\n  provisioning: {resource_type: service, provision: provision, retire: retire, admin: admin}\n  members: {permission: manage_members, admin_given_by: manage_admins, roles: {editor: {}, manager: {}}}\n")}
		var out strings.Builder
		if err := warnLostRoles(base, tenancy(map[string]types.MemberRole{"manager": {}}), &out); err != nil {
			t.Fatal(err)
		}
		if text := out.String(); strings.Count(text, "warning: ") != 1 || !strings.Contains(text, "the role editor out of") || !strings.Contains(text, "Take it from each person before this release") {
			t.Errorf("the warning is %q", text)
		}
		out.Reset()
		if err := warnLostRoles(base, tenancy(map[string]types.MemberRole{"manager": {}, "editor": {}, "auditor": {}}), &out); err != nil || out.Len() != 0 {
			t.Errorf("with no lost role compat wrote %q (%v)", out.String(), err)
		}
	})
}

func TestCompatAPI(t *testing.T) {
	t.Parallel()
	// withColor is ST-GEN-TD03 with the optional field color of Note, which the release that runs has in its API.
	const color = "[{name: title, type: string}, {name: color, type: string, optional: true, max_length: 20}]"
	const drop = "schema_changes:\n  - {id: note-color-drop, kind: drop, entity: Note, field: color, definition: \"string, optional, max_length 20, after title\"}\nschema_history:\n  - {change: note-color-drop, phase: expand}\n"
	released := func(t *testing.T) *smallService {
		t.Helper()
		s := newSmallService(t)
		if err := os.RemoveAll(filepath.Join(s.service, ".git")); err != nil {
			t.Fatal(err)
		}
		s.write(t, "service.yaml", noteFields(color))
		s.must(t, "apply")
		git(t, s.service, "init", "-q")
		git(t, s.service, "add", "-A")
		git(t, s.service, "commit", "-q", "-m", "notes with a color")
		return s
	}
	t.Run("ST-GEN-INV46-T compat, plan and apply refuse a declared drop of a field that the API shows, and write nothing", func(t *testing.T) {
		t.Parallel()
		s := released(t)
		s.write(t, "service.yaml", smallServiceDeclaration+drop)
		result, code := s.compatJSON(t)
		if code != 1 || len(result.Faults) != 2 {
			t.Fatalf("compat gave exit %d and %+v, want 1 and the fault of the answers and that of the requests", code, result.Faults)
		}
		for i, want := range []string{"a request no longer takes the member NoteCreateRequest.color: POST /api/v1/notes", "an answer no longer gives the member Note.color: GET /api/v1/notes, GET /api/v1/notes/{id}, POST /api/v1/notes"} {
			if fault := result.Faults[i]; fault.Rule != "ST-GEN-INV46" || fault.Entity != "Note" || fault.Field != "color" || !strings.HasPrefix(fault.Message, want) {
				t.Errorf("fault %d is %+v, want Note.color and %q", i, fault, want)
			}
		}
		before := tree(t, s.service)
		for _, verb := range []string{"plan", "apply"} {
			stdout, stderr, err := s.stego(t, verb, "--base", "HEAD")
			if err == nil || !strings.Contains(stdout, "fault ST-GEN-INV46 Note.color: an answer no longer gives the member Note.color") || !strings.Contains(stderr, "refuses 2 change(s) of the API, so nothing is written") {
				t.Errorf("%s of the drop: %v, want the two faults and a refusal:\n%s%s", verb, err, stdout, stderr)
			}
		}
		if !maps.Equal(before, tree(t, s.service)) {
			t.Error("a refused plan or apply changed a file")
		}
	})
	t.Run("ST-GEN-INV46-T An entry of api_breaks with its reason lets the one field go in one release, and each check prints it", func(t *testing.T) {
		t.Parallel()
		s := released(t)
		broken := smallServiceDeclaration + drop + "api_breaks:\n  - {field: Note.color, reason: it shows a private value}\n"
		s.write(t, "service.yaml", broken)
		const note = "WARNING: api_breaks takes Note.color out of the API at once, and an app that uses it stops working. Reason: it shows a private value"
		if output, code := s.compat(t, "--base", "HEAD"); code != 0 || !strings.Contains(output, note) {
			t.Fatalf("compat gave exit %d, want 0 and the warning with the reason:\n%s", code, output)
		}
		if result, code := s.compatJSON(t); code != 0 || len(result.Faults) != 0 {
			t.Fatalf("compat --json gave exit %d and %+v, want 0 and no fault", code, result.Faults)
		}
		for _, verb := range []string{"plan", "apply"} {
			if output := s.must(t, verb, "--base", "HEAD"); !strings.Contains(output, note) {
				t.Errorf("%s does not print the warning with the reason:\n%s", verb, output)
			}
		}
		git(t, s.service, "add", "-A")
		git(t, s.service, "commit", "-q", "-m", "the color is gone")
		// The next release holds the same entry, which now lets nothing go and is no fault.
		if output, code := s.compat(t, "--base", "HEAD"); code != 0 || strings.Contains(output, "WARNING: api_breaks") {
			t.Fatalf("compat over the release of the break gave exit %d or the warning again:\n%s", code, output)
		}
		// An entry that names no change of the release is refused.
		s.write(t, "service.yaml", strings.Replace(broken, "Note.color, reason", "Note.title, reason", 1))
		if output, code := s.compat(t, "--base", "HEAD"); code != 1 || !strings.Contains(output, "the entry of api_breaks for Note.title names no change of the API in this release") {
			t.Fatalf("compat with an entry that names no change gave exit %d, want 1 and its fault:\n%s", code, output)
		}
	})
	t.Run("ST-DECL-INV129-T compat takes version 2 beside version 1, and lets version 1 go only after its last day", func(t *testing.T) {
		t.Parallel()
		s := released(t)
		day := func(days int) string { return time.Now().UTC().AddDate(0, 0, days).Format("2006-01-02") }
		// two is version 2 with no color, beside version 1 up to the day until.
		two := func(declaration, until string) string {
			out := strings.Replace(declaration, "base_path: /api/v1\n", "base_path: /api/v2\n", 1)
			if until != "" {
				out += "earlier_versions:\n  - {version: 1, deprecated: " + day(-60) + ", until: " + until + "}\n"
			}
			return out
		}
		hidden := noteFields(strings.Replace(color, "max_length: 20}", "max_length: 20, last_version: 1}", 1))
		refused := func(declaration string, rule string, wants ...string) {
			t.Helper()
			s.write(t, "service.yaml", declaration)
			output, code := s.compat(t, "--base", "HEAD")
			if code != 1 {
				t.Fatalf("compat gave exit %d, want 1:\n%s", code, output)
			}
			for _, want := range append(wants, "fault "+rule) {
				if !strings.Contains(output, want) {
					t.Errorf("compat does not say %q:\n%s", want, output)
				}
			}
		}
		release := func(declaration, message string) {
			t.Helper()
			s.write(t, "service.yaml", declaration)
			s.must(t, "apply", "--base", "HEAD")
			git(t, s.service, "add", "-A")
			git(t, s.service, "commit", "-q", "-m", message)
		}
		// Version 2 with no version 1 beside it, and version 2 whose version 1 has no color any more.
		refused(two(noteFields(color), ""), "ST-DECL-INV129", "the head no longer serves it", "earlier_versions: [{version: 1, deprecated: "+day(0))
		refused(two(smallServiceDeclaration+drop, day(30)), "ST-GEN-INV46 Note.color", "an answer no longer gives the member Note.color: GET /api/v1/notes")
		// An until that is over already gives clients no day to count on.
		refused(two(hidden, day(-1)), "ST-DECL-INV129")
		release(two(hidden, day(30)), "version 2 beside version 1")
		refused(two(hidden, day(20)), "ST-DECL-INV129", "moves from "+day(30)+" to "+day(20))
		refused(two(smallServiceDeclaration+drop, ""), "ST-DECL-INV129", day(30)+" is the last day (UTC)")
		// The base is a release whose version 1 is over since yesterday, as the check reads the clock: version 1 goes, and
		// with it the color.
		if err := os.RemoveAll(filepath.Join(s.service, ".git")); err != nil {
			t.Fatal(err)
		}
		s.write(t, "service.yaml", two(hidden, day(-1)))
		s.must(t, "apply")
		git(t, s.service, "init", "-q")
		git(t, s.service, "add", "-A")
		git(t, s.service, "commit", "-q", "-m", "the last day of version 1 is over")
		if output := s.must(t, "validate"); !strings.Contains(output, day(-1)) {
			t.Errorf("validate does not say that version 1 is over:\n%s", output)
		}
		s.write(t, "service.yaml", two(smallServiceDeclaration+drop, ""))
		if output, code := s.compat(t, "--base", "HEAD"); code != 0 {
			t.Fatalf("compat refuses to take version 1 away after its last day:\n%s", output)
		}
	})
	t.Run("ST-GEN-INV46-T A base whose OpenAPI document is not the one that its record names is refused", func(t *testing.T) {
		t.Parallel()
		s := released(t)
		const document = "out/internal/api/openapi.json"
		original := s.read(t, document)
		s.write(t, document, strings.Replace(original, "\"color\"", "\"colour\"", 1))
		git(t, s.service, "commit", "-q", "-am", "the document of the base, changed by hand")
		s.write(t, document, original)
		output, code := s.compat(t, "--base", "HEAD")
		if code != 1 || !strings.Contains(output, "fault ST-GEN-UC14-R01") || !strings.Contains(output, document) || !strings.Contains(output, "has other bytes than the record there names") {
			t.Fatalf("compat over a document changed by hand gave exit %d, want 1 and the fault that names it:\n%s", code, output)
		}
	})
}
