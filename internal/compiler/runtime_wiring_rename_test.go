package compiler

import (
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/910-software-solutions/stego/internal/localtest"
)

// generatedFiles gives the content of each file that stego apply wrote in the folders out, deploy and authz of dir.
func generatedFiles(t *testing.T, dir string) map[string]string {
	t.Helper()
	files := map[string]string{}
	for _, folder := range []string{"out", "deploy", "authz"} {
		if err := filepath.WalkDir(filepath.Join(dir, folder), func(path string, entry fs.DirEntry, err error) error {
			if err != nil || entry.IsDir() {
				return err
			}
			data, err := os.ReadFile(path)
			if err != nil {
				return err
			}
			name, err := filepath.Rel(dir, path)
			files[name] = string(data)
			return err
		}); err != nil {
			t.Fatal(err)
		}
	}
	return files
}

func TestRuntimeWiringRename(t *testing.T) {
	if testing.Short() {
		t.Skip("builds and runs two releases of a generated service")
	}
	t.Parallel()
	whole := t
	postgres := tlsPostgres(t)
	stego := stegoBinary(t)
	p := newWiringProject(t, stego, runtimeArchetype)
	base := strings.Replace(p.read("service.yaml"), "\ncollections:\n", "\ninvariants:\n  - {name: one_sku_of_qty_seven, kind: unique, on: Order, by: [sku], where: \"qty = 7\"}\ncollections:\n", 1)
	p.write("service.yaml", base)
	p.mustQualifyFills()
	first := filepath.Join(p.dir, "bin", "first")
	if err := p.release(first); err != nil {
		t.Fatal(err)
	}
	before := generatedFiles(t, p.dir)
	p.write(".gitignore", "bin/\nregistry/\n")
	p.git("init", "-q", "-b", "main")
	p.git("add", "-A")
	p.git("commit", "-q", "-m", "first")
	head := base
	for _, r := range [][2]string{
		{"name: wiring-shop\n", "name: wiring-store\nid: wiring-shop\n"},
		{"  - name: Order\n", "  - name: Purchase\n    id: Order\n"},
		{"{name: sku, type: string}", "{name: article, id: sku, type: string}"},
		{"{name: qty, type: int32}", "{name: quantity, id: qty, type: int32}"},
		{"{name: api_token, type", "{name: partner_key, id: api_token, type"},
		{"{name: pin, type", "{name: door_code, id: pin, type"},
		{"{name: order_id, type: ref, to: Order}", "{name: purchase_id, id: order_id, type: ref, to: Purchase}"},
		{"      order_id: {relation", "      purchase_id: {relation"},
		{"on: Order, by: [sku], where: \"qty = 7\"", "on: Purchase, by: [article], where: \"quantity = 7\""},
		{"entity: Order", "entity: Purchase"},
		{"patchable: [qty, api_token]", "patchable: [quantity, partner_key]"},
		{"[Note, Order]", "[Note, Purchase]"},
		{"writes: [Order]", "writes: [Purchase]"},
		{"reads: [Order]", "reads: [Purchase]"},
	} {
		if !strings.Contains(head, r[0]) {
			t.Fatalf("the declaration of the fixture holds no %q", r[0])
		}
		head = strings.ReplaceAll(head, r[0], r[1])
	}
	p.write("service.yaml", head)
	second := filepath.Join(p.dir, "bin", "second")
	t.Run("ST-DECL-INV125-T A release with new names for the service, an entity and its fields changes the line of the digest of the declaration, and adds the name of the service to the comment of the schema", func(t *testing.T) {
		if output, err := p.stegoExec(nil, "compat", "--base", "main"); err != nil {
			t.Fatalf("stego compat of the new names with their ids: %v\n%s", err, output)
		}
		if err := p.release(second); err != nil {
			t.Fatal(err)
		}
		after := generatedFiles(t, p.dir)
		var changed []string
		for name, text := range before {
			if after[name] == text {
				continue
			}
			changed = append(changed, name)
			// The two texts of the authorization schema give a person the new name of the service, in one comment
			// (ST-SUP-RC29-OC23).
			if base := filepath.Base(name); base == "schema.zed" || base == "authz.go" {
				if strings.Replace(after[name], "\n// Service name: wiring-store\ndefinition stego_service/swiring_shop {}\n", "\ndefinition stego_service/swiring_shop {}\n", 1) != text {
					t.Errorf("the new names change more of %s than the comment with the name of the service", name)
				}
				continue
			}
			was, now := strings.Split(text, "\n"), strings.Split(after[name], "\n")
			lines := 0
			for i := range was {
				if i >= len(now) || was[i] != now[i] {
					lines++
				}
			}
			if lines != 1 || len(was) != len(now) {
				t.Errorf("the new names change %d lines of %s, want the line of the digest only", lines, name)
			}
		}
		slices.Sort(changed)
		if len(changed) != 3 || len(after) != len(before) {
			t.Errorf("the new names change the files %q, and there are %d files after %d, want the file of the digest and the two texts of the schema", changed, len(after), len(before))
		}
	})
	t.Run("ST-DECL-INV125-T Both releases read the sealed values of each other on one database, also after a roll back", func(t *testing.T) {
		for _, name := range []string{"check/wiring_test.go", "check/secret_test.go", "rename/rename_test.go"} {
			check, err := os.ReadFile(filepath.Join(wiringFixture, name))
			if err != nil {
				t.Fatal(err)
			}
			p.write("out/wiringcheck/"+filepath.Base(name), string(check))
		}
		p.goCommand("mod", "tidy")
		endpoint, key := startWiringSpiceDB(whole)
		output, err := runTLSCheck(whole, p.dir, "./out/wiringcheck", localtest.GoEnv(wiringPath(), postgres, "STEGO_TEST_SPICEDB="+endpoint, "STEGO_TEST_SPICEDB_KEY="+key,
			"STEGO_WIRING_BINARY="+first, "STEGO_WIRING_NEXT_BINARY="+second), "-test.count=1", "-test.timeout=240s", "-test.v", "-test.run", "^TestRename$")
		if err != nil || !strings.Contains(string(output), "--- PASS: TestRename") {
			t.Fatalf("the check of the two releases: %v\n%.6000s", err, output)
		}
	})
}
