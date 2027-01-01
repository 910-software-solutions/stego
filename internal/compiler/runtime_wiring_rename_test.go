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
	for _, r := range [][2]string{
		{"{create: public, read: view, list: view, patch: edit, delete: edit}", "{create: public, read: view, list: view, update: edit, upsert: edit, patch: edit, delete: edit}"},
		{"      - {name: sku, type: string}\n", "      - {name: sku, type: string, max_length: 100, unique: true}\n      - {name: due, type: timestamp, client_set: true, optional: true}\n      - {name: meta, type: jsonb, optional: true}\n      - {name: region, type: string, max_length: 100, optional: true}\n"},
		{"operations: [create, read, list, patch, delete]\n", "operations: [create, read, list, update, upsert, patch, delete]\n    upsert_key: [sku]\n"},
		{"patchable: [qty, api_token]", "patchable: [qty, due, meta, region, api_token]"},
	} {
		if !strings.Contains(base, r[0]) {
			t.Fatalf("the declaration of the fixture holds no %q", r[0])
		}
		base = strings.Replace(base, r[0], r[1], 1)
	}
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
		{"  - name: Order\n", "  - name: Purchase\n    id: Order\n    old_names: [{name: Order, last_version: 1}]\n"},
		{"{name: sku, type", "{name: article, id: sku, old_names: [{name: sku, last_version: 1}], type"},
		{"{name: due, type", "{name: deadline, id: due, old_names: [{name: due, last_version: 1}], type"},
		{"{name: meta, type", "{name: details, id: meta, old_names: [{name: meta, last_version: 1}], type"},
		{"{name: region, type", "{name: area, id: region, old_names: [{name: region, last_version: 1}], type"},
		{"upsert_key: [sku]", "upsert_key: [article]"},
		{"{name: qty, type: int32}", "{name: quantity, id: qty, old_names: [{name: qty, last_version: 1}], type: int32}"},
		{"{name: api_token, type", "{name: partner_key, id: api_token, old_names: [{name: api_token, last_version: 1}], type"},
		{"{name: pin, type", "{name: door_code, id: pin, old_names: [{name: pin, last_version: 1}], type"},
		{"{name: order_id, type: ref, to: Order}", "{name: purchase_id, id: order_id, type: ref, to: Purchase}"},
		{"      order_id: {relation", "      purchase_id: {relation"},
		{"on: Order, by: [sku], where: \"qty = 7\"", "on: Purchase, by: [article], where: \"quantity = 7\""},
		{"entity: Order", "entity: Purchase"},
		{"patchable: [qty, due, meta, region, api_token]", "patchable: [quantity, deadline, details, area, partner_key]"},
		{"[Note, Order]", "[Note, Purchase]"},
		{"writes: [Order]", "writes: [Purchase]"},
		{"reads: [Order]", "reads: [Purchase]"},
		{"  - name: add-note\n", "  - name: write-note\n    id: add-note\n"},
		{"collections:\n  orders:\n", "collections:\n  purchases:\n    id: orders\n"},
		{"{name: one_sku_of_qty_seven, kind", "{name: one_article_of_quantity_seven, id: one_sku_of_qty_seven, kind"},
		{"{destination: note-replies, name: note-added}", "{destination: answers, name: note-written, id: note-added}"},
		{"trigger: consumes note-replies\n", "trigger: consumes answers\n    destination_id: note-replies\n"},
		{"  - name: get-order-summary\n", "  - name: sum-of-purchase\n    id: get-order-summary\n"},
		{"  - name: sync-partner-orders\n", "  - name: refresh-purchases\n    id: sync-partner-orders\n"},
		{"  - name: apply-note-replies\n", "  - name: answer-notes\n    id: apply-note-replies\n"},
	} {
		if !strings.Contains(head, r[0]) {
			t.Fatalf("the declaration of the fixture holds no %q", r[0])
		}
		head = strings.ReplaceAll(head, r[0], r[1])
	}
	p.write("service.yaml", head)
	second := filepath.Join(p.dir, "bin", "second")
	t.Run("ST-DECL-INV125-T A release with new names for the service, an entity, its fields, a command, a query, the workers, a collection, an invariant, a queue and its effect changes the API and the digest of the declaration only", func(t *testing.T) {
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
			// main.go also gets the door of the old addresses.
			if strings.HasPrefix(name, "out/internal/api/") || name == "out/main.go" {
				continue
			}
			changed = append(changed, name)
			was, now := strings.Split(text, "\n"), strings.Split(after[name], "\n")
			lines, differ := 0, ""
			for i := range was {
				// The limit of a route names the present address, to which the door of the old addresses passes each request.
				if i < len(now) && was[i] != now[i] && strings.Contains(was[i], `{Name: "collections.orders.delete", Patterns: `) && strings.ReplaceAll(was[i], "/orders/", "/purchases/") == now[i] {
					continue
				}
				if i >= len(now) || was[i] != now[i] {
					lines++
					differ += "\n" + was[i]
				}
			}
			if lines != 1 || len(was) != len(now) {
				t.Errorf("the new names change %d lines of %s, want the line of the digest and the address of the limit of the delete only:%s", lines, name, differ)
			}
		}
		slices.Sort(changed)
		if len(changed) != 1 || len(after) != len(before)+1 || after["out/internal/api/old_addresses.go"] == "" {
			t.Errorf("the new names change the files %q, and there are %d files after %d, want one changed file outside the API and one new file, the old addresses", changed, len(after), len(before))
		}
	})
	t.Run("ST-DECL-INV125-T ST-SUP-RC20-OC73-T01 ST-SUP-RC20-OC73-T02 ST-SUP-RC20-OC73-T03 ST-SUP-RC20-OC77-T01 Both releases read the sealed values of each other on one database, also after a roll back, and the second serves each field under both names", func(t *testing.T) {
		for _, name := range []string{"check/wiring_test.go", "check/secret_test.go", "rename/rename_test.go", "rename/names_test.go"} {
			check, err := os.ReadFile(filepath.Join(wiringFixture, name))
			if err != nil {
				t.Fatal(err)
			}
			p.write("out/wiringcheck/"+filepath.Base(name), string(check))
		}
		p.goCommand("mod", "tidy")
		endpoint, key := startWiringSpiceDB(whole)
		for _, check := range []string{"TestRename", "TestNames"} {
			output, err := runTLSCheck(whole, p.dir, "./out/wiringcheck", localtest.GoEnv(wiringPath(), postgres, "STEGO_TEST_SPICEDB="+endpoint, "STEGO_TEST_SPICEDB_KEY="+key,
				"STEGO_WIRING_BINARY="+first, "STEGO_WIRING_NEXT_BINARY="+second), "-test.count=1", "-test.timeout=240s", "-test.v", "-test.run", "^"+check+"$")
			if err != nil || !strings.Contains(string(output), "--- PASS: "+check) {
				t.Errorf("the check %s of the two releases: %v\n%.9000s", check, err, output)
			}
		}
	})
}
