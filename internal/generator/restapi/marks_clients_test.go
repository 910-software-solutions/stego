package restapi

import (
	"strings"
	"testing"

	"github.com/910-software-solutions/stego/internal/gen"
	"github.com/910-software-solutions/stego/internal/generator/cliapplication"
	"github.com/910-software-solutions/stego/internal/generator/gosdk"
	"github.com/910-software-solutions/stego/internal/generator/typescriptsdk"
)

// markClientUse uses the Go client of the service of markContext: a restore gives a row back with no number, and a row
// below it with a new one.
const markClientUse = `package check

import (
	"context"
	"encoding/json"
	"testing"

	sdk "example.com/crud/out/sdk"
)

var _ = func(ctx context.Context, c *sdk.Client, node sdk.Node) error {
	if _, err := c.TrashSpaceNodesWithResponse(ctx, "s", "n", &sdk.TrashSpaceNodesParams{IfMatch: sdk.IfMatch(3)}); err != nil {
		return err
	}
	_, _, _ = node.TrashTime, node.PurgeTime, node.ArchiveTime
	_, err := c.ListTrashSpaceNodesWithResponse(ctx, "s", &sdk.ListTrashSpaceNodesParams{})
	return err
}

func TestRestoreBody(t *testing.T) {
	var body sdk.RestoreSpaceNodesJSONRequestBody
	if err := json.Unmarshal([]byte(` + "`" + `{"number":null,"rows":[{"id":"below","number":"N-2"}]}` + "`" + `), &body); err != nil {
		t.Fatal(err)
	}
	if number, err := (*body.Rows)[0].Number.Get(); err != nil || !body.Number.IsNull() || number != "N-2" || (*body.Rows)[0].Id != "below" {
		t.Errorf("the body is %+v", body)
	}
	if data, err := json.Marshal(sdk.RestoreSpaceNodesJSONRequestBody{}); err != nil || string(data) != "{}" {
		t.Errorf("a restore with no value sends %s, %v", data, err)
	}
}
`

func TestMarkClients(t *testing.T) {
	ctx := markContext()
	document, err := new(Generator).OpenAPIDocument(ctx)
	if err != nil {
		t.Fatal(err)
	}
	client := func(t *testing.T, g gen.Generator, namespace string) (map[string]string, *gen.Wiring) {
		t.Helper()
		files, wiring, err := g.Generate(gen.Context{ModuleName: ctx.ModuleName, OutDirName: "out", OutputNamespace: namespace, ServiceName: "crud",
			ComponentConfig: map[string]any{}, ServiceOpenAPI: document, Entities: ctx.Entities, Collections: ctx.Collections})
		if err != nil {
			t.Fatal(err)
		}
		out := map[string]string{}
		for _, f := range files {
			out[f.Path] = string(f.Bytes())
		}
		return out, wiring
	}
	t.Run("ST-SUP-RC20-OC75-T49 The browser client has the requests of the marks, each with the version of the row, and the values of a restore", func(t *testing.T) {
		files, _ := client(t, new(typescriptsdk.Generator), "ts")
		types := files["ts/index.d.ts"]
		for _, want := range []string{
			`"SpaceNodesRestoreRequest": ({ "kind"?: (("Node")) & (string); "number"?: ((string) | null); "rows"?: (Array<({ "id": (string); "number"?: ((string) | null); })>); });`,
			`"trashSpaceNodes"(input: { `, `"archiveSpaceNodes"(input: { `, `"unarchiveSpaceNodes"(input: { `, `"listTrashSpaceNodes"(input: { `, `"listArchiveSpaceNodes"(input: { `,
			`"id": (string); "space_id": (string); body?: RequestSchemas["SpaceNodesRestoreRequest"] }`, `readonly "trash_time"?: (string);`, `readonly "archive_inherited"?: (boolean);`,
		} {
			if !strings.Contains(types, want) {
				t.Errorf("the types of the client do not hold %s", want)
			}
		}
		for _, line := range strings.Split(types, "\n") {
			for _, op := range []string{"trash", "restore", "archive", "unarchive"} {
				if strings.HasPrefix(line, `"`+op+`SpaceNodes"(`) && !strings.Contains(line, `"read": RowVersion;`) {
					t.Errorf("%s does not take the row that was read: %s", op, line)
				}
			}
		}
	})
	t.Run("ST-SUP-RC20-OC75-T50 The Go client has the requests of the marks, and a restore gives no value, a null and a value apart", func(t *testing.T) {
		p := newCrudProject(t, ctx, crudFiles(t, ctx))
		sdk, wiring := client(t, new(gosdk.Generator), "sdk")
		for name, text := range sdk {
			p.write("out/"+name, []byte(text))
		}
		// The versions that stego apply writes into go.mod, so go mod tidy selects no other one.
		for module, version := range wiring.GoModRequires {
			p.mustGo("mod", "edit", "-require="+module+"@"+version)
		}
		p.write("check/crud_test.go", []byte(markClientUse))
		p.tidy()
		if output, err := p.goCommand(nil, "test", "-count=1", "-run", "^TestRestoreBody$", "-v", "./check"); err != nil || !strings.Contains(output, "--- PASS: TestRestoreBody") {
			t.Errorf("the use of the Go client: %v\n%s", err, output)
		}
	})
	t.Run("ST-SUP-RC20-OC75-T51 The CLI has a command for each request of the marks, which names the version of the row", func(t *testing.T) {
		files, _ := client(t, new(cliapplication.Generator), "cli")
		commands := files["cli/app/commands.go"]
		path := `Path: "/api/v1/spaces/{space_id}/nodes`
		for _, op := range []string{"trash", "restore", "archive", "unarchive"} {
			// The row is read at another path, and a row in the trash at none, so the command takes --if-version.
			if want := `{Name: []string{"` + op + `-space-nodes"}, Method: "POST", ` + path + `/{id}/` + op + `", ID: true, Query: false, IdempotentWrites: true, Confirm: false, RowVersion: true, RowRead: false,`; !strings.Contains(commands, want) {
				t.Errorf("the definitions do not hold %s", want)
			}
		}
		for _, want := range []string{`{Name: []string{"list-trash-space-nodes"}, Method: "GET", ` + path + `/trash"`, `{Name: []string{"list-archive-space-nodes"}, Method: "GET", ` + path + `/archive"`, `{Flag: "number", Key: "number", Type: "string", Required: false}}, Success: []int{200}}`} {
			if !strings.Contains(commands, want) {
				t.Errorf("the definitions do not hold %s", want)
			}
		}
	})
}
