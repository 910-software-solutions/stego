package servicecheck

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"example.com/fills/out/cli/app"
	"example.com/fills/out/sdk"
	command "github.com/910-software-solutions/stego/registry/runtime/cli"
)

// TestTrashClients calls the requests of the trash and the archive of the service through each client that STEGO
// generated with it.
func TestTrashClients(t *testing.T) {
	s := start(t)
	owner, friend := s.as("owner", "tenant-trash-clients"), s.as("friend", "tenant-trash-clients")
	tenantID := owner.tenant.ID()
	trees := tree{service: s, who: owner, after: new(string)}

	t.Run("ST-SUP-RC20-OC75-T56 The Go client of a built service takes a row to the trash and to the archive, lists both, brings the row back with new values, and gets the codes of the refusals", func(t *testing.T) {
		n := newShelf(t, trees, friend, "G-1")
		base, ca := s.secured(t)
		mine, err := sdk.NewClient(sdk.Options{BaseURL: base, CAFile: ca, Token: owner.token})
		must(t, err)
		t.Cleanup(mine.Close)
		ctx := context.Background()
		code := func(status, want int, body []byte, name string) {
			t.Helper()
			var problem struct{ Code string }
			if err := json.Unmarshal(body, &problem); err != nil || status != want || problem.Code != name {
				t.Errorf("the answer is %d %s, want %d %s", status, body, want, name)
			}
		}
		gone, err := mine.TrashNodesWithResponse(ctx, n.space, n.a, &sdk.TrashNodesParams{StegoTenant: tenantID, IfMatch: n.version(n.a), AuthzRevocationAfter: n.after})
		must(t, err)
		if gone.JSON200 == nil || gone.JSON200.TrashTime == nil || gone.JSON200.PurgeTime == nil || gone.JSON200.PurgeTime.Sub(*gone.JSON200.TrashTime) != 30*24*time.Hour {
			t.Fatalf("the trash is %d %s", gone.StatusCode(), gone.Body)
		}
		list, err := mine.ListTrashNodesWithResponse(ctx, n.space, &sdk.ListTrashNodesParams{StegoTenant: tenantID})
		must(t, err)
		if list.JSON200 == nil || len(*list.JSON200.Items) != 1 || (*list.JSON200.Items)[0].Name != "a" || (*list.JSON200.Items)[0].Version != gone.JSON200.Version {
			t.Fatalf("the list of the trash is %d %s", list.StatusCode(), list.Body)
		}
		n.coded("", "other", "G-1")
		restore := func(body string) *sdk.RestoreNodesResponse {
			t.Helper()
			var values sdk.RestoreNodesJSONRequestBody
			must(t, json.Unmarshal([]byte(body), &values))
			r, err := mine.RestoreNodesWithResponse(ctx, n.space, n.a, &sdk.RestoreNodesParams{StegoTenant: tenantID, IfMatch: fmt.Sprintf(`"%d"`, gone.JSON200.Version)}, values)
			must(t, err)
			return r
		}
		taken := restore("{}")
		code(taken.StatusCode(), http.StatusConflict, taken.Body, "row.taken")
		if back := restore(`{"rows":[{"id":"` + n.c + `","code":"G-2"}]}`); back.JSON200 == nil || back.JSON200.TrashTime != nil {
			t.Fatalf("the restore is %d %s", back.StatusCode(), back.Body)
		}
		kept, err := mine.ArchiveNodesWithResponse(ctx, n.space, n.a, &sdk.ArchiveNodesParams{StegoTenant: tenantID, IfMatch: n.version(n.a)})
		must(t, err)
		if kept.JSON200 == nil || kept.JSON200.ArchiveTime == nil {
			t.Fatalf("the archive is %d %s", kept.StatusCode(), kept.Body)
		}
		archived, err := mine.ListArchiveNodesWithResponse(ctx, n.space, &sdk.ListArchiveNodesParams{StegoTenant: tenantID})
		must(t, err)
		if archived.JSON200 == nil || len(*archived.JSON200.Items) != 1 || (*archived.JSON200.Items)[0].Name != "a" {
			t.Errorf("the list of the archive is %d %s", archived.StatusCode(), archived.Body)
		}
		below, err := mine.UnarchiveNodesWithResponse(ctx, n.space, n.c, &sdk.UnarchiveNodesParams{StegoTenant: tenantID, IfMatch: n.version(n.c)})
		must(t, err)
		code(below.StatusCode(), http.StatusConflict, below.Body, "row.archived")
		if live, err := mine.UnarchiveNodesWithResponse(ctx, n.space, n.a, &sdk.UnarchiveNodesParams{StegoTenant: tenantID, IfMatch: n.version(n.a)}); err != nil || live.JSON200 == nil || live.JSON200.ArchiveTime != nil {
			t.Errorf("the unarchive is %v, %v", live, err)
		}
	})

	t.Run("ST-SUP-RC20-OC75-T57 The TypeScript client of a built service takes the row that was read to the trash and to the archive and back, and gives the listed codes of the refusals", func(t *testing.T) {
		node, err := exec.LookPath("node")
		if err != nil {
			if os.Getenv("STEGO_REQUIRE_NODE") == "1" {
				t.Fatal("Node.js is required")
			}
			t.Skip("Node.js is unavailable")
		}
		n := newShelf(t, trees, friend, "T-1")
		input, err := json.Marshal(map[string]string{"base": s.base, "tenant": tenantID, "owner": owner.token, "after": *n.after, "space": n.space, "a": n.a, "c": n.c})
		must(t, err)
		ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
		defer cancel()
		check := exec.CommandContext(ctx, node, "trash_clients.mjs")
		check.Env = append(os.Environ(), "STEGO_CHECK_INPUT="+string(input), "NODE_OPTIONS=--max-old-space-size=256")
		if output, err := check.CombinedOutput(); err != nil || !strings.Contains(string(output), "all checks of the client passed") {
			t.Fatalf("the check of the TypeScript client: %v\n%s", err, output)
		}
	})

	t.Run("ST-SUP-RC20-OC75-T58 The CLI of a built service has a command for each request of the trash and the archive, and each change of them names the version", func(t *testing.T) {
		n := newShelf(t, trees, friend, "L-1")
		base, ca := s.secured(t)
		config, err := json.Marshal(map[string]string{"url": base, "tenant": tenantID, "ca_file": ca, "token_file": writeFile(t, "token", []byte(owner.token))})
		must(t, err)
		t.Setenv("APPLY_CONFIG", writeFile(t, "config.json", config))
		run := func(args ...string) (map[string]any, error) {
			t.Helper()
			var out bytes.Buffer
			if err := command.Run(context.Background(), app.Commands(), append(args, "--space-id", n.space), &out); err != nil {
				return nil, err
			}
			var object map[string]any
			must(t, json.Unmarshal(out.Bytes(), &object))
			return object, nil
		}
		do := func(action string) map[string]any {
			t.Helper()
			lists := map[string]string{"restore-nodes": "list-trash-nodes", "unarchive-nodes": "list-archive-nodes"}
			version := strings.Trim(n.call(http.MethodGet, "/"+n.c, "").header.Get("Etag"), `"`)
			if list := lists[action]; list != "" {
				page, err := run(list)
				items, _ := page["items"].([]any)
				if err != nil || len(items) != 1 {
					t.Fatalf("%s gave %v, %v, want one row", list, page, err)
				}
				version = text(items[0].(map[string]any)["version"])
			}
			if _, err := run(action, n.c); err == nil {
				t.Errorf("%s with no version is not refused", action)
			}
			args := []string{action, n.c, "--if-version", version}
			if action == "restore-nodes" {
				args = append(args, "--code", "L-2")
			}
			row, err := run(args...)
			if err != nil {
				t.Fatalf("%s: %v", action, err)
			}
			return row
		}
		if row := do("trash-nodes"); row["trash_time"] == nil || row["purge_time"] == nil {
			t.Errorf("the trash gave %s", text(row))
		}
		if row := do("restore-nodes"); row["trash_time"] != nil || row["code"] != "L-2" {
			t.Errorf("the restore gave %s", text(row))
		}
		if row := do("archive-nodes"); row["archive_time"] == nil {
			t.Errorf("the archive gave %s", text(row))
		}
		if row := do("unarchive-nodes"); row["archive_time"] != nil {
			t.Errorf("the unarchive gave %s", text(row))
		}
	})
}
