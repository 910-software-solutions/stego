package servicecheck

import (
	"bytes"
	"context"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"example.com/fills/out/cli/app"
	"example.com/fills/out/sdk"
	command "github.com/910-software-solutions/stego/registry/runtime/cli"
)

// branch is a tree with the rows that each client reads: on the top level the folder a and the leaf z, and below a the
// folder b and the leaf c. The friend holds viewer on a.
type branch struct {
	tree
	friend     caller
	a, b, c, z string
}

// newBranch creates the rows through the API, and waits until the owner and the friend can read them.
func newBranch(t *testing.T, trees tree, friend caller) branch {
	n := branch{tree: trees.newSpace(t, "clients"), friend: friend}
	n.a = n.add("", "folder", "a")
	n.b = n.add(n.a, "folder", "b")
	n.c = n.add(n.a, "leaf", "c")
	n.z = n.add("", "leaf", "z")
	n.share(friend, n.a, "viewer")
	if got := names(n.page("/children?orderBy=name")) + ", " + names(n.by(friend).page("/shared")); got != "a z, a" {
		t.Fatalf("the rows of the check are %q, want a z, a", got)
	}
	return n
}

// secured gives an HTTPS address of the service, which the Go client and the CLI need, and the file of its CA.
func (s *service) secured(t *testing.T) (string, string) {
	target, err := url.Parse(s.base)
	must(t, err)
	front := httptest.NewTLSServer(httputil.NewSingleHostReverseProxy(target))
	t.Cleanup(front.Close)
	return front.URL, writeFile(t, "ca.pem", pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: front.Certificate().Raw}))
}

// TestTreeClients calls the requests of a tree of the service through each client that STEGO generated with it.
func TestTreeClients(t *testing.T) {
	s := start(t)
	owner, friend := s.as("owner", "tenant-clients"), s.as("friend", "tenant-clients")
	tenantID := owner.tenant.ID()
	trees := tree{service: s, who: owner, after: new(string)}

	t.Run("ST-SUP-RC20-OC68-T20 The Go client of a built service lists the levels of a tree page by page, reads the path and the size of a row and the shared rows, and gets the code of a refused move", func(t *testing.T) {
		n := newBranch(t, trees, friend)
		base, ca := s.secured(t)
		client := func(who caller) *sdk.Client {
			c, err := sdk.NewClient(sdk.Options{BaseURL: base, CAFile: ca, Token: who.token})
			must(t, err)
			t.Cleanup(c.Close)
			return c
		}
		ctx, mine := context.Background(), client(owner)
		byName, one := "name", 1

		first, err := mine.ListTopNodesWithResponse(ctx, n.space, &sdk.ListTopNodesParams{StegoTenant: tenantID, OrderBy: &byName, PageSize: &one, AuthzRevocationAfter: n.after})
		must(t, err)
		if first.JSON200 == nil || first.JSON200.Items == nil || len(*first.JSON200.Items) != 1 || first.JSON200.Next == nil {
			t.Fatalf("the first page of the top level is %d %s", first.StatusCode(), first.Body)
		}
		item := (*first.JSON200.Items)[0]
		if item.Name != "a" || item.Variant != "folder" || item.MadeBy != owner.subject || item.ParentId != nil || item.CreatedTime == nil || time.Since(*item.CreatedTime) > time.Hour || item.UpdatedTime == nil {
			t.Errorf("the item of a is %s", first.Body)
		}
		if item.Can == nil || !item.Can.Edit || !item.Can.Remove {
			t.Errorf("the owner may do %+v on a", item.Can)
		}
		if c := item.Children; c == nil || c.Count != 2 || c.More || c.By == nil || c.By.Folder == nil || *c.By.Folder != 1 || c.By.Leaf == nil || *c.By.Leaf != 1 {
			t.Errorf("the count of the children of a is %s", first.Body)
		}
		second, err := mine.ListTopNodesWithResponse(ctx, n.space, &sdk.ListTopNodesParams{StegoTenant: tenantID, OrderBy: &byName, PageSize: &one, Cursor: first.JSON200.Next})
		must(t, err)
		if second.JSON200 == nil || len(*second.JSON200.Items) != 1 || (*second.JSON200.Items)[0].Name != "z" {
			t.Errorf("the second page of the top level is %d %s", second.StatusCode(), second.Body)
		}
		leaves := "variant = 'leaf'"
		below, err := mine.ListChildrenNodesWithResponse(ctx, n.space, n.a, &sdk.ListChildrenNodesParams{StegoTenant: tenantID, Search: &leaves})
		must(t, err)
		if below.JSON200 == nil || len(*below.JSON200.Items) != 1 || (*below.JSON200.Items)[0].Name != "c" || (*below.JSON200.Items)[0].Children.Count != 0 {
			t.Errorf("the leaves below a are %d %s", below.StatusCode(), below.Body)
		}
		path, err := mine.ReadPathNodesWithResponse(ctx, n.space, n.c, &sdk.ReadPathNodesParams{StegoTenant: tenantID})
		must(t, err)
		if path.JSON200 == nil || len(*path.JSON200.Items) != 2 || (*path.JSON200.Items)[0].Name != "a" || (*path.JSON200.Items)[1].Name != "c" {
			t.Errorf("the path of c is %d %s", path.StatusCode(), path.Body)
		}
		size, err := mine.ReadSizeNodesWithResponse(ctx, n.space, n.a, &sdk.ReadSizeNodesParams{StegoTenant: tenantID})
		must(t, err)
		if size.JSON200 == nil || size.JSON200.Count != 2 || size.JSON200.More {
			t.Errorf("the size of a is %d %s", size.StatusCode(), size.Body)
		}
		shared, err := client(friend).ListSharedNodesWithResponse(ctx, n.space, &sdk.ListSharedNodesParams{StegoTenant: tenantID})
		must(t, err)
		if shared.JSON200 == nil || len(*shared.JSON200.Items) != 1 || (*shared.JSON200.Items)[0].Name != "a" || (*shared.JSON200.Items)[0].Can.Edit {
			t.Errorf("the shared rows of the friend are %d %s", shared.StatusCode(), shared.Body)
		}
		if hidden, err := client(friend).ListTopNodesWithResponse(ctx, n.space, &sdk.ListTopNodesParams{StegoTenant: tenantID}); err != nil || hidden.StatusCode() != http.StatusNotFound {
			t.Errorf("the top level for the friend is %v (%v), want 404", hidden, err)
		}

		// A write gives no maker, and the service stores its caller.
		made, err := mine.CreateNodesWithResponse(ctx, n.space, &sdk.CreateNodesParams{StegoTenant: tenantID}, sdk.NodeCreateRequest{Name: "new", Variant: "leaf", ParentId: &n.b})
		must(t, err)
		if made.JSON201 == nil || made.JSON201.MadeBy != owner.subject {
			t.Errorf("the create is %d %s", made.StatusCode(), made.Body)
		}
		stored, err := mine.ReadNodesWithResponse(ctx, n.space, n.a, &sdk.ReadNodesParams{StegoTenant: tenantID})
		must(t, err)
		if stored.JSON200 == nil {
			t.Fatalf("the read of a is %d %s", stored.StatusCode(), stored.Body)
		}
		circle, err := mine.UpdateNodesWithResponse(ctx, n.space, n.a, &sdk.UpdateNodesParams{StegoTenant: tenantID, IfMatch: sdk.IfMatch(stored.JSON200.Version)}, sdk.NodeCreateRequest{Name: "a", Variant: "folder", ParentId: &n.b})
		must(t, err)
		var problem struct{ Code string }
		if err := json.Unmarshal(circle.Body, &problem); err != nil || circle.StatusCode() != http.StatusConflict || problem.Code != "tree.circle" {
			t.Errorf("a move of a below b is %d %s, want 409 tree.circle", circle.StatusCode(), circle.Body)
		}
	})

	t.Run("ST-SUP-RC20-OC74-T11 The Go client of a built service uploads the next version of a file, gets the code of a refused one, and reads the list and an old version", func(t *testing.T) {
		n := newBranch(t, trees, friend)
		base, ca := s.secured(t)
		mine, err := sdk.NewClient(sdk.Options{BaseURL: base, CAFile: ca, Token: owner.token})
		must(t, err)
		t.Cleanup(mine.Close)
		ctx := context.Background()
		put := func(text string, match *string) *sdk.UploadNodesContentResponse {
			t.Helper()
			r, err := mine.UploadNodesContentWithResponse(ctx, n.space, n.c, &sdk.UploadNodesContentParams{StegoTenant: tenantID, IfMatch: match, AuthzRevocationAfter: n.after},
				sdk.FileUpload{Body: strings.NewReader(text), Bytes: int64(len(text)), MediaType: "text/plain"})
			must(t, err)
			return r
		}
		first := put("one", nil)
		if first.JSON201 == nil || first.JSON201.Version == nil || *first.JSON201.Version != 1 {
			t.Fatalf("the first upload is %d %s", first.StatusCode(), first.Body)
		}
		tag := first.HTTPResponse.Header.Get("Etag")
		if second := put("two", &tag); second.JSON201 == nil || *second.JSON201.Version != 2 {
			t.Fatalf("the second upload is %d %s", second.StatusCode(), second.Body)
		}
		for _, c := range []struct {
			match  *string
			status int
			code   string
		}{{nil, http.StatusPreconditionRequired, "file.version_required"}, {&tag, http.StatusPreconditionFailed, "file.version_changed"}} {
			var problem struct{ Code string }
			if r := put("three", c.match); json.Unmarshal(r.Body, &problem) != nil || r.StatusCode() != c.status || problem.Code != c.code {
				t.Errorf("an upload is %d %s, want %d %s", r.StatusCode(), r.Body, c.status, c.code)
			}
		}
		list, err := mine.ListNodesContentVersionsWithResponse(ctx, n.space, n.c, &sdk.ListNodesContentVersionsParams{StegoTenant: tenantID})
		must(t, err)
		if list.JSON200 == nil || len(*list.JSON200.Items) != 2 || (*list.JSON200.Items)[0].Version != 2 || (*list.JSON200.Items)[1].CreatedTime.IsZero() {
			t.Errorf("the versions are %d %s", list.StatusCode(), list.Body)
		}
		var old bytes.Buffer
		got, err := mine.DownloadNodesContentVersionWithResponse(ctx, n.space, n.c, 1, &sdk.DownloadNodesContentVersionParams{StegoTenant: tenantID}, &old)
		must(t, err)
		if name, _ := sdk.DownloadName(got.HTTPResponse.Header); got.StatusCode() != http.StatusOK || old.String() != "one" || name != "c" {
			t.Errorf("the version 1 is %d %q with the name %q", got.StatusCode(), old.String(), name)
		}
	})

	t.Run("ST-SUP-RC20-OC68-T21 The TypeScript client of a built service takes the answers of a tree, sends the parameters of each request, and gives the listed codes of its refusals", func(t *testing.T) {
		node, err := exec.LookPath("node")
		if err != nil {
			if os.Getenv("STEGO_REQUIRE_NODE") == "1" {
				t.Fatal("Node.js is required")
			}
			t.Skip("Node.js is unavailable")
		}
		n := newBranch(t, trees, friend)
		input, err := json.Marshal(map[string]string{"base": s.base, "tenant": tenantID, "owner": owner.token, "friend": friend.token, "maker": owner.subject,
			"after": *n.after, "space": n.space, "a": n.a, "b": n.b, "c": n.c})
		must(t, err)
		ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
		defer cancel()
		check := exec.CommandContext(ctx, node, "tree_clients.mjs")
		check.Env = append(os.Environ(), "STEGO_CHECK_INPUT="+string(input), "NODE_OPTIONS=--max-old-space-size=256")
		if output, err := check.CombinedOutput(); err != nil || !strings.Contains(string(output), "all checks of the client passed") {
			t.Fatalf("the check of the TypeScript client: %v\n%s", err, output)
		}
	})

	t.Run("ST-SUP-RC20-OC74-T12 The TypeScript client of a built service uploads the next version of a file, gives the codes of the refused ones with no list of them, and reads the list and an old version", func(t *testing.T) {
		node, err := exec.LookPath("node")
		if err != nil {
			if os.Getenv("STEGO_REQUIRE_NODE") == "1" {
				t.Fatal("Node.js is required")
			}
			t.Skip("Node.js is unavailable")
		}
		n := newBranch(t, trees, friend)
		input, err := json.Marshal(map[string]string{"base": s.base, "tenant": tenantID, "owner": owner.token, "after": *n.after, "space": n.space, "c": n.c})
		must(t, err)
		ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
		defer cancel()
		check := exec.CommandContext(ctx, node, "tree_files.mjs")
		check.Env = append(os.Environ(), "STEGO_CHECK_INPUT="+string(input), "NODE_OPTIONS=--max-old-space-size=256")
		if output, err := check.CombinedOutput(); err != nil || !strings.Contains(string(output), "all checks of the client passed") {
			t.Fatalf("the check of the TypeScript client: %v\n%s", err, output)
		}
	})

	t.Run("ST-SUP-RC20-OC68-T22 The CLI of a built service has a command for each request of a tree, and none of its writes takes the maker of a row", func(t *testing.T) {
		n := newBranch(t, trees, friend)
		base, ca := s.secured(t)
		as := func(who caller) {
			config, err := json.Marshal(map[string]string{"url": base, "tenant": tenantID, "ca_file": ca, "token_file": writeFile(t, "token", []byte(who.token))})
			must(t, err)
			t.Setenv("APPLY_CONFIG", writeFile(t, "config.json", config))
		}
		run := func(args ...string) (string, error) {
			var out bytes.Buffer
			err := command.Run(context.Background(), app.Commands(), args, &out)
			return out.String(), err
		}
		read := func(args ...string) page {
			t.Helper()
			var p page
			out, err := run(args...)
			if err != nil {
				t.Fatalf("%s: %v", strings.Join(args, " "), err)
			}
			must(t, json.Unmarshal([]byte(out), &p))
			return p
		}
		as(owner)
		first := read("list-top-nodes", "--space-id", n.space, "--order-by", "name", "--page-size", "1")
		if names(first) != "a" || first.Next == "" || text(first.Items[0]["can"]) != `{"edit":true,"remove":true}` || text(first.Items[0]["children"]) != `{"by":{"folder":1,"leaf":1},"bytes":0,"count":2,"more":false}` {
			t.Errorf("the first page of the top level is %s", text(first))
		}
		if got := names(read("list-top-nodes", "--space-id", n.space, "--order-by", "name", "--page-size", "1", "--cursor", first.Next)); got != "z" {
			t.Errorf("the second page of the top level is %q, want z", got)
		}
		if got := names(read("list-children-nodes", n.a, "--space-id", n.space, "--order-by", "name desc")); got != "c b" {
			t.Errorf("the level below a is %q, want c b", got)
		}
		if got := names(read("read-path-nodes", n.c, "--space-id", n.space)); got != "a c" {
			t.Errorf("the path of c is %q, want a c", got)
		}
		if out, err := run("read-size-nodes", n.a, "--space-id", n.space); err != nil || strings.Join(strings.Fields(out), "") != `{"bytes":0,"count":2,"more":false}` {
			t.Errorf("the size of a is %s (%v)", out, err)
		}
		if _, err := run("update-nodes", n.a, "--space-id", n.space, "--name", "a", "--variant", "folder", "--parent-id", n.b); err == nil || !strings.Contains(err.Error(), "HTTP 409") {
			t.Errorf("a move of a below b gave %v, want HTTP 409", err)
		}
		for _, write := range []string{"create-nodes", "update-nodes", "patch-nodes"} {
			if out, err := run(write, "--help"); err != nil || !strings.Contains(out, "--name") || strings.Contains(out, "made-by") {
				t.Errorf("the flags of %s are %q (%v)", write, out, err)
			}
		}
		as(friend)
		if got := names(read("list-shared-nodes", "--space-id", n.space)); got != "a" {
			t.Errorf("the shared rows of the friend are %q, want a", got)
		}
	})
}
