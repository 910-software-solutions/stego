package compiler

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"

	"github.com/910-software-solutions/stego/internal/types"
)

// feedDeclaration is a declaration whose documents serve both feeds, and whose notes map them and serve none.
const feedDeclaration = `kind: service
name: papers
authorization: {provider: spicedb, schema_path: authz/schema.zed, subject_from_identity: user}
tenancy:
  provisioning: {resource_type: service, provision: provision, retire: provision}
entities:
  - name: Document
    resource_type: document
    permissions: {read: view, activity: see_history, viewers: see_viewers}
    activity_after_delete: see_deleted
  - name: Note
    resource_type: note
    permissions: {read: view, activity: view, viewers: view}
collections:
  documents: {entity: Document, operations: [read, activity]}
  shelf: {entity: Document, operations: [read, activity, viewers], path_prefix: /shelf}
  notes: {entity: Note, operations: [read]}
`

// feedSchema is the schema of feedDeclaration with the expression of each permission of the feeds.
func feedSchema(history, viewers, deleted string) string {
	return "definition user {}\ndefinition service {\n\trelation operator: user\n\trelation anyone: user:*\n\tpermission provision = operator\n\tpermission see_deleted = " + deleted + "\n}\n" +
		"definition team {\n\trelation member: user | user:*\n}\n" +
		"definition document {\n\trelation owner: user\n\trelation reader: user | user:*\n\trelation team: team\n\trelation banned: user:*\n\tpermission view = owner + reader\n" +
		"\tpermission see_history = " + history + "\n\tpermission see_viewers = " + viewers + "\n}\n" +
		"definition note {\n\trelation reader: user:*\n\tpermission view = reader\n}\n"
}

func TestFeedWildcardWarnings(t *testing.T) {
	t.Run("ST-SUP-RC20-OC70-T19 stego validate warns of a feed whose permission reaches a wildcard subject, at its field, and of no other", func(t *testing.T) {
		var service types.ServiceDeclaration
		if err := yaml.Unmarshal([]byte(feedDeclaration), &service); err != nil {
			t.Fatal(err)
		}
		const activity, viewers, deleted = "entities[0].permissions.activity", "entities[0].permissions.viewers", "entities[0].activity_after_delete"
		for _, c := range []struct {
			name, schema string
			want         []string
		}{
			{"no feed reaches a wildcard", feedSchema("owner", "owner - banned", "operator"), nil},
			{"the permission of the read, and an arrow", feedSchema("view", "team->member", "operator"), []string{activity, viewers}},
			{"an intersection that a relation with no wildcard closes", feedSchema("reader & owner", "reader & team->member", "operator"), []string{viewers}},
			{"the activity of a deleted row", feedSchema("owner", "owner", "operator + anyone"), []string{deleted}},
		} {
			project := t.TempDir()
			if err := os.MkdirAll(filepath.Join(project, "authz"), 0o755); err != nil {
				t.Fatal(err)
			}
			writeFile(t, filepath.Join(project, "authz", "schema.zed"), c.schema)
			var got []string
			for _, w := range scopedAccessWarnings(&service, project) {
				if w.Rule != "feed-wildcard" {
					continue
				}
				got = append(got, w.Path)
				for _, want := range []string{"user:*", "Document", w.Found[strings.Index(w.Found, "#")+1:]} {
					if !strings.Contains(w.Message, want) {
						t.Errorf("%s: the warning %q does not name %s", c.name, w.Message, want)
					}
				}
			}
			if !slices.Equal(got, c.want) {
				t.Errorf("%s: got warnings at %v, want %v", c.name, got, c.want)
			}
		}
	})
}
