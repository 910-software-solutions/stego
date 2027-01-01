package postgresadapter

import (
	"bytes"
	_ "embed"
	"fmt"
	"go/format"
	"path"
	"slices"
	"text/template"

	"github.com/910-software-solutions/stego/internal/gen"
	"github.com/910-software-solutions/stego/internal/types"
)

// The tree step of the runtime data path (ST-SUP-RC01-OC59): it makes the table of an entity with rows the table of a
// tree at its expand step, in one release, and the release before keeps running on the result. Its own migration adds
// the nullable column types.TreeRemovedColumn, which rewrites no row; index migrations build the tree index and, for a
// parent held within a field, the unique key of its composite foreign key, each CONCURRENTLY; the keys migration adds
// that key NOT VALID; and the validate migration refuses rows that are no tree and then validates the key.

// treeCheck is the check of a tree step over the rows: the table and the column of the parent, for an owned table the
// tenant column as a quoted identifier and the schema of the tenant list, and the most levels.
type treeCheck struct {
	table, parent, tenant, tenantSchema string
	maxDepth                            int
}

// treeCheckOf gives the check of the step of the change, or nil for a change of another kind.
func treeCheckOf(ctx gen.Context, change types.SchemaChange) *treeCheck {
	at := slices.IndexFunc(ctx.Entities, func(e types.Entity) bool { return e.Name == change.Entity })
	if change.Kind != "tree" || at < 0 || ctx.Entities[at].Tree == nil {
		return nil
	}
	entity := ctx.Entities[at]
	check := &treeCheck{table: tableName(entity.Name), parent: change.Field, maxDepth: entity.Tree.Depth()}
	if key := tenantColumn(ctx); key != "" && ownedEntity(entity) {
		check.tenant, check.tenantSchema = sqlIdentifier(key), runtimeSchema
	}
	return check
}

//go:embed tree_steps.go.tmpl
var treeStepsSource string

// generateTreeSteps gives tree_steps.go, the check of the tree steps of the schema history, and false when there is
// none, so a service with no such step keeps its files.
func generateTreeSteps(ns string, steps []schemaStep) (gen.File, bool, error) {
	if !slices.ContainsFunc(steps, func(s schemaStep) bool { return s.Tree != nil }) {
		return gen.File{}, false, nil
	}
	t, err := template.New("tree-steps").Parse(treeStepsSource)
	if err != nil {
		return gen.File{}, false, err
	}
	var output bytes.Buffer
	if err := t.Execute(&output, path.Base(ns)); err != nil {
		return gen.File{}, false, err
	}
	code, err := format.Source(output.Bytes())
	if err != nil {
		return gen.File{}, false, fmt.Errorf("formatting tree_steps.go: %w", err)
	}
	return gen.File{Path: path.Join(ns, "tree_steps.go"), Content: code}, true, nil
}
