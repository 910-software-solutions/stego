package postgresadapter

import (
	"fmt"
	"reflect"

	"github.com/910-software-solutions/stego/internal/gen"
	"github.com/910-software-solutions/stego/internal/types"
)

// The two steps of an unfollows take follows: true off a reference of tables with rows (ST-SUP-RC01-OC61):
//
//   - At expand the declaration keeps follows: true. A delete refuses a row with rows that follow by the reference, and
//     a delete that a release before began goes on: the rows below it stay hidden, and the worker deletes them. The step
//     makes the table of the release reports and changes no other table.
//   - At contract the declaration has no follows on the reference. The step refuses while a release before the expand
//     step runs or a removed row is left that the new release would show again. It changes nothing: the processes of the
//     release of the expand step read the mark until the rollout is over, so the empty column and the indexes stay.

// unfollowsStep gives the migration of the step at the position i, from 0, of the schema history, which is one of the
// unfollows change.
func unfollowsStep(ctx gen.Context, i int, before, after []tableModel, change types.SchemaChange) (schemaStep, error) {
	if !reflect.DeepEqual(before, after) {
		return schemaStep{}, fmt.Errorf("the step of the unfollows of %s.%s changes a table", change.Entity, change.Field)
	}
	step := schemaStep{Name: StepMigrationName(i+1, change.ID, ctx.SchemaHistory[i].Phase), Change: change, Phase: ctx.SchemaHistory[i].Phase}
	if step.Phase == "expand" {
		runtime, _, err := serviceRoles(ctx)
		if err != nil {
			return schemaStep{}, fmt.Errorf("an unfollows needs the release reports of the tenancy component: %w", err)
		}
		step.Body = fmt.Sprintf(releasesText, sqlIdentifier(runtime))
		return step, nil
	}
	for j, earlier := range ctx.SchemaHistory[:i] {
		if earlier.Change == change.ID && earlier.Phase == "expand" {
			step.Expand = StepMigrationName(j+1, change.ID, earlier.Phase)
		}
	}
	if step.Expand == "" {
		return schemaStep{}, fmt.Errorf("the contract step has no expand step before it")
	}
	shaped, err := ctx.AtSchemaStep(i + 1)
	if err != nil {
		return schemaStep{}, err
	}
	removals, to, err := removalsLeft(shaped, change)
	if err != nil {
		return schemaStep{}, err
	}
	step.Contract = &contractStep{change: change.ID, table: "public." + sqlIdentifier(to), schema: "public", tableName: to, tenant: tenantColumn(ctx), tenantSchema: runtimeSchema, removals: removals}
	step.Body = "-- This step changes no table. The migration job refuses it while this count is not 0 for a tenant:\n-- " + removals + "\n"
	return step, nil
}

// removalsLeft gives the query that counts, in the tenant of the setting, the removed rows that the release after the
// contract step would show again, and the table that the rows followed. shaped is the declaration as the step leaves it.
func removalsLeft(shaped gen.Context, change types.SchemaChange) (query, table string, err error) {
	var from, to types.Entity
	for _, e := range shaped.Entities {
		if e.Name == change.Entity {
			from = e
		}
	}
	column := ""
	for _, f := range from.Fields {
		if f.Name != change.Field || f.Type != types.FieldTypeRef {
			continue
		}
		column = sqlIdentifier(f.ColumnName())
		for _, e := range shaped.Entities {
			if e.Name == f.To {
				to = e
			}
		}
	}
	key := tenantColumn(shaped)
	if column == "" || to.Name == "" || key == "" {
		return "", "", fmt.Errorf("the unfollows finds no reference %s.%s between two tables of a tenant", change.Entity, change.Field)
	}
	table, key = tableName(to.Name), sqlIdentifier(key)
	above, rows := "public."+sqlIdentifier(table), "public."+sqlIdentifier(tableName(from.Name))
	// The workers delete no row of a retired tenant, and no release shows one: its rows go with the tenant.
	marked := func(column string) string {
		return fmt.Sprintf(`FROM %[1]s AS t WHERE t.%[2]s IS NOT NULL AND EXISTS (SELECT 1 FROM stego.stego_tenants AS l WHERE l.tenant_id = t.%[3]s AND l.retired_at IS NULL)`, above, sqlIdentifier(column), key)
	}
	below := fmt.Sprintf(`SELECT pg_catalog.count(*) FROM down JOIN %[1]s AS c ON c.%[2]s = down.tenant AND c.%[3]s = down.id`, rows, key, column)
	switch {
	case to.Tree != nil:
		// The rows of the reference can be below a row that is itself below the removed one.
		parent := ""
		for _, f := range to.Fields {
			if f.Name == to.Tree.Parent {
				parent = sqlIdentifier(f.ColumnName())
			}
		}
		return fmt.Sprintf(`WITH RECURSIVE down (tenant, id) AS (SELECT t.%[1]s, t."id" %[2]s UNION SELECT t.%[1]s, t."id" FROM down JOIN %[3]s AS t ON t.%[1]s = down.tenant AND t.%[4]s = down.id) %[5]s`,
			key, marked(types.TreeRemovedColumn), above, parent, below), table, nil
	case types.Followed(shaped.Entities, to.Name):
		// Other rows still follow, so the mark is still read: only the rows of this reference count.
		return fmt.Sprintf(`WITH down (tenant, id) AS (SELECT t.%s, t."id" %s) %s`, key, marked(types.RemovedColumn), below), table, nil
	}
	return "SELECT pg_catalog.count(*) " + marked(types.RemovedColumn), table, nil
}
