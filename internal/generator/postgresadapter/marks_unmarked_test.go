package postgresadapter_test

import (
	"crypto/sha256"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/910-software-solutions/stego/internal/gen"
	"github.com/910-software-solutions/stego/internal/generator/postgresadapter"
	"github.com/910-software-solutions/stego/internal/types"
)

// unmarkedServices are services with neither trash nor archive that hold each kind of table, index, invariant and
// schema step of this package, by the namespace of their adapter.
func unmarkedServices() []gen.Context {
	tenancyNS := "tenancy"
	return []gen.Context{
		orderService("orders"), widgetService(widgetEntities()), boundsService(), boardSteps("boards", tenancyNS), boardCodeRetype("coderetype", tenancyNS),
		boardCodeContract("codec", tenancyNS), boardRetypeContract("retypec", tenancyNS), relaxHead("relax", tenancyNS), withinHead("within", tenancyNS),
		withinFresh("withinfresh", tenancyNS), uniqueHead("unique", tenancyNS), invariantExpand("invariant", tenancyNS), invariantContract("invariantc", tenancyNS),
		dropHead("drop", tenancyNS), dropContract("dropc", tenancyNS), sealSteps("seal", tenancyNS, false), sealSteps("sealc", tenancyNS, true),
		notesContract("notes", tenancyNS), prefixHead("prefix", tenancyNS), uniqueCollation("collation", tenancyNS), treeFresh("treefresh", tenancyNS),
		treeHead("tree", tenancyNS), invariantService("bookings", tenancyNS),
		relateService("relate", tenancyNS, types.SchemaChange{ID: "payout-tenant-relate", Kind: "relate", Entity: "Payout", Relation: "tenant"}),
	}
}

func TestUnmarkedTables(t *testing.T) {
	t.Run("ST-SUP-RC01-OC60-T01 A service with neither trash nor archive keeps each migration and its schema manifest byte for byte", func(t *testing.T) {
		var tables []string
		for _, ctx := range unmarkedServices() {
			ctx.PeerConfigs = map[string]map[string]any{gen.TenancyComponent: {"runtime_role": "app_runtime", "owner_role": "app_owner"}}
			files, _, err := new(postgresadapter.Generator).Generate(ctx)
			if err != nil {
				t.Fatalf("%s: %v", ctx.OutputNamespace, err)
			}
			for _, f := range files {
				if strings.HasSuffix(f.Path, ".sql") || strings.HasSuffix(f.Path, "/schema_manifest.go") {
					// The golden file is of a generator that had the tables of the runtime in public: only their schema differs.
					tables = append(tables, fmt.Sprintf("%x  %s\n", sha256.Sum256([]byte(postgresadapter.PublicSchemaBody(string(f.Bytes())))), f.Path))
				}
			}
		}
		slices.Sort(tables)
		golden(t, "unmarked.sha256", strings.Join(tables, ""))
	})
}
