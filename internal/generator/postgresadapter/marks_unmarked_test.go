package postgresadapter_test

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"os"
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
		var tables, all []string
		for _, ctx := range unmarkedServices() {
			ctx.PeerConfigs = map[string]map[string]any{gen.TenancyComponent: {"runtime_role": "app_runtime", "owner_role": "app_owner"}}
			files, wiring, err := new(postgresadapter.Generator).Generate(ctx)
			if err != nil {
				t.Fatalf("%s: %v", ctx.OutputNamespace, err)
			}
			for _, f := range files {
				line := fmt.Sprintf("%x  %s\n", sha256.Sum256(f.Bytes()), f.Path)
				all = append(all, line)
				if strings.HasSuffix(f.Path, ".sql") || strings.HasSuffix(f.Path, "/schema_manifest.go") {
					tables = append(tables, line)
				}
			}
			access, err := json.Marshal(wiring)
			if err != nil {
				t.Fatal(err)
			}
			all = append(all, fmt.Sprintf("%x  %s wiring\n", sha256.Sum256(access), ctx.OutputNamespace))
		}
		slices.Sort(tables)
		golden(t, "unmarked.sha256", strings.Join(tables, ""))
		// STEGO_UNMARKED_ALL names a file for the digest of every generated file, to compare two versions of the adapter.
		if file := os.Getenv("STEGO_UNMARKED_ALL"); file != "" {
			slices.Sort(all)
			if err := os.WriteFile(file, []byte(strings.Join(all, "")), 0o644); err != nil {
				t.Fatal(err)
			}
		}
	})
}
