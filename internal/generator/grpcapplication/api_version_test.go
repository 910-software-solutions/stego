package grpcapplication

import (
	"testing"

	"github.com/910-software-solutions/stego/internal/gen"
	"github.com/910-software-solutions/stego/internal/types"
)

func TestDeprecatedMethods(t *testing.T) {
	ctx := gen.Context{EarlierVersions: []types.EarlierVersion{{Version: 1, Deprecated: "2027-01-10", Until: "2027-06-30"}},
		Commands: []gen.Command{{Command: types.Command{Name: "close", Method: "shop.v2.Orders/Close"}}},
		Queries:  []types.Query{{Name: "totals", Method: "shop.v2.Orders/Totals"}, {Name: "no-method", LastVersion: 1}}}
	t.Run("ST-SUP-RP34-LC02-T02 the server gets each method of an earlier version with its two days", func(t *testing.T) {
		if got, err := deprecatedMethods(ctx); got != "" || err != nil {
			t.Errorf("a service with no old method got %q and %v", got, err)
		}
		ctx.Commands = append(ctx.Commands, gen.Command{Command: types.Command{Name: "close-old", Method: "shop.v1.Orders/Close", LastVersion: 1}})
		const want = `, Deprecated: map[string][2]string{"/shop.v1.Orders/Close": {"@1799539200", "Thu, 01 Jul 2027 00:00:00 GMT"}}`
		if got, err := deprecatedMethods(ctx); got != want || err != nil {
			t.Errorf("got %q and %v, want %q", got, err, want)
		}
	})
}
