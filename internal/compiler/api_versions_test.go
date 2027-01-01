package compiler

import (
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/910-software-solutions/stego/internal/gen"
	"github.com/910-software-solutions/stego/internal/types"
)

func earlier(version int, deprecated, until string) types.EarlierVersion {
	return types.EarlierVersion{Version: version, Deprecated: deprecated, Until: until}
}

func TestVersionFaults(t *testing.T) {
	t.Parallel()
	const document = `{"paths": {"%s/orders": {"get": {"operationId": "listOrders", "responses": {"200": {"description": "ok"}}}}}}`
	release := func(base string, versions ...types.EarlierVersion) *ServiceAPI {
		_, current, _ := types.SplitVersion(base)
		documents := map[string][]byte{"internal/api/openapi.json": []byte(strings.Replace(document, "%s", base, 1))}
		for _, v := range versions {
			if v.Version != current {
				documents["internal/api/"+gen.EarlierDocument(v.Version)] = []byte(strings.Replace(document, "%s", types.VersionBase(base, v.Version), 1))
			}
		}
		return newServiceAPI(&types.ServiceDeclaration{BasePath: base, EarlierVersions: versions}, documents, nil)
	}
	v1 := earlier(1, "2027-01-10", "2027-06-30")
	for _, c := range []struct {
		name       string
		base, head *ServiceAPI
		today      string
		says       string
	}{
		{"version 2 beside version 1", release("/api/shop/v1"), release("/api/shop/v2", v1), "2027-01-10T08:00:00Z", ""},
		{"version 2 in the place of version 1", release("/api/shop/v1"), release("/api/shop/v2"), "2027-01-10T08:00:00Z", "earlier_versions: [{version: 1, deprecated: 2027-01-10, until:"},
		{"the version goes on its last day", release("/api/shop/v2", v1), release("/api/shop/v2"), "2027-06-30T23:59:59Z", "2027-06-30 is the last day (UTC)"},
		{"the version goes on the day after its last day", release("/api/shop/v2", v1), release("/api/shop/v2"), "2027-07-01T00:00:00Z", ""},
		{"the last day moves to a later one", release("/api/shop/v2", v1), release("/api/shop/v2", earlier(1, "2027-01-10", "2027-07-31")), "2027-06-01T00:00:00Z", ""},
		{"the last day moves to an earlier one", release("/api/shop/v2", v1), release("/api/shop/v2", earlier(1, "2027-01-10", "2027-06-29")), "2027-06-01T00:00:00Z", "moves from 2027-06-30 to 2027-06-29"},
		{"a last day that is over when it is first stated", release("/api/shop/v1"), release("/api/shop/v2", v1), "2027-07-01T00:00:00Z", "is over in the release that first states it"},
		{"version 3 beside version 2, and version 1 is over", release("/api/shop/v2", v1), release("/api/shop/v3", earlier(2, "2027-07-10", "2028-01-31")), "2027-07-10T00:00:00Z", ""},
		{"a new address", release("/api/shop/v1"), release("/api/store/v2", v1), "2027-01-10T08:00:00Z", "the API no longer serves an operation: GET /api/shop/v1/orders"},
	} {
		t.Run("ST-DECL-INV129-T "+c.name, func(t *testing.T) {
			today, err := time.Parse(time.RFC3339, c.today)
			if err != nil {
				t.Fatal(err)
			}
			faults, _, err := APIFaults(c.base, c.head, today)
			if err != nil {
				t.Fatal(err)
			}
			if c.says == "" {
				if len(faults) != 0 {
					t.Fatalf("got %+v, want no fault", faults)
				}
				return
			}
			if len(faults) != 1 || !strings.Contains(faults[0].Message, c.says) {
				t.Fatalf("got %+v, want one fault that says %q", faults, c.says)
			}
		})
	}
	t.Run("ST-DECL-INV129-T an earlier version is held as the current one is", func(t *testing.T) {
		head := release("/api/shop/v2", v1)
		head.Documents["internal/api/openapi.v1.json"] = []byte(`{"paths": {}}`)
		faults, _, err := APIFaults(release("/api/shop/v2", v1), head, time.Date(2027, 2, 1, 0, 0, 0, 0, time.UTC))
		if err != nil || len(faults) != 1 || faults[0].Rule != BaseAPIRule || !strings.Contains(faults[0].Message, "GET /api/shop/v1/orders") {
			t.Fatalf("got %+v and %v, want the one operation of version 1", faults, err)
		}
	})
}

func TestVersionFaultsGRPC(t *testing.T) {
	t.Parallel()
	release := func(base string, versions []types.EarlierVersion, methods map[string]int) *ServiceAPI {
		service := &types.ServiceDeclaration{BasePath: base, EarlierVersions: versions, Overrides: map[string]any{grpcComponent: map[string]any{
			"proto_files": []any{map[string]any{"path": "proto/shop.proto", "import_path": "shop/v1/shop.proto"}}}}}
		for method, last := range methods {
			service.Commands = append(service.Commands, types.Command{Name: method, Method: method, LastVersion: last})
		}
		got, err := serviceMethods(service, func(string) ([]byte, error) { return []byte(shopProto), nil })
		if err != nil {
			t.Fatal(err)
		}
		return newServiceAPI(service, nil, got)
	}
	v1 := []types.EarlierVersion{earlier(1, "2027-01-10", "2027-06-30")}
	base := release("/api/shop/v2", v1, map[string]int{"shop.v1.Orders/Close": 1})
	head := release("/api/shop/v2", nil, nil)
	for day, want := range map[string]int{"2027-06-30": 1, "2027-07-01": 0} {
		t.Run("ST-DECL-INV129-T a method of the earlier version is taken out on "+day, func(t *testing.T) {
			today, _ := time.Parse("2006-01-02", day)
			faults, _, err := APIFaults(base, head, today)
			if err != nil || len(faults) != want {
				t.Fatalf("got %+v and %v, want %d fault(s)", faults, err, want)
			}
		})
	}
	t.Run("ST-DECL-INV129-T a method of the current version stays", func(t *testing.T) {
		faults, _, err := APIFaults(release("/api/shop/v2", v1, map[string]int{"shop.v1.Orders/Close": 0}), head, time.Date(2028, 1, 1, 0, 0, 0, 0, time.UTC))
		if err != nil || len(faults) != 1 || faults[0].Rule != BaseAPIRule {
			t.Fatalf("got %+v and %v, want the method that is gone", faults, err)
		}
	})
}

func TestEndedVersions(t *testing.T) {
	t.Parallel()
	service := &types.ServiceDeclaration{EarlierVersions: []types.EarlierVersion{earlier(1, "2027-01-10", "2027-06-30"), earlier(2, "2027-01-10", "2028-06-30")}}
	if ended := EndedVersions(service, time.Date(2027, 6, 30, 23, 0, 0, 0, time.UTC)); len(ended) != 0 {
		t.Errorf("on the last day: %v", ended)
	}
	if ended := EndedVersions(service, time.Date(2027, 7, 1, 0, 0, 0, 0, time.UTC)); len(ended) != 1 || !strings.Contains(ended[0], "version 1 of the API, 2027-06-30, is over") {
		t.Errorf("the day after: %v, want one text for version 1", ended)
	}
}

func TestAPIVersionsOfRoutes(t *testing.T) {
	t.Parallel()
	command := func(name string, last int) types.Command {
		return types.Command{Name: name, Route: "POST /orders/{id}/close", LastVersion: last}
	}
	service := &types.ServiceDeclaration{BasePath: "/api/shop/v2", EarlierVersions: []types.EarlierVersion{earlier(1, "2027-01-10", "2027-06-30")},
		Commands: []types.Command{command("close-order", 1), command("close-order-with-reason", 0)},
		Queries:  []types.Query{{Name: "totals", Route: "GET /totals", LastVersion: 1}, {Name: "watch"}}}
	wirings := []ComponentWiring{{Name: "rest-api", Wiring: &gen.Wiring{
		Routes:          []string{`mux.HandleFunc("GET /api/shop/v2/orders", ordersHandler.List)`, `mux.HandleFunc("DELETE /api/shop/v1/orders/{id}", ordersHandler.Delete)`},
		DiscoveryRoutes: []string{`topMux.HandleFunc("GET /api/shop/v2/openapi", discoveryHandler.ServeOpenAPI)`, `topMux.HandleFunc("GET /api/shop/v1/openapi", discoveryHandler.ServeOpenAPIV1)`, `topMux.HandleFunc("GET /livez", monitor.Live)`}}}, {Name: "none"}}
	t.Run("ST-SUP-RP34-LC01-T03 The door keeps the address of each route that only an earlier version has", func(t *testing.T) {
		data, err := apiVersions(service, wirings)
		if err != nil {
			t.Fatal(err)
		}
		want := []string{"DELETE /api/shop/v1/orders/{id}", "GET /api/shop/v1/openapi", "GET /api/shop/v1/totals", "POST /api/shop/v1/orders/{id}/close"}
		if !reflect.DeepEqual(data.Kept, want) || data.Prefix != "/api/shop" || data.Current != 2 || !data.Document {
			t.Fatalf("got %+v, want the kept routes %v", data, want)
		}
		if _, err := apiVersions(service, []ComponentWiring{{Name: "odd", Wiring: &gen.Wiring{Routes: []string{"register(mux)"}}}}); err == nil {
			t.Error("a route with an unknown pattern is not refused")
		}
		if data, err := apiVersions(&types.ServiceDeclaration{BasePath: "/api/shop/v2"}, wirings); data != nil || err != nil {
			t.Errorf("a service of one version got %+v and %v", data, err)
		}
	})
	t.Run("ST-DECL-INV129-T each version has its own command of one route", func(t *testing.T) {
		ctx := gen.Context{BasePath: service.BasePath, EarlierVersions: service.EarlierVersions, Queries: service.Queries}
		for _, c := range service.Commands {
			ctx.Commands = append(ctx.Commands, gen.Command{Command: c})
		}
		for version, want := range map[int]string{0: "close-order-with-reason", 2: "close-order-with-reason", 1: "close-order"} {
			view := gen.APIView(ctx, version)
			if len(view.Commands) != 1 || view.Commands[0].Name != want || (len(view.Queries) == 2) != (version == 1) {
				t.Errorf("version %d has the commands %+v and the queries %+v, want %s", version, view.Commands, view.Queries, want)
			}
		}
	})
}
