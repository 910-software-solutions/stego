package restapi

import (
	"fmt"
	"net/http"
	"strings"

	"github.com/910-software-solutions/stego/internal/gen"
	"github.com/910-software-solutions/stego/internal/types"
)

type httpRoute struct {
	method, path, handler string
	// last is the last version of the API that has the route, for a route below a row, or 0.
	last int
}

func (*Generator) HTTPRoutes(ctx gen.Context) ([]gen.HTTPRoute, error) {
	if len(ctx.Collections) == 0 {
		return nil, nil
	}
	collections := map[string]types.Collection{}
	for _, collection := range ctx.Collections {
		if _, exists := collections[collection.Entity]; !exists {
			collections[collection.Entity] = collection
		}
	}
	var routes []gen.HTTPRoute
	for _, collection := range ctx.Collections {
		base, err := collectionBasePath(collection, collections)
		if err != nil {
			return nil, err
		}
		for _, operation := range collection.Operations {
			served, err := collectionHTTPRoutes(operation, types.VersionBase(ctx.BasePath, collection.OperationLastVersion(operation))+base)
			if err != nil {
				return nil, err
			}
			for _, route := range served {
				routes = append(routes, gen.HTTPRoute{Pattern: route.pattern()})
			}
		}
		for _, entity := range ctx.Entities {
			if entity.Name == collection.Entity {
				for _, route := range fileHTTPRoutes(ctx, collection, entity, base) {
					routes = append(routes, gen.HTTPRoute{Pattern: route.pattern()})
				}
			}
		}
	}
	for _, route := range serviceDiscoveryRoutes(ctx) {
		routes = append(routes, gen.HTTPRoute{Pattern: route.pattern(), Discovery: true})
	}
	return routes, nil
}

func (r httpRoute) pattern() string { return r.method + " " + r.path }

// collectionHTTPRoutes gives the routes of an operation of a collection at base: one for each operation but children,
// which lists the rows with no parent at base and the rows below a row at its ID (ST-SUP-RC20-OC68).
func collectionHTTPRoutes(operation types.Operation, base string) ([]httpRoute, error) {
	route := func(method, path, handler string) ([]httpRoute, error) {
		return []httpRoute{{method, path, handler, 0}}, nil
	}
	switch operation {
	case types.OpCreate:
		return route("POST", base, "Create")
	case types.OpRead:
		return route("GET", base+"/{id}", "Read")
	case types.OpUpdate:
		return route("PUT", base+"/{id}", "Update")
	case types.OpDelete:
		return route("DELETE", base+"/{id}", "Delete")
	case types.OpList:
		return route("GET", base, "List")
	case types.OpUpsert:
		return route("PUT", base, "Upsert")
	case types.OpPatch:
		return route("PATCH", base+"/{id}", "Patch")
	case types.OpActivity:
		return route("GET", base+"/{id}/activity", "Activity")
	case types.OpViewers:
		return route("GET", base+"/{id}/viewers", "Viewers")
	case types.OpChildren:
		return []httpRoute{{"GET", base + "/children", "Children", 0}, {"GET", base + "/{id}/children", "Children", 0}}, nil
	case types.OpPath:
		return route("GET", base+"/{id}/path", "Path")
	case types.OpSize:
		return route("GET", base+"/{id}/size", "Size")
	case types.OpShared:
		return route("GET", base+"/shared", "Shared")
	case types.OpTrash:
		return route("POST", base+"/{id}/trash", "Trash")
	case types.OpRestore:
		return route("POST", base+"/{id}/restore", "Restore")
	case types.OpArchive:
		return route("POST", base+"/{id}/archive", "Archive")
	case types.OpUnarchive:
		return route("POST", base+"/{id}/unarchive", "Unarchive")
	case types.OpListTrash:
		return route("GET", base+"/trash", "ListTrash")
	case types.OpListArchive:
		return route("GET", base+"/archive", "ListArchive")
	default:
		return nil, fmt.Errorf("unsupported collection route operation %q", operation)
	}
}

func discoveryHTTPRoutes(base string) []httpRoute {
	metadata := base
	if metadata == "" {
		metadata = "/{$}"
	}
	return []httpRoute{
		{"GET", base + "/openapi", "ServeOpenAPI", 0},
		{"GET", base + "/openapi.html", "ServeOpenAPIUI", 0},
		{"GET", metadata, "ServeMetadata", 0},
	}
}

// serviceDiscoveryRoutes gives the discovery routes of each major version that the service serves.
func serviceDiscoveryRoutes(ctx gen.Context) []httpRoute {
	routes := discoveryHTTPRoutes(ctx.BasePath)
	for _, version := range ctx.EarlierVersionNumbers() {
		routes = append(routes, discoveryHTTPRoutes(types.VersionBase(ctx.BasePath, version))...)
	}
	return routes
}

func validateCollectionHTTPPath(value string) error {
	if !strings.HasPrefix(value, "/") {
		return fmt.Errorf("collection path must start with '/'")
	}
	names := map[string]bool{}
	for segment := range strings.SplitSeq(value[1:], "/") {
		if strings.HasPrefix(segment, "{") && strings.HasSuffix(segment, "}") {
			name := segment[1 : len(segment)-1]
			if name == "" || name == "id" || names[name] {
				return fmt.Errorf("collection path parameters must be unique and cannot use the reserved name id")
			}
			for i := 0; i < len(name); i++ {
				c := name[i]
				if !((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '_' || (i > 0 && c >= '0' && c <= '9')) {
					return fmt.Errorf("collection path parameters must be ASCII identifiers")
				}
			}
			names[name] = true
			continue
		}
		if err := gen.ValidateHTTPBasePath("/" + segment); err != nil {
			return fmt.Errorf("collection path must contain canonical literal segments or single-segment parameters")
		}
	}
	return nil
}

func registerHTTPRoute(mux *http.ServeMux, route httpRoute) (err error) {
	defer func() {
		if failure := recover(); failure != nil {
			err = fmt.Errorf("invalid or conflicting route %q: %v", route.pattern(), failure)
		}
	}()
	mux.HandleFunc(route.pattern(), func(http.ResponseWriter, *http.Request) {})
	return nil
}

func validateHTTPRoutePatterns(ctx gen.Context, collections map[string]types.Collection) error {
	// A legacy GODEBUG setting must not silently disable pattern validation.
	if registerHTTPRoute(http.NewServeMux(), httpRoute{method: "GET", path: "/{"}) == nil {
		return fmt.Errorf("REST route validation requires Go 1.22 HTTP pattern semantics")
	}
	mux := http.NewServeMux()
	for _, collection := range ctx.Collections {
		path, err := collectionBasePath(collection, collections)
		if err != nil {
			return err
		}
		if err := validateCollectionHTTPPath(path); err != nil {
			return fmt.Errorf("collection %q path_prefix: %w", collection.Name, err)
		}
		for _, operation := range collection.Operations {
			routes, err := collectionHTTPRoutes(operation, types.VersionBase(ctx.BasePath, collection.OperationLastVersion(operation))+path)
			if err != nil {
				return err
			}
			for _, route := range routes {
				if err := registerHTTPRoute(mux, route); err != nil {
					return fmt.Errorf("collection %q: %w", collection.Name, err)
				}
			}
		}
		for _, entity := range ctx.Entities {
			if entity.Name != collection.Entity {
				continue
			}
			for _, route := range fileHTTPRoutes(ctx, collection, entity, path) {
				if err := registerHTTPRoute(mux, route); err != nil {
					return fmt.Errorf("collection %q: %w", collection.Name, err)
				}
			}
		}
	}
	for _, route := range serviceDiscoveryRoutes(ctx) {
		path := route.path
		if path == "/{$}" {
			path = "/"
		}
		request, err := http.NewRequest(route.method, "https://stego.invalid"+path, nil)
		if err != nil {
			return fmt.Errorf("invalid discovery route")
		}
		if _, matched := mux.Handler(request); matched != "" {
			return fmt.Errorf("collection route %q is hidden by public discovery route %q", matched, route.pattern())
		}
		if err := registerHTTPRoute(mux, route); err != nil {
			return err
		}
	}
	return nil
}
