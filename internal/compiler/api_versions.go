package compiler

import (
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/910-software-solutions/stego/internal/declaration"
	"github.com/910-software-solutions/stego/internal/types"
)

// apiVersionsData is what the runtime wiring states of the API versions of a service that serves an earlier one: the
// Config of the runtime library (ST-SUP-RP34).
type apiVersionsData struct {
	Prefix   string
	Current  int
	Document bool
	Earlier  []earlierVersionData
	Kept     []string
}

type earlierVersionData struct {
	types.EarlierVersion
	DeprecatedUnix, EndUnix int64
}

// routePattern finds the pattern in the statement of a route of a component wiring.
var routePattern = regexp.MustCompile(`^(?:mux|topMux)\.Handle(?:Func)?\(("(?:[^"\\]|\\.)*")`)

// apiVersions gives the versions of the declaration, and the routes of the components and of the declared commands and
// queries that stand at the base path of an earlier version. It gives nil for a service that serves one version.
func apiVersions(svc *types.ServiceDeclaration, wirings []ComponentWiring) (*apiVersionsData, error) {
	if len(svc.EarlierVersions) == 0 {
		return nil, nil
	}
	prefix, current, ok := types.SplitVersion(svc.BasePath)
	if !ok {
		return nil, fmt.Errorf("the base path %q of a service with earlier versions does not end in its version", svc.BasePath)
	}
	data := &apiVersionsData{Prefix: prefix, Current: current}
	bases := make([]string, 0, len(svc.EarlierVersions))
	for _, earlier := range svc.EarlierVersions {
		deprecated, err := earlier.DeprecatedDay()
		if err != nil {
			return nil, err
		}
		end, err := earlier.End()
		if err != nil {
			return nil, err
		}
		data.Earlier = append(data.Earlier, earlierVersionData{earlier, deprecated.Unix(), end.Unix()})
		bases = append(bases, types.VersionBase(svc.BasePath, earlier.Version))
	}
	keep := func(pattern string) {
		_, target, _ := strings.Cut(pattern, " ")
		if slices.ContainsFunc(bases, func(base string) bool { return target == base || strings.HasPrefix(target, base+"/") }) {
			data.Kept = append(data.Kept, pattern)
		}
	}
	for _, component := range wirings {
		if component.Wiring == nil {
			continue
		}
		for _, route := range append(slices.Clone(component.Wiring.Routes), component.Wiring.DiscoveryRoutes...) {
			found := routePattern.FindStringSubmatch(route)
			if found == nil {
				return nil, fmt.Errorf("the component %s has the route %q, whose pattern is not known", component.Name, route)
			}
			pattern, err := strconv.Unquote(found[1])
			if err != nil {
				return nil, err
			}
			keep(pattern)
			data.Document = data.Document || pattern == "GET "+svc.BasePath+"/openapi"
		}
	}
	for _, c := range svc.Commands {
		keep(declaration.OperationPattern(types.VersionBase(svc.BasePath, c.LastVersion), c.Route))
	}
	for _, q := range svc.Queries {
		if q.Route != "" {
			keep(declaration.OperationPattern(types.VersionBase(svc.BasePath, q.LastVersion), q.Route))
		}
	}
	slices.Sort(data.Kept)
	return data, nil
}
