package compiler

import (
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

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

// APIVersionRule is the rule that a fault names when the head takes a major version of the API away before its last
// day, or moves that day (ST-DECL-INV129).
const APIVersionRule = "ST-DECL-INV129"

// versionFaults holds the major versions of the API that the head serves against those of the base. A version of the
// base goes only as an earlier version whose last day is over, and that day moves only to a later one, as clients count
// on it. gone are the versions that the head no longer serves, with a fault or without one.
func versionFaults(base, head *ServiceAPI, today time.Time) (faults []BaseFault, gone []int) {
	fault := func(format string, args ...any) {
		faults = append(faults, BaseFault{Rule: APIVersionRule, Message: fmt.Sprintf(format, args...)})
	}
	prefix, current, ok := types.SplitVersion(base.basePath)
	headPrefix, headCurrent, headOK := types.SplitVersion(head.basePath)
	if !ok || !headOK || prefix != headPrefix {
		// With no version, or with another address, each operation of the base that is gone is a fault of its own.
		return nil, nil
	}
	serves := map[int]types.EarlierVersion{}
	for _, version := range head.earlier {
		serves[version.Version] = version
	}
	if _, kept := serves[current]; !kept && current != headCurrent {
		gone = append(gone, current)
		fault("the base serves version %d of the API at %s, and the head no longer serves it. An app that uses it stops working. Serve it beside version %d in the same binary: earlier_versions: [{version: %d, deprecated: %s, until: <the last day on which an app can count on it>}]",
			current, base.basePath, headCurrent, current, today.UTC().Format("2006-01-02"))
	}
	before := map[int]bool{}
	for _, version := range base.earlier {
		before[version.Version] = true
		end, err := version.End()
		if err != nil {
			continue
		}
		now, kept := serves[version.Version]
		if kept {
			if later, err := now.End(); err == nil && later.Before(end) {
				fault("the last day of version %d of the API moves from %s to %s. Apps count on the day that the service told them, so it moves only to a later one", version.Version, version.Until, now.Until)
			}
			continue
		}
		if version.Version == headCurrent {
			continue
		}
		gone = append(gone, version.Version)
		if today.Before(end) {
			fault("the head no longer serves version %d of the API, and %s is the last day (UTC) on which an app can count on it. Keep it in earlier_versions until then", version.Version, version.Until)
		}
	}
	for _, version := range head.earlier {
		if end, err := version.End(); err == nil && !before[version.Version] && !today.Before(end) {
			fault("the last day of version %d of the API, %s, is over in the release that first states it. Give the apps time to move: a day after today", version.Version, version.Until)
		}
	}
	return faults, gone
}

// EndedVersions gives a text for each earlier version whose last day is over. The service goes on serving it until
// its author takes it out.
func EndedVersions(service *types.ServiceDeclaration, today time.Time) []string {
	var ended []string
	for _, version := range service.EarlierVersions {
		if end, err := version.End(); err == nil && !today.Before(end) {
			ended = append(ended, fmt.Sprintf("the last day of version %d of the API, %s, is over, and the service still serves it. Look at the metric stego.api.version.requests: when no app calls it, take the version out of earlier_versions, with each thing whose last_version is %d",
				version.Version, version.Until, version.Version))
		}
	}
	return ended
}
