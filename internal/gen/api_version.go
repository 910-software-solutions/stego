package gen

import (
	"fmt"
	"slices"

	"github.com/910-software-solutions/stego/internal/types"
)

// APIMember is one name that a version of the API shows for a field. Old marks a name that a later version no longer
// shows.
type APIMember struct {
	Name string
	Old  bool
}

// APIMembers gives the names that the major version of the API shows for the field: none for a field whose last
// version is earlier (ST-DECL-INV129), else its name. The version 0 is the current one.
func APIMembers(field types.Field, version int) []APIMember {
	if !field.ShownIn(version) {
		return nil
	}
	return []APIMember{{Name: field.Name}}
}

// EarlierDocument is the name of the OpenAPI document of an earlier major version, beside openapi.json of the current
// one.
func EarlierDocument(version int) string { return fmt.Sprintf("openapi.v%d.json", version) }

// APIView gives the context as one major version of the API shows it: its base path, and only the collections, the
// operations, the fields, the commands and the queries that this version has (ST-DECL-INV129). The version 0 is the
// current one. Of two commands or queries with one route, a version has the one whose last version is the nearest.
func APIView(ctx Context, version int) Context {
	ctx.BasePath = types.VersionBase(ctx.BasePath, version)
	var collections []types.Collection
	for _, c := range ctx.Collections {
		if view, ok := c.View(version); ok {
			collections = append(collections, view)
		}
	}
	ctx.Collections = collections
	entities := make([]types.Entity, len(ctx.Entities))
	for i, e := range ctx.Entities {
		entities[i] = e.View(version)
	}
	ctx.Entities = entities
	ctx.Commands = routesOf(ctx.Commands, version, func(c Command) (string, int) { return c.Route, c.LastVersion })
	ctx.Queries = routesOf(ctx.Queries, version, func(q types.Query) (string, int) { return q.Route, q.LastVersion })
	return ctx
}

// routesOf gives the commands or the queries whose routes the version has. One with no route is in each version.
func routesOf[T any](all []T, version int, of func(T) (route string, last int)) []T {
	nearest := map[string]int{}
	shown := func(last int) bool { return last == 0 || version != 0 && version <= last }
	for _, item := range all {
		route, last := of(item)
		if !shown(last) {
			continue
		}
		if held, ok := nearest[route]; !ok || held == 0 || last != 0 && last < held {
			nearest[route] = last
		}
	}
	return slices.DeleteFunc(slices.Clone(all), func(item T) bool {
		route, last := of(item)
		return !shown(last) || route != "" && nearest[route] != last
	})
}

// EarlierVersionNumbers gives the numbers of the earlier major versions that the service serves, the newest first.
func (c Context) EarlierVersionNumbers() []int {
	var numbers []int
	for _, v := range c.EarlierVersions {
		numbers = append(numbers, v.Version)
	}
	slices.Sort(numbers)
	slices.Reverse(numbers)
	return numbers
}
