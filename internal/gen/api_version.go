package gen

import (
	"fmt"
	"slices"

	"github.com/910-software-solutions/stego/internal/types"
)

// MajorVersion gives the major version of an API: the number of the last segment of its base path, v and a number, or
// 1 when the base path has no such segment, and whether it has one.
func MajorVersion(basePath string) (int, bool) {
	if _, version, ok := types.SplitVersion(basePath); ok {
		return version, true
	}
	return 1, false
}

// EarliestVersion gives the earliest major version of the API that the service serves: the one of its base path with
// no earlier version.
func EarliestVersion(basePath string, earlier []types.EarlierVersion) int {
	version, _ := MajorVersion(basePath)
	for _, v := range earlier {
		version = min(version, v.Version)
	}
	return version
}

// APIMember is one name of a field in a major version of the API. Old marks a deprecated name.
type APIMember struct {
	Name string
	Old  bool
}

// EntityMembers gives the names that a major version of the API shows for an entity, its present name first, as
// APIMembers does for a field. A name of an entity is the kind of its rows and a part of the address of its collections.
func EntityMembers(entity types.Entity, version int) []APIMember {
	return members(entity.WrittenName(), entity.OldNames, version)
}

// APIMembers gives the names that a major version of the API shows for a field: none for a field whose last version is
// earlier (ST-DECL-INV129), else its present name first, the name that the author wrote, and each old name whose last
// version is not earlier (ST-SUP-RC20-OC73). Field.Name is the permanent ID, which the API shows only as one of these.
// With the earliest version that a service serves it gives each name that any of its versions shows.
func APIMembers(field types.Field, version int) []APIMember {
	if !field.ShownIn(version) {
		return nil
	}
	return members(field.WrittenName(), field.OldNames, version)
}

func members(name string, oldNames []types.OldName, version int) []APIMember {
	out := []APIMember{{Name: name}}
	for _, old := range oldNames {
		if old.LastVersion >= version {
			out = append(out, APIMember{Name: old.Name, Old: true})
		}
	}
	return out
}

// RenamedInAPI tells whether a version of the API shows a field under another name than its ID, or under two names.
func RenamedInAPI(field types.Field, version int) bool {
	members := APIMembers(field, version)
	return len(members) > 1 || len(members) == 1 && members[0].Name != field.Name
}

// MemberLastVersions gives the last version of the API that shows each name of the field which the current version,
// current, does not show. last is the last version of the field in the place that asks, or 0.
func MemberLastVersions(field types.Field, last, earliest, current int) map[string]int {
	names := map[string]int{}
	for _, member := range APIMembers(field, earliest) {
		if last != 0 {
			names[member.Name] = last
		}
	}
	for _, old := range field.OldNames {
		if _, shown := names[old.Name]; old.LastVersion >= earliest && old.LastVersion < current && (!shown || old.LastVersion < last) {
			names[old.Name] = old.LastVersion
		}
	}
	return names
}

// EarlierDocument is the name of the OpenAPI document of an earlier major version, beside openapi.json of the current
// one.
func EarlierDocument(version int) string { return fmt.Sprintf("openapi.v%d.json", version) }

// DocumentVersion gives the version that the OpenAPI document of the context states (ST-SUP-RC20-OC53): the one that
// the declaration states, or the first of the major version of the base path, such as 2.0.0.
func (c Context) DocumentVersion() string {
	if c.APIVersion != "" {
		return c.APIVersion
	}
	major, _ := MajorVersion(c.BasePath)
	return fmt.Sprintf("%d.0.0", major)
}

// APIView gives the context as one major version of the API shows it: its base path, and only the collections, the
// operations, the fields, the commands and the queries that this version has (ST-DECL-INV129). The version 0 is the
// current one. Of two commands or queries with one route, a version has the one whose last version is the nearest.
func APIView(ctx Context, version int) Context {
	if base := types.VersionBase(ctx.BasePath, version); base != ctx.BasePath {
		ctx.BasePath, ctx.APIVersion = base, ""
		for _, earlier := range ctx.EarlierVersions {
			if earlier.Version == version {
				ctx.APIVersion = earlier.APIVersion
			}
		}
	}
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
