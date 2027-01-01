package gen

import (
	"regexp"
	"strconv"

	"github.com/910-software-solutions/stego/internal/types"
)

var majorVersion = regexp.MustCompile(`/v([1-9][0-9]{0,3})$`)

// MajorVersion gives the major version of an API: the number of the last segment of its base path, v and a number, or
// 1 when the base path has no such segment, and whether it has one.
func MajorVersion(basePath string) (int, bool) {
	match := majorVersion.FindStringSubmatch(basePath)
	if match == nil {
		return 1, false
	}
	n, _ := strconv.Atoi(match[1])
	return n, true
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

// APIMembers gives the names that a major version of the API shows for a field, its present name first: the name that
// the author wrote, and each old name whose last version is not earlier (ST-SUP-RC20-OC73). Field.Name is the
// permanent ID, which the API shows only as one of these.
func APIMembers(field types.Field, version int) []APIMember {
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
	return len(members) > 1 || members[0].Name != field.Name
}
