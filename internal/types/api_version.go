package types

import (
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"
)

// EarlierVersion is an earlier major version of the API that the one binary serves beside the current one, which the
// last segment of base_path gives (ST-DECL-INV129): the day from which it is deprecated, and the last day, in UTC, on
// which a client can count on it. APIVersion is the version that its OpenAPI document states, such as 1.4.7
// (ST-SUP-RC20-OC53).
type EarlierVersion struct {
	Version    int    `yaml:"version"`
	APIVersion string `yaml:"api_version,omitempty" json:",omitempty"`
	Deprecated string `yaml:"deprecated"`
	Until      string `yaml:"until"`
}

// apiDay is the form of the days of an earlier version.
const apiDay = "2006-01-02"

// DeprecatedDay is the start of the day from which the version is deprecated, in UTC.
func (v EarlierVersion) DeprecatedDay() (time.Time, error) { return time.Parse(apiDay, v.Deprecated) }

// End is the first moment after the last day of the version, in UTC.
func (v EarlierVersion) End() (time.Time, error) {
	day, err := time.Parse(apiDay, v.Until)
	if err != nil {
		return time.Time{}, err
	}
	return day.AddDate(0, 0, 1), nil
}

// Headers gives the values that tell a client of the end of the version: the day from which it is deprecated in the
// form of RFC 9745, and the moment after its last day as the HTTP date of RFC 8594.
func (v EarlierVersion) Headers() (deprecation, sunset string, err error) {
	from, err := v.DeprecatedDay()
	if err != nil {
		return "", "", err
	}
	end, err := v.End()
	if err != nil {
		return "", "", err
	}
	return fmt.Sprintf("@%d", from.Unix()), end.Format("Mon, 02 Jan 2006 15:04:05 GMT"), nil
}

// VersionedName is one name that only the versions up to LastVersion have: an operation or a patchable field of a
// collection.
type VersionedName struct {
	Name        string `yaml:"name"`
	LastVersion int    `yaml:"last_version"`
}

// SplitVersion splits a base path that ends in v and a number, such as /api/orders/v2, into the path before that
// segment and the number. It gives false for each other path.
func SplitVersion(basePath string) (prefix string, version int, ok bool) {
	at := strings.LastIndex(basePath, "/")
	if at < 0 {
		return "", 0, false
	}
	digits, found := strings.CutPrefix(basePath[at+1:], "v")
	if !found || digits == "" || digits[0] == '0' || strings.Trim(digits, "0123456789") != "" {
		return "", 0, false
	}
	version, err := strconv.Atoi(digits)
	return basePath[:at], version, err == nil
}

// VersionBase gives the base path of a major version of the API whose current base path is basePath. It gives basePath
// for the version 0, which stands for the current one.
func VersionBase(basePath string, version int) string {
	prefix, current, ok := SplitVersion(basePath)
	if !ok || version == 0 || version == current {
		return basePath
	}
	return fmt.Sprintf("%s/v%d", prefix, version)
}

// EarlierLast joins the last version of a thing with that of what holds it: the earlier one, where 0 is none.
func EarlierLast(own, holder int) int {
	if own == 0 || holder != 0 && holder < own {
		return holder
	}
	return own
}

// OperationLastVersion gives the last major version that serves the operation of the collection, or 0 when the current
// one serves it.
func (c Collection) OperationLastVersion(op Operation) int {
	own := 0
	for _, old := range c.OldOperations {
		if Operation(old.Name) == op {
			own = old.LastVersion
		}
	}
	return EarlierLast(own, c.LastVersion)
}

// PatchLastVersion gives the last major version whose patch takes the field, or 0 when the current one does.
func (c Collection) PatchLastVersion(field Field) int {
	own := 0
	for _, old := range c.OldPatchable {
		if old.Name == field.Name {
			own = old.LastVersion
		}
	}
	return EarlierLast(own, field.LastVersion)
}

// joinOld puts the operations and the patchable fields that only earlier versions have behind those of the current
// version, because the one binary serves all of them.
func (c *Collection) joinOld() {
	for _, old := range c.OldOperations {
		c.Operations = append(c.Operations, Operation(old.Name))
	}
	for _, old := range c.OldPatchable {
		c.Patchable = append(c.Patchable, old.Name)
	}
}

// withoutOld is the collection as its author writes it: joinOld backwards.
func (c Collection) withoutOld() Collection {
	c.Operations = c.Operations[:len(c.Operations)-min(len(c.OldOperations), len(c.Operations))]
	c.Patchable = c.Patchable[:len(c.Patchable)-min(len(c.OldPatchable), len(c.Patchable))]
	return c
}

// View gives the collection as the major version shows it, or false when that version does not have it. The version 0
// is the current one.
func (c Collection) View(version int) (Collection, bool) {
	shown := func(last int) bool { return last == 0 || version != 0 && version <= last }
	if !shown(c.LastVersion) {
		return c, false
	}
	c.Operations = slices.DeleteFunc(slices.Clone(c.Operations), func(op Operation) bool { return !shown(c.OperationLastVersion(op)) })
	hidden := map[string]bool{}
	for _, old := range c.OldPatchable {
		hidden[old.Name] = !shown(old.LastVersion)
	}
	c.Patchable = slices.DeleteFunc(slices.Clone(c.Patchable), func(name string) bool { return hidden[name] })
	return c, true
}

// ShownIn tells whether the major version shows the field. The version 0 is the current one.
func (f Field) ShownIn(version int) bool {
	return f.LastVersion == 0 || version != 0 && version <= f.LastVersion
}

// HiddenFields gives the fields of the entity that the current version of the API does not show.
func (e Entity) HiddenFields() []Field {
	return slices.DeleteFunc(slices.Clone(e.Fields), func(f Field) bool { return f.LastVersion == 0 })
}

// View gives the entity with only the fields that the major version shows. The version 0 is the current one.
func (e Entity) View(version int) Entity {
	e.Fields = slices.DeleteFunc(slices.Clone(e.Fields), func(f Field) bool { return !f.ShownIn(version) })
	return e
}
