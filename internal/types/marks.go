package types

import (
	"slices"
	"strconv"
	"strings"
	"time"
)

// Trash lets the rows of an entity go to the trash and come back (ST-DECL-EN02, ST-DECL-INV128): a row in the trash
// is not there for anybody, and its unique values are free.
type Trash struct {
	// KeepFor is the time after which a row in the trash is deleted for good, in whole days, such as 30d, or empty for
	// a row that stays until a person or a command deletes it.
	KeepFor string `yaml:"keep_for,omitempty" json:"KeepFor,omitempty"`
}

// The limits of Trash.KeepFor in days (ST-DECL-INV128).
const (
	MinKeepDays = 1
	MaxKeepDays = 365
)

// Keep gives the time of KeepFor, zero when it is omitted, and false for a text that is not a whole number of days in
// the limits.
func (t *Trash) Keep() (time.Duration, bool) {
	if t == nil || t.KeepFor == "" {
		return 0, true
	}
	text, days := strings.CutSuffix(t.KeepFor, "d")
	n, err := strconv.Atoi(text)
	if !days || err != nil || strconv.Itoa(n) != text || n < MinKeepDays || n > MaxKeepDays {
		return 0, false
	}
	return time.Duration(n) * 24 * time.Hour, true
}

// The columns that STEGO adds to the table of an entity whose rows can be marked: the time of each mark, or NULL for a
// row without it, and the subject ID of who set it. TrashedUnderColumn is only in a table with TrashReachesBelow: the
// ID of the row in the trash above the row.
const (
	TrashedAtColumn    = "trashed_at"
	TrashedByColumn    = "trashed_by"
	TrashedUnderColumn = "trashed_under"
	ArchivedAtColumn   = "archived_at"
	ArchivedByColumn   = "archived_by"
)

// MarkOperations are the operations of a collection that only an entity with trash or archive has (ST-DECL-INV128).
var MarkOperations = []Operation{OpTrash, OpRestore, OpListTrash, OpArchive, OpUnarchive, OpListArchive}

// OfTrash and OfArchive tell whether the operation is one of the trash or one of the archive.
func (o Operation) OfTrash() bool { return o == OpTrash || o == OpRestore || o == OpListTrash }

// OfArchive is as OfTrash, for the archive.
func (o Operation) OfArchive() bool { return o == OpArchive || o == OpUnarchive || o == OpListArchive }

// OfMarks tells whether the operation is one of MarkOperations.
func (o Operation) OfMarks() bool { return o.OfTrash() || o.OfArchive() }

// ChangesMark tells whether the operation sets or clears a mark: each one is a POST on a row, which names the version
// of the row.
func (o Operation) ChangesMark() bool { return o.OfMarks() && o != OpListTrash && o != OpListArchive }

// Marked tells whether the rows of the entity can go to the trash or the archive.
func (e Entity) Marked() bool { return e.Trash != nil || e.Archive }

// HasMark tells whether the entity declares the mark, OpTrash or OpArchive.
func (e Entity) HasMark(mark Operation) bool {
	return mark == OpTrash && e.Trash != nil || mark == OpArchive && e.Archive
}

// MarkColumns gives the columns that the marks of the entity add to its table, in their order, without
// TrashedUnderColumn.
func (e Entity) MarkColumns() []string {
	var out []string
	if e.Trash != nil {
		out = append(out, TrashedAtColumn, TrashedByColumn)
	}
	if e.Archive {
		out = append(out, ArchivedAtColumn, ArchivedByColumn)
	}
	return out
}

// TrashReachesBelow tells whether the trash of a row of a tree also writes its ID in each row below it (ST-SUP-RP10-LC74):
// the entity has a unique rule or a sum rule that is wider than one parent, so a value of a row below a row in the
// trash could be taken by a row that is not below it. The reason names the rule. A rule that holds the parent of the
// tree needs no such write, because no row goes below a row in the trash. The upsert key of a collection over the
// entity is a rule too: it has a unique index, and an upsert finds the row that it writes by it.
func (e Entity) TrashReachesBelow(invariants []DeclaredInvariant, collections ...Collection) (string, bool) {
	if e.Trash == nil || e.Tree == nil {
		return "", false
	}
	return e.ruleWiderThan(e.Tree.Parent, "", invariants, collections)
}

// TrashHeldBelow gives each rule of the child entity e, an entity with no resource type, that holds a value of its rows also
// while the row that the reference in names is in the trash (ST-DECL-INV128): a unique rule or a sum rule that is wider than
// the rows of that one row, which to is the entity of.
func (e Entity) TrashHeldBelow(in, to string, invariants []DeclaredInvariant, collections ...Collection) (string, bool) {
	return e.ruleWiderThan(in, to, invariants, collections)
}

// ruleWiderThan gives the first unique or sum rule of e that is not within the rows of one row that the reference parent
// names, which is of the entity to, or empty for the parent of a tree.
func (e Entity) ruleWiderThan(parent, to string, invariants []DeclaredInvariant, collections []Collection) (string, bool) {
	for _, f := range e.Fields {
		if f.Unique && f.Name != parent {
			return "the unique field " + f.Name, true
		}
		if len(f.UniqueComposite) > 0 && f.Name != parent && !slices.Contains(f.UniqueComposite, parent) {
			return "the unique fields " + strings.Join(uniqueKeyOf(f), ", "), true
		}
	}
	for _, i := range invariants {
		on, _, _ := strings.Cut(i.On, ".")
		of, _, _ := strings.Cut(i.Parent, ".")
		// A sum_limit is on a field, and its parent is always another entity, so each one of a tree is wider than one parent.
		// The key of a unique invariant holds only required fields, and the parent of a tree is optional, so the same holds
		// for each of these.
		if on == e.Name && (to == "" || of != to && !slices.Contains(i.By, parent)) {
			return "the invariant " + i.Name, true
		}
	}
	for _, c := range collections {
		if c.Entity == e.Name && len(c.UpsertKey) > 0 && !slices.Contains(c.UpsertLookup(), parent) {
			return "the upsert key of the collection " + c.Name, true
		}
	}
	return "", false
}

// uniqueKeyOf gives the fields of the composite unique key of a field, each once.
func uniqueKeyOf(f Field) []string {
	if slices.Contains(f.UniqueComposite, f.Name) {
		return f.UniqueComposite
	}
	return append([]string{f.Name}, f.UniqueComposite...)
}

// LeavesWithTrash tells whether the rows of e go with the row of the entity of that they name when that one leaves the
// trash for good (ST-SUP-RP10-LC76). With follows: true on the reference they do, as with a delete of a live row
// (ST-DECL-INV130): the author chose it. With no follows, they do when e is a child entity, with no resource type, that a
// collection, a command or a worker writes, so the runtime has its declaration, and of is its one parent (OneParent). The
// rows of any other entity hold the row that they name. When the rows of of are removed in steps (RemovedInSteps), no row
// of any entity may name a row of such an e: a row that is not below the same one could, and would stop the removal
// halfway, for ever.
func (sd *ServiceDeclaration) LeavesWithTrash(e, of Entity) bool {
	if FollowsRow(e) {
		return e.DroppedBy == "" && slices.ContainsFunc(e.Fields, func(f Field) bool {
			return f.Type == FieldTypeRef && f.To == of.Name && e.References[f.Name].Follows
		})
	}
	written := slices.ContainsFunc(sd.Collections, func(c Collection) bool { return c.Entity == e.Name }) ||
		slices.ContainsFunc(sd.Commands, func(c Command) bool { return slices.Contains(c.Writes, e.Name) }) ||
		slices.ContainsFunc(sd.Workers, func(w Worker) bool { return slices.Contains(w.Writes, e.Name) })
	return e.OneParent(sd.Entities) && e.DroppedBy == "" && written && (!RemovedInSteps(sd.Entities, of) || !slices.ContainsFunc(sd.AllEntities(), func(other Entity) bool {
		return slices.ContainsFunc(other.Fields, func(f Field) bool { return f.Type == FieldTypeRef && f.To == e.Name })
	}))
}

// OneParent tells whether e is a child entity, with no resource type, whose rows are in one row alone: it has one reference
// to an entity with a resource type. With two, also to the same entity, a row is a part of both, such as a line of an order
// that names an item of a catalog, so it never goes with one of them (ST-SUP-RP10-LC76). A reference to an entity that is
// not in entities, such as a dropped one, counts.
func (e Entity) OneParent(entities []Entity) bool {
	parents := 0
	for _, f := range e.Fields {
		if f.Type == FieldTypeRef && !slices.ContainsFunc(entities, func(to Entity) bool { return to.Name == f.To && to.ResourceType == "" }) {
			parents++
		}
	}
	return e.ResourceType == "" && parents == 1
}

// UnderTrash tells whether a row of the entity can be away with a row in the trash that it follows, directly or through
// others (Reference.Follows).
func UnderTrash(entities []Entity, e Entity) bool {
	return underTrash(entities, e, map[string]bool{})
}

func underTrash(entities []Entity, e Entity, seen map[string]bool) bool {
	seen[e.Name] = true
	return slices.ContainsFunc(e.Fields, func(f Field) bool {
		if f.Type != FieldTypeRef || !e.References[f.Name].Follows || seen[f.To] {
			return false
		}
		i := slices.IndexFunc(entities, func(to Entity) bool { return to.Name == f.To })
		return i >= 0 && (entities[i].Trash != nil || underTrash(entities, entities[i], seen))
	})
}
