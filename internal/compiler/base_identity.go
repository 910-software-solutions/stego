package compiler

import (
	"cmp"
	"fmt"
	"slices"
	"strconv"
	"strings"

	"github.com/910-software-solutions/stego/internal/declaration"
	"github.com/910-software-solutions/stego/internal/gen"
	"github.com/910-software-solutions/stego/internal/types"
)

// BaseIdentityRule is the rule that a fault of the IDs of the head against the IDs of the base names.
const BaseIdentityRule = "ST-GEN-INV44"

// identities compares the service, the entities, the fields and the actions of a base and a head by their IDs (ST-GEN-INV44). An ID never
// changes, so an ID of the base that the head does not have is a thing that is gone, and STEGO never guesses that a
// new thing is the old one under a new name: only the author can tell, with id.
type identities struct {
	base, head *types.ServiceDeclaration
	// explained holds, by entity and field, each thing whose shape fault a fault of the IDs takes the place of.
	explained map[[2]string]bool
}

// identified is one entity or one field of a declaration: its ID and the name that the author wrote.
type identified struct{ id, name string }

// kindOf names what a scope holds: entities for the empty scope, else the fields of the entity that the scope is.
func kindOf(entity string) string {
	if entity == "" {
		return "entity"
	}
	return "field"
}

// liveThings gives the live things of one scope of a declaration: its entities, or the fields of the entity with an ID.
func liveThings(service *types.ServiceDeclaration, entity string) []identified {
	var out []identified
	if entity == "" {
		for _, e := range service.Entities {
			out = append(out, identified{e.Name, e.WrittenName()})
		}
		return out
	}
	e, _ := findStoredEntity(service, entity)
	for _, f := range e.Fields {
		out = append(out, identified{f.Name, f.WrittenName()})
	}
	return out
}

// usedUp tells what took each ID of the scope that no new thing may have: a dropped entity or field, whose rows and
// backups still hold its values, and a column that a retype or a seal of another
// field has or had.
func (d identities) usedUp(entity string) map[string]string {
	used := map[string]string{}
	take := func(id, by string) {
		if _, taken := used[id]; !taken && id != "" {
			used[id] = by
		}
	}
	for _, service := range []*types.ServiceDeclaration{d.base, d.head} {
		if entity == "" {
			for _, e := range service.DroppedEntities {
				take(e.Name, "the drop "+e.DroppedBy+" removes the entity "+e.Name)
			}
		}
		for _, change := range service.SchemaChanges {
			switch {
			case entity == "":
				if change.Kind == "drop" && change.Field == "" {
					take(change.Entity, "the drop "+change.ID+" removes the entity "+change.Entity)
				}
			case change.Entity != entity:
			case change.Kind == "drop":
				take(change.Field, "the drop "+change.ID+" removes the field "+change.Field)
			case change.Kind == "retype":
				by := "the retype " + change.ID + " gives the field " + change.Field + " that column"
				take(gen.RetypeColumn(change.Field, types.FieldType(change.From)), by)
				for _, f := range entityFields(service, entity) {
					if f.Name == change.Field {
						take(gen.RetypeColumn(change.Field, f.Type), by)
					}
				}
			case change.Kind == "seal":
				take(gen.SealColumn(change.Field), "the seal "+change.ID+" gives the field "+change.Field+" that column")
			}
		}
	}
	return used
}

func entityFields(service *types.ServiceDeclaration, entity string) []types.Field {
	e, _ := findStoredEntity(service, entity)
	return e.Fields
}

// faults gives the faults of the IDs of the head against the base (ST-GEN-INV44), scope by scope: a name of the base
// that stands for another ID, an ID that is not the name and that the base does not have, and a new thing with an ID
// that another thing used up. The shape faults of a thing named here say nothing more, so explained takes them out.
func (d identities) faults() []BaseFault {
	faults := append(d.serviceFaults(), d.scopeFaults("")...)
	for _, e := range d.head.Entities {
		if !d.explained[[2]string{e.Name, ""}] {
			faults = append(faults, d.scopeFaults(e.Name)...)
		}
	}
	return append(faults, d.partFaults()...)
}

// partFaults holds the parts of the head (types.Part) to the IDs of the base (ST-GEN-INV44). They have no schema
// history, so no ID of theirs is used up. It refuses a name of the base with another ID, an ID of the base on a thing
// of another kind, an ID that is not the name and that the base does not have, and an ID of the base with no line in
// the head when a new part can be the same one under a new name. A worker and a destination go only after what sends
// there: with a sender in the base, a message would wait with no worker (docs/workers.md). An account and a transfer
// code never go: the rows of a ledger name them, and no row of a ledger is ever deleted.
func (d identities) partFaults() []BaseFault {
	before, now := d.base.Parts(), d.head.Parts()
	at := func(in []types.Part, part types.Part) int {
		return slices.IndexFunc(in, func(p types.Part) bool { return p.ID == part.ID && p.Scope() == part.Scope() })
	}
	alike := func(a, b types.Part) bool { return a.Kind == b.Kind && a.In == b.In && a.Like == b.Like }
	// missing gives the parts of from that can be the part, and that others do not have.
	missing := func(part types.Part, from, others []types.Part) []types.Part {
		var out []types.Part
		for _, p := range from {
			if alike(p, part) && at(others, p) < 0 {
				out = append(out, p)
			}
		}
		return out
	}
	var faults []BaseFault
	refuse := func(format string, args ...any) {
		faults = append(faults, BaseFault{Rule: BaseIdentityRule, Message: fmt.Sprintf(format, args...)})
	}
	// told holds each part of the base that a fault here gives a line for, so that the fault of a missing one does not
	// say it again.
	told := map[int]bool{}
	tell := func(part types.Part) {
		if i := at(before, part); i >= 0 {
			told[i] = true
		}
	}
	for _, a := range now {
		named := slices.IndexFunc(before, func(b types.Part) bool { return b.Kind == a.Kind && b.In == a.In && b.Name == a.Name })
		if named >= 0 && before[named].ID != a.ID {
			was := before[named]
			told[named] = true
			tell(a)
			refuse("the base has the name %s for the %s with the id %s, and the head gives that name to the id %s; a name that stays keeps its id, because %s. Write %s; or, when this is a new %s, give it a name that the base does not have", a.Name, a.Kind, was.ID, a.ID, partHolds(a.Kind), d.idLine(was, a.Name), a.Kind)
			continue
		}
		if held := at(before, a); held >= 0 {
			// A queue may get another sender or another consumer: a subscription, a worker or a component.
			if b := before[held]; b.Kind != a.Kind && b.Scope() != destinationScope {
				told[held] = true
				refuse("the %s %s has the id %s, which the base has for the %s %s; an id stays with its thing, because the audit and the permissions name both by it. Give the %s another name", a.Kind, a.Name, a.ID, b.Kind, b.Name, a.Kind)
			}
			continue
		}
		if a.ID != a.Name {
			lines := "the base has no id of that kind that the head left out"
			if gone := missing(a, before, now); len(gone) > 0 {
				var ids []string
				for _, b := range gone {
					ids = append(ids, b.ID)
					tell(b)
				}
				lines = "the ids of the base with no line in the head are " + strings.Join(ids, ", ")
			}
			refuse("the %s %s states the id %s, and the base has no such %s; %s. When %s is one of these under a new name, write that id on its line; when it is new, take the id away", a.Kind, a.Name, a.ID, a.Kind, lines, a.Name)
		}
	}
	// refused holds the destinations that the fault of a worker names already.
	refused := map[string]bool{}
	for i, b := range before {
		if at(now, b) >= 0 || told[i] || b.Kind != types.PartWorker && b.Scope() == destinationScope && refused[b.ID] {
			continue
		}
		thing := b.ID
		if b.Name != b.ID {
			thing += " (" + b.Name + " in the base)"
		}
		if b.Where != "" {
			thing += " of " + b.Where
		}
		var destination string
		switch b.Kind {
		case types.PartWorker:
			if w := slices.IndexFunc(d.base.Workers, func(w types.Worker) bool { return w.Name == b.ID }); w >= 0 {
				destination = declaration.ConsumedDestination(d.base.Workers[w])
			}
		case types.PartSubscription, types.PartDestination:
			destination = b.ID
		}
		var sending []string
		if destination != "" {
			sending = sendersTo(d.base, destination)
		}
		ledger := b.Kind == types.PartAccount || b.Kind == types.PartTransferCode
		fresh := missing(b, now, before)
		if len(fresh) == 0 && len(sending) == 0 && !ledger {
			continue
		}
		text := fmt.Sprintf("the head has no %s with the id %s. If you gave the %s a new name, write %s", b.Kind, thing, b.Kind, d.idLine(b, "its new name"))
		switch len(fresh) {
		case 0:
			text += fmt.Sprintf(" (the head has no new %s now)", b.Kind)
		case 1:
			text += fmt.Sprintf(" (the one new %s is %s)", b.Kind, fresh[0].Name)
		default:
			var names []string
			for _, p := range fresh {
				names = append(names, p.Name)
			}
			text += fmt.Sprintf(" (the new ones are %s; STEGO does not guess which)", strings.Join(names, ", "))
		}
		text += ", and nothing is lost: " + partHolds(b.Kind)
		switch {
		case ledger:
			refuse("%s. It cannot go: its rows and its balances stay, because no row of a ledger is ever deleted. Keep its line, give it a new name if you want one, and stop using it", text)
		case len(sending) > 0:
			refused[destination] = true
			own := ""
			if b.Kind == types.PartWorker {
				own = " to its destination " + destination
			}
			refuse("%s. To remove it, first take out what sends%s, in a release of its own: in the base, %s", text, cmp.Or(own, " to it"), strings.Join(sending, ", "))
		default:
			refuse("%s. To remove it, take it out in a release of its own, with no new %s", text, b.Kind)
		}
	}
	return faults
}

// destinationScope is the scope of the ID of a destination and of a subscription.
var destinationScope = types.Part{Kind: types.PartDestination}.Scope()

// idLine gives the line that keeps the ID of a part of the base, and where it goes: on the line of the part, which has
// the name name in the head.
func (d identities) idLine(part types.Part, name string) string {
	if part.Kind == types.PartDestination && slices.ContainsFunc(d.base.Workers, func(w types.Worker) bool { return declaration.ConsumedDestination(w) == part.ID }) {
		return "destination_id: " + part.ID + " on the worker that consumes " + strings.Replace(name, "its new name", "it", 1)
	}
	return "id: " + part.ID + " on the line of " + name
}

// partHolds tells what goes by the ID of a part of a kind, for a fault that asks to keep it.
func partHolds(kind string) string {
	switch kind {
	case types.PartWorker:
		return "its waiting messages, its lease, its audit and its relation worker_<id> in SpiceDB go by the id"
	case types.PartController:
		return "its leases go by the id"
	case types.PartCollection:
		return "its waiting slot messages, its operations in the API and its code go by the id"
	case types.PartSubscription:
		return "its consumer group and its waiting messages go by the id"
	case types.PartDestination:
		return "its waiting messages and the permission to resolve them go by the id"
	case types.PartEffect:
		return "its waiting messages and the key that a partner knows a repeated one by go by the id"
	case types.PartInvariant:
		return "its index or its trigger in the database goes by the id"
	case types.PartAccount, types.PartTransferCode:
		return "the rows of the ledger go by the id"
	default:
		return "its audit, its keys of repeated requests and its name in the API go by the id"
	}
}

func (d identities) scopeFaults(entity string) []BaseFault {
	kind, before, now := kindOf(entity), liveThings(d.base, entity), liveThings(d.head, entity)
	used := d.usedUp(entity)
	hasID := func(things []identified, id string) bool {
		return slices.ContainsFunc(things, func(t identified) bool { return t.id == id })
	}
	where, line := "", "the entity"
	if entity != "" {
		where, line = " of "+entity, "the field"
	}
	var gone []identified
	for _, t := range before {
		if !hasID(now, t.id) && used[t.id] == "" {
			gone = append(gone, t)
		}
	}
	explain := func(id string) {
		if entity == "" {
			d.explained[[2]string{id, ""}] = true
		} else {
			d.explained[[2]string{entity, id}] = true
		}
	}
	var faults []BaseFault
	refuse := func(t identified, format string, args ...any) {
		fault := BaseFault{Rule: BaseIdentityRule, Entity: t.id, Message: fmt.Sprintf(format, args...)}
		if entity != "" {
			fault.Entity, fault.Field = entity, t.id
		}
		faults = append(faults, fault)
		explain(t.id)
	}
	for _, t := range now {
		at := slices.IndexFunc(before, func(b identified) bool { return b.name == t.name })
		if at >= 0 && before[at].id != t.id && used[before[at].id] == "" {
			was := before[at].id
			refuse(t, "the base has the name %s for the %s with the id %s%s, and the head gives that name to the id %s; a name that stays keeps its id, because the id says whose stored values these are. Write id: %s on the line of %s; or, when this is a new %s, give it a name that the base does not have", t.name, kind, was, where, t.id, was, t.name, kind)
			explain(was)
			continue
		}
		if hasID(before, t.id) {
			continue
		}
		if by := used[t.id]; by != "" {
			free := freeID(kind, t.id, func(id string) bool {
				return used[id] != "" || hasID(before, id) || hasID(now, id) ||
					slices.ContainsFunc(now, func(n identified) bool { return n.name == id })
			})
			refuse(t, "the new %s %s%s has the id %s, which is used up: %s. A database, a backup or an event can still hold values under that id, so a new thing takes another one: write id: %s on the line of %s", kind, t.name, where, t.id, by, free, t.name)
			continue
		}
		if t.id != t.name && used[t.name] == "" {
			missing := "the base has no id that the head left out"
			if len(gone) > 0 {
				missing = "the ids of the base with no line in the head are " + joinIDs(gone)
				for _, g := range gone {
					explain(g.id)
				}
			}
			refuse(t, "%s %s%s states the id %s, and the base has no such %s; %s. When %s is one of these under a new name, write that id on its line; when it is new, take the id away", line, t.name, where, t.id, kind, missing, t.name)
		}
	}
	return faults
}

// joinIDs lists the IDs of things of the base, each with its name there when that is another.
func joinIDs(things []identified) string {
	var out []string
	for _, t := range things {
		text := t.id
		if t.name != t.id {
			text += " (" + t.name + " in the base)"
		}
		out = append(out, text)
	}
	return strings.Join(out, ", ")
}

// freeID gives the first ID that nothing has or had: the used-up one with the number 2 or a later one at its end, as
// email_2 or Customer2.
func freeID(kind, id string, taken func(string) bool) string {
	separator := "_"
	if kind == "entity" {
		separator = ""
	}
	for n := 2; ; n++ {
		number := separator + strconv.Itoa(n)
		next := id[:min(len(id), 63-len(number))] + number
		if !taken(next) {
			return next
		}
	}
}

// keepID tells the author of a head that lacks an ID of the base how to keep the thing and its values, before the
// fault names a drop: write the ID on the line of its new name. It names the new things of the head that it can be,
// and chooses none, because a wrong pair puts the values of one thing under the name of another.
func (d identities) keepID(entity, id string) string {
	kind := kindOf(entity)
	before, now := liveThings(d.base, entity), liveThings(d.head, entity)
	text := fmt.Sprintf("If you gave the %s a new name, write id: %s on the line of its new name, and STEGO keeps the stored values", kind, id)
	var fresh []string
	for _, t := range now {
		if !slices.ContainsFunc(before, func(b identified) bool { return b.id == t.id }) {
			fresh = append(fresh, t.name)
		}
	}
	switch place := "the head"; {
	case len(fresh) == 0:
		if entity != "" {
			place = entity
		}
		return text + fmt.Sprintf(" (%s has no new %s now)", place, kind)
	case len(fresh) == 1:
		return text + fmt.Sprintf(" (the one new %s is %s)", kind, fresh[0])
	default:
		return text + fmt.Sprintf(" (the new ones are %s; STEGO does not guess which)", strings.Join(fresh, ", "))
	}
}

// named gives an ID of the base with the name that the base has for it, when that is another.
func (d identities) named(entity, id string) string {
	for _, t := range liveThings(d.base, entity) {
		if t.id == id && t.name != id {
			return id + " (" + t.name + " in the base)"
		}
	}
	return id
}

// serviceFaults refuses a head whose service has another ID than the base (ST-GEN-INV44): a new name with no id, an id
// that is not the one of the base, or an id that the head lost.
func (d identities) serviceFaults() []BaseFault {
	id, now := d.base.Name, d.head.Name
	if id == now {
		return nil
	}
	const holds = "the permissions on the service in SpiceDB, the database roles, the change events, the Kafka groups and the Kubernetes objects go by the id, so administrators would lose their access and consumers would miss events"
	line := fmt.Sprintf("write id: %s below its name", id)
	if d.head.WrittenName() == id {
		line = "take the line id: " + now + " away"
	}
	what := fmt.Sprintf("the service %s has no id, and the base has it with the id %s", d.head.WrittenName(), id)
	if d.head.Label != "" {
		what = fmt.Sprintf("the service %s states the id %s, and the base has it with the id %s", d.head.Label, now, id)
	}
	return []BaseFault{{Rule: BaseIdentityRule, Message: fmt.Sprintf("%s; %s. If you gave the service a new name, %s, and all of this stays. If %s is a new service, give it a folder and a record of its own", what, holds, line, d.head.WrittenName())}}
}

// changeFaults refuses a new drop that goes by a name (ST-GEN-INV44): one of a field that the base does not have and
// that is the name of a field which stays.
func (d identities) changeFaults() []BaseFault {
	var faults []BaseFault
	for _, change := range d.head.SchemaChanges {
		if slices.ContainsFunc(d.base.SchemaChanges, func(c types.SchemaChange) bool { return c.ID == change.ID }) {
			continue
		}
		if change.Kind != "drop" || change.Field == "" || slices.ContainsFunc(liveThings(d.base, change.Entity), func(t identified) bool { return t.id == change.Field }) {
			continue
		}
		for _, t := range liveThings(d.head, change.Entity) {
			if t.name == change.Field && t.id != t.name {
				faults = append(faults, BaseFault{Rule: BaseIdentityRule, Entity: change.Entity, Field: t.id, Message: fmt.Sprintf(
					"the drop %s names %s, which is the name of the field with the id %s and no id of the base; a schema change names a field by its id. To drop that field, write field: %s and remove the field from the entity", change.ID, change.Field, t.id, t.id)})
				d.explained[[2]string{change.Entity, change.Field}] = true
			}
		}
	}
	return faults
}
