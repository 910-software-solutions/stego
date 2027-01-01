package scim

import (
	"encoding/json"
	"maps"
	"slices"
	"strings"
)

// MaxOperations is the most operations of one PATCH.
const MaxOperations = 1_000

const (
	opAdd     = "add"
	opReplace = "replace"
	opRemove  = "remove"
)

// operation is one operation of a PATCH on one target.
type operation struct {
	op     string
	target path
	value  json.RawMessage
}

// parsePatch reads the operations of a PATCH in order. An operation with no path becomes one for each attribute of its
// value, whose keys may be paths themselves.
func parsePatch(body []byte) ([]operation, error) {
	o, err := decodeObject(body)
	if err != nil {
		return nil, err
	}
	if !hasSchema(o, PatchSchema) {
		return nil, refuse(InvalidSyntax, "the schemas of the body do not name the schema of a change")
	}
	var items []json.RawMessage
	if raw := o["operations"]; null(raw) || json.Unmarshal(raw, &items) != nil || len(items) == 0 {
		return nil, refuse(InvalidSyntax, "the change has no operations")
	}
	if len(items) > MaxOperations {
		return nil, refuse(TooMany, "the change has too many operations")
	}
	var operations []operation
	for _, item := range items {
		one, err := decodeObject(item)
		if err != nil {
			return nil, err
		}
		op, err := textOf(one["op"], "op", maxText)
		if err != nil {
			return nil, err
		}
		op = strings.ToLower(op)
		if op != opAdd && op != opReplace && op != opRemove {
			return nil, refuse(InvalidSyntax, "an operation is not add, replace or remove")
		}
		target, err := textOf(one["path"], "path", maxFilterBytes)
		if err != nil {
			return nil, err
		}
		value, given := one["value"]
		if op != opRemove && !given {
			return nil, refuse(InvalidValue, "an operation has no value")
		}
		if target == "" {
			if op == opRemove {
				return nil, refuse(NoTarget, "a remove needs a path")
			}
			more, err := ofObject(op, value)
			if err != nil {
				return nil, err
			}
			operations = append(operations, more...)
			continue
		}
		p, err := parsePath(target)
		if err != nil {
			return nil, err
		}
		if op == opRemove && given && null(value) {
			// An absent value removes all of the target; null could mean that or nothing.
			return nil, refuse(InvalidValue, "a remove has the value null")
		}
		operations = append(operations, operation{op: op, target: p, value: value})
	}
	if len(operations) > MaxOperations {
		return nil, refuse(TooMany, "the change has too many operations")
	}
	return operations, nil
}

func ofObject(op string, value json.RawMessage) ([]operation, error) {
	o, err := decodeObject(value)
	if err != nil {
		return nil, refuse(InvalidValue, "an operation with no path needs an object as its value")
	}
	var operations []operation
	for _, key := range slices.Sorted(maps.Keys(o)) {
		if key == "id" || key == "meta" || key == "schemas" {
			continue // Okta sends the ID beside the new name of a group; the route says which one it is.
		}
		p, err := parsePath(key)
		if err != nil {
			return nil, err
		}
		operations = append(operations, operation{op: op, target: p, value: o[key]})
	}
	return operations, nil
}

// PatchUser gives the person before after the change of body. An attribute that this package does not keep changes
// nothing. The change is good as a whole or not at all.
func PatchUser(body []byte, before User) (User, error) {
	operations, err := parsePatch(body)
	if err != nil {
		return User{}, err
	}
	u := before
	u.Emails = slices.Clone(before.Emails)
	for _, o := range operations {
		if err := u.apply(o); err != nil {
			return User{}, err
		}
	}
	return u, u.check()
}

func (u *User) apply(o operation) error {
	t := o.target
	plain := func(name string, into *string, limit int) error {
		if t.sub != "" || t.filtered {
			return refuse(InvalidPath, name+" has no parts")
		}
		if o.op == opRemove {
			*into = ""
			return nil
		}
		text, err := textOf(o.value, name, limit)
		if err == nil {
			*into = text
		}
		return err
	}
	switch t.attribute {
	case "id":
		return refuse(Mutability, "id cannot change")
	case "active":
		if o.op == opRemove || t.sub != "" || t.filtered {
			return refuse(InvalidValue, "active is not true or false")
		}
		active, err := activeOf(o.value)
		if err == nil {
			u.Active = active
		}
		return err
	case "username":
		return plain("userName", &u.UserName, maxID)
	case "externalid":
		return plain("externalId", &u.ExternalID, maxID)
	case "displayname":
		return plain("displayName", &u.DisplayName, maxText)
	case "name":
		return u.applyName(o)
	case "emails":
		return u.applyEmails(o)
	}
	return nil
}

func (u *User) applyName(o operation) error {
	if o.target.filtered {
		return refuse(InvalidPath, "name has no entries to filter")
	}
	fields := u.Name.fields()
	if o.target.sub != "" {
		field, kept := fields[o.target.sub]
		if !kept {
			return nil
		}
		if o.op == opRemove {
			*field = ""
			return nil
		}
		text, err := textOf(o.value, "name."+o.target.sub, maxText)
		if err == nil {
			*field = text
		}
		return err
	}
	if o.op == opRemove || null(o.value) {
		u.Name = Name{}
		return nil
	}
	given, err := decodeObject(o.value)
	if err != nil {
		return refuse(InvalidValue, "name is no object")
	}
	// The parts that the value does not name stay (RFC 7644, sections 3.5.2.1 and 3.5.2.3).
	for key, field := range fields {
		if raw, ok := given[key]; ok {
			if *field, err = textOf(raw, "name."+key, maxText); err != nil {
				return err
			}
		}
	}
	return nil
}

// matches tells whether e is an entry that f selects.
func (f Filter) matches(e Email) (bool, error) {
	for _, term := range f {
		switch {
		case term.Attribute == "type" && !term.Bool:
			if !strings.EqualFold(e.Type, term.Value) {
				return false, nil
			}
		case term.Attribute == "value" && !term.Bool:
			if !strings.EqualFold(e.Value, term.Value) {
				return false, nil
			}
		case term.Attribute == "primary" && term.Bool:
			if e.Primary != (term.Value == "true") {
				return false, nil
			}
		default:
			return false, refuse(InvalidFilter, "the entries of emails are found by type, value or primary")
		}
	}
	return true, nil
}

func (u *User) applyEmails(o operation) error {
	t := o.target
	if !t.filtered && t.sub == "" {
		given, err := emailsOf(o.value)
		if err != nil {
			return err
		}
		switch {
		case o.op == opReplace:
			u.Emails = given
		case o.op == opRemove && o.value == nil:
			u.Emails = nil
		case o.op == opRemove:
			u.Emails = slices.DeleteFunc(u.Emails, func(e Email) bool {
				return slices.ContainsFunc(given, func(g Email) bool {
					return strings.EqualFold(g.Value, e.Value) && (g.Type == "" || strings.EqualFold(g.Type, e.Type))
				})
			})
		default:
			for _, e := range given {
				u.putEmail(e)
			}
		}
		return nil
	}
	var selected []int
	for i, e := range u.Emails {
		ok, err := t.filter.matches(e)
		if err != nil {
			return err
		}
		if ok {
			selected = append(selected, i)
		}
	}
	if o.op == opRemove {
		if t.sub != "" && t.sub != "value" {
			return u.setEmails(selected, t.sub, nil)
		}
		for _, i := range slices.Backward(selected) {
			u.Emails = slices.Delete(u.Emails, i, i+1)
		}
		return nil
	}
	if len(selected) == 0 {
		// Entra replaces the work address of a person who has none: it is added.
		var made Email
		if _, err := t.filter.matches(made); err != nil {
			return err
		}
		for _, term := range t.filter {
			switch term.Attribute {
			case "type":
				made.Type = term.Value
			case "value":
				made.Value = term.Value
			case "primary":
				made.Primary = term.Value == "true"
			}
		}
		u.Emails = append(u.Emails, made)
		selected = []int{len(u.Emails) - 1}
	}
	if t.sub == "" {
		given, err := emailOf(o.value)
		if err != nil {
			return err
		}
		for _, i := range selected {
			if given.Type == "" {
				given.Type = u.Emails[i].Type
			}
			u.Emails[i] = given
			if given.Primary {
				u.Emails = onePrimary(u.Emails, i)
			}
		}
		return nil
	}
	return u.setEmails(selected, t.sub, o.value)
}

// setEmails sets the part sub of the entries at selected. An entry that is left with no value is not kept.
func (u *User) setEmails(selected []int, sub string, value json.RawMessage) error {
	for _, i := range selected {
		var err error
		switch sub {
		case "value":
			u.Emails[i].Value, err = textOf(value, "emails.value", maxText)
		case "type":
			u.Emails[i].Type, err = textOf(value, "emails.type", maxText)
		case "primary":
			if u.Emails[i].Primary, err = boolOf(value, "emails.primary"); u.Emails[i].Primary {
				u.Emails = onePrimary(u.Emails, i)
			}
		}
		if err != nil {
			return err
		}
	}
	u.Emails = slices.DeleteFunc(u.Emails, func(e Email) bool { return e.Value == "" })
	return nil
}

// putEmail adds e, or changes the entry of the same value and type.
func (u *User) putEmail(e Email) {
	at := slices.IndexFunc(u.Emails, func(have Email) bool {
		return strings.EqualFold(have.Value, e.Value) && strings.EqualFold(have.Type, e.Type)
	})
	if at < 0 {
		u.Emails = append(u.Emails, e)
		at = len(u.Emails) - 1
	} else {
		u.Emails[at] = e
	}
	if e.Primary {
		u.Emails = onePrimary(u.Emails, at)
	}
}

// GroupChange is what a PATCH does to a group, with no need to read its members first: a group can have thousands of
// them, and a change names a few. Reset tells that the members are exactly Add; else Add come in and Remove go out, and no
// ID is in both.
type GroupChange struct {
	DisplayName, ExternalID *string
	Reset                   bool
	Add, Remove             []string
}

// PatchGroup reads the change of a group.
func PatchGroup(body []byte) (GroupChange, error) {
	operations, err := parsePatch(body)
	if err != nil {
		return GroupChange{}, err
	}
	var change GroupChange
	members := map[string]bool{} // true: in, false: out
	for _, o := range operations {
		t := o.target
		switch t.attribute {
		case "id":
			return GroupChange{}, refuse(Mutability, "id cannot change")
		case "displayname":
			text, err := textOf(o.value, "displayName", maxText)
			if err != nil {
				return GroupChange{}, err
			}
			if strings.TrimSpace(text) == "" || o.op == opRemove {
				return GroupChange{}, refuse(InvalidValue, "displayName is required")
			}
			change.DisplayName = &text
		case "externalid":
			text, err := textOf(o.value, "externalId", maxID)
			if err != nil {
				return GroupChange{}, err
			}
			if o.op == opRemove {
				text = ""
			}
			change.ExternalID = &text
		case "members":
			ids, all, err := memberTargets(o)
			if err != nil {
				return GroupChange{}, err
			}
			if all {
				change.Reset = true
				clear(members)
			}
			for _, id := range ids {
				members[id] = o.op != opRemove
			}
		}
	}
	for _, id := range slices.Sorted(maps.Keys(members)) {
		switch {
		case members[id]:
			change.Add = append(change.Add, id)
		case !change.Reset:
			change.Remove = append(change.Remove, id)
		}
	}
	return change, nil
}

// memberTargets gives the members that an operation names, and whether it first takes out all of them. A remove with a
// list takes out those of the list only, as Entra means it: read as RFC 7644 has it, the group would be empty.
func memberTargets(o operation) (ids []string, all bool, err error) {
	t := o.target
	if t.sub != "" {
		return nil, false, refuse(InvalidPath, "the members of a group are changed as a whole entry")
	}
	if t.filtered {
		if o.op != opRemove || len(t.filter) != 1 || t.filter[0].Attribute != "value" || t.filter[0].Bool || t.filter[0].Value == "" || o.value != nil {
			return nil, false, refuse(InvalidPath, "a filter on members removes the one member with a value")
		}
		return []string{t.filter[0].Value}, false, nil
	}
	if ids, err = membersOf(o.value); err != nil {
		return nil, false, err
	}
	return ids, o.op == opReplace || o.op == opRemove && o.value == nil, nil
}
