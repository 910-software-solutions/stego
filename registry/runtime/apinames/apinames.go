// Package apinames serves a field under each of its API names, which stand for one stored value (ST-SUP-RC20-OC73).
// What the service stores and what its commands take names a field by its permanent ID. The names of the API exist only
// at the edge: this package reads the body of a request into one with the IDs, and writes an answer with the names.
package apinames

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"slices"
	"strconv"
	"strings"
	"time"
)

// Kind tells how two values of a field are compared.
type Kind int

const (
	// Value compares two JSON values, each number by its exact value and an object with no regard to the order of its
	// members.
	Value Kind = iota
	// Time compares two RFC 3339 times as instants.
	Time
	// Ref compares two UUIDs with no regard to letter case.
	Ref
	// Float32 compares two numbers as 32-bit floats.
	Float32
)

// Field is one field whose API names are not just its ID.
type Field struct {
	// ID is the permanent ID of the field, the member that the handler reads.
	ID string
	// Names are the names that the API shows, the present one first.
	Names []string
	// Kind is how two values are compared.
	Kind Kind
	// Fixed marks a field whose stored value never settles two different values: a secret, for which the answer would
	// tell whether a guess is right, and a field that the request may not change.
	Fixed bool
	// Ignored marks a field that the server sets: a value of the client is not read, so two values are no fault.
	Ignored bool
}

// Fields are the fields of one entity in one major version of the API, each with its names.
type Fields []Field

// ID gives the ID of the field with the API name, and the name itself when it belongs to none of the fields.
func (fields Fields) ID(name string) string {
	for _, f := range fields {
		if slices.Contains(f.Names, name) {
			return f.ID
		}
	}
	return name
}

// Body is the body of a request with the ID of each field in place of the name that the client gave.
type Body struct {
	// JSON is the body. For a field that the client gave twice with two values it holds the first of them.
	JSON []byte
	// Unknown is the ID of a field that the client gave as a name, though the API does not show it, or "".
	Unknown string

	fields  Fields
	used    map[string]string
	members map[string]json.RawMessage
	pairs   []pair
}

type pair struct {
	field  Field
	names  []string
	values []json.RawMessage
}

// Read reads the body of a request. A body that is no JSON object, or that gives a member twice, is given as it is:
// the decoder of the handler refuses it.
func (fields Fields) Read(body []byte) Body {
	read := Body{JSON: body, fields: fields, used: map[string]string{}}
	var sent map[string]json.RawMessage
	if json.Unmarshal(body, &sent) != nil || sent == nil || twice(body) {
		return read
	}
	read.members = map[string]json.RawMessage{}
	named := map[string]bool{}
	for _, f := range fields {
		p := pair{field: f}
		for _, name := range f.Names {
			named[name] = true
			value, given := sent[name]
			if !given {
				continue
			}
			p.names = append(p.names, name)
			if len(p.values) == 0 || !slices.ContainsFunc(p.values, func(v json.RawMessage) bool { return f.same(v, value) }) {
				p.values = append(p.values, value)
			}
		}
		if len(p.names) == 0 {
			continue
		}
		read.used[f.ID] = p.names[0]
		read.members[f.ID] = p.values[0]
		if len(p.values) > 1 && !f.Ignored {
			read.pairs = append(read.pairs, p)
		}
	}
	for name, value := range sent {
		if named[name] {
			continue
		}
		if slices.ContainsFunc(fields, func(f Field) bool { return f.ID == name }) {
			if read.Unknown == "" || name < read.Unknown {
				read.Unknown = name
			}
			continue
		}
		read.members[name] = value
	}
	if data, err := json.Marshal(read.members); err == nil {
		read.JSON = data
	}
	return read
}

// Name gives the name under which the request gave the field with the ID, its present name when the request did not
// give it, and the ID when the field has no other name. For a list of IDs with commas it gives the list of names.
func (b Body) Name(id string) string {
	parts := strings.Split(id, ", ")
	for i, part := range parts {
		if name, given := b.used[part]; given {
			parts[i] = name
			continue
		}
		for _, f := range b.fields {
			if f.ID == part {
				parts[i] = f.Names[0]
			}
		}
	}
	return strings.Join(parts, ", ")
}

// Refusal is the reason of a refused member: it holds no value.
const Refusal = "this name and another name in the body stand for one value, and the request gives two different values; give one of the names"

// Disputed gives the names of each field for which the request gives two different values.
func (b Body) Disputed() []string {
	var names []string
	for _, p := range b.pairs {
		names = append(names, p.names...)
	}
	return names
}

// Refused gives the names of each such field that no stored value settles: a Fixed field, and each field of ids, which
// the write itself needs to find its row.
func (b Body) Refused(ids ...string) []string {
	var names []string
	for _, p := range b.pairs {
		if p.field.Fixed || slices.Contains(ids, p.field.ID) {
			names = append(names, p.names...)
		}
	}
	return names
}

// Missing gives the present name of the first field of ids that the request does not give under any name, or "".
func (b Body) Missing(ids ...string) string {
	for _, id := range ids {
		if _, given := b.members[id]; !given && b.members != nil {
			return b.Name(id)
		}
	}
	return ""
}

// Settle settles each field for which the request gives two different values, with the stored row, whose JSON names each
// field by its ID: the value that is not the stored one is the change. It gives the body with that value, or the names
// of each field whose values both differ from the stored one.
func (b Body) Settle(stored any) ([]byte, []string, error) {
	if len(b.pairs) == 0 {
		return b.JSON, nil, nil
	}
	data, err := json.Marshal(stored)
	if err != nil {
		return nil, nil, fmt.Errorf("apinames: the stored row: %w", err)
	}
	var row map[string]json.RawMessage
	if err := json.Unmarshal(data, &row); err != nil {
		return nil, nil, fmt.Errorf("apinames: the stored row: %w", err)
	}
	members := maps.Clone(b.members)
	var refused []string
	for _, p := range b.pairs {
		held, kept := row[p.field.ID]
		if !kept {
			held = json.RawMessage("null")
		}
		var changed []json.RawMessage
		for _, value := range p.values {
			if !p.field.same(value, held) {
				changed = append(changed, value)
			}
		}
		if p.field.Fixed || len(changed) != 1 {
			refused = append(refused, p.names...)
			continue
		}
		members[p.field.ID] = changed[0]
	}
	if len(refused) > 0 {
		return nil, refused, nil
	}
	data, err = json.Marshal(members)
	return data, nil, err
}

// Answer gives the value of an answer, a JSON object that names each field by its ID, with each field under each of
// its names.
func (fields Fields) Answer(value any) any {
	data, err := json.Marshal(value)
	if err != nil {
		return value
	}
	var members map[string]json.RawMessage
	if json.Unmarshal(data, &members) != nil {
		return value
	}
	shown := make(map[string]json.RawMessage, len(members)+len(fields))
	for name, member := range members {
		if !slices.ContainsFunc(fields, func(f Field) bool { return f.ID == name }) {
			shown[name] = member
		}
	}
	for _, f := range fields {
		if member, held := members[f.ID]; held {
			for _, name := range f.Names {
				shown[name] = member
			}
		}
	}
	return shown
}

type key struct{}

// With gives the context of a request whose body is b, for the names in the answer of an error.
func With(ctx context.Context, b Body) context.Context { return context.WithValue(ctx, key{}, b) }

// Name gives the name of the field with the ID in the request of ctx (Body.Name), and the ID with no such body.
func Name(ctx context.Context, id string) string {
	b, _ := ctx.Value(key{}).(Body)
	return b.Name(id)
}

func (f Field) same(a, b json.RawMessage) bool {
	switch f.Kind {
	case Time:
		at, aok := instant(a)
		bt, bok := instant(b)
		if aok && bok {
			return at.Equal(bt)
		}
	case Ref:
		var at, bt *string
		if json.Unmarshal(a, &at) == nil && json.Unmarshal(b, &bt) == nil && at != nil && bt != nil {
			return strings.EqualFold(*at, *bt)
		}
	case Float32:
		var at, bt *float32
		if json.Unmarshal(a, &at) == nil && json.Unmarshal(b, &bt) == nil && at != nil && bt != nil {
			return *at == *bt
		}
	}
	av, aok := exact(a)
	bv, bok := exact(b)
	return aok && bok && equal(av, bv)
}

// equal compares two values that exact gave.
func equal(a, b any) bool {
	switch a := a.(type) {
	case []any:
		b, ok := b.([]any)
		return ok && slices.EqualFunc(a, b, equal)
	case map[string]any:
		b, ok := b.(map[string]any)
		return ok && maps.EqualFunc(a, b, equal)
	}
	switch b.(type) {
	case []any, map[string]any:
		return false
	}
	return a == b
}

func instant(raw json.RawMessage) (time.Time, bool) {
	var text *string
	if json.Unmarshal(raw, &text) != nil || text == nil {
		return time.Time{}, false
	}
	t, err := time.Parse(time.RFC3339, *text)
	return t, err == nil
}

// exact decodes data with each number in the form of canonicalNumber, so 1 and 1.0 are one value and two integers above
// 2^53 are not.
func exact(data []byte) (any, bool) {
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.UseNumber()
	var value any
	if decoder.Decode(&value) != nil || decoder.More() {
		return nil, false
	}
	return canonical(value), true
}

func canonical(value any) any {
	switch v := value.(type) {
	case json.Number:
		return canonicalNumber(v)
	case []any:
		for i := range v {
			v[i] = canonical(v[i])
		}
	case map[string]any:
		for k := range v {
			v[k] = canonical(v[k])
		}
	}
	return value
}

// canonicalNumber gives the sign, the significant digits and the exponent of a number. It reads the text once and makes
// no arithmetic on it. A number whose exponent does not fit in 30 bits keeps its text.
func canonicalNumber(n json.Number) json.Number {
	text, sign := string(n), ""
	if rest, negative := strings.CutPrefix(text, "-"); negative {
		text, sign = rest, "-"
	}
	mantissa, exponent := text, 0
	if i := strings.IndexAny(text, "eE"); i >= 0 {
		e, err := strconv.Atoi(text[i+1:])
		if err != nil || e > 1<<30 || e < -(1<<30) {
			return n
		}
		mantissa, exponent = text[:i], e
	}
	whole, fraction, _ := strings.Cut(mantissa, ".")
	digits := strings.TrimLeft(whole+fraction, "0")
	if digits == "" {
		return "0"
	}
	significant := strings.TrimRight(digits, "0")
	exponent += len(digits) - len(significant) - len(fraction)
	return json.Number(sign + significant + "e" + strconv.Itoa(exponent))
}

// twice tells whether the object of body gives a member more than once: a decoder keeps the last one, so a check of one
// value and a write of another could disagree.
func twice(body []byte) bool {
	decoder := json.NewDecoder(bytes.NewReader(body))
	if token, err := decoder.Token(); err != nil || token != json.Delim('{') {
		return false
	}
	seen := map[string]bool{}
	for decoder.More() {
		token, err := decoder.Token()
		if err != nil {
			return false
		}
		name, _ := token.(string)
		if seen[name] {
			return true
		}
		seen[name] = true
		var value json.RawMessage
		if decoder.Decode(&value) != nil {
			return false
		}
	}
	return false
}
