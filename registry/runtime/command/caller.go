package command

import (
	"fmt"
	"slices"
)

// CallerField is a field that holds the subject ID of a caller: of the one who created the row, such as value_from:
// caller_id declares it, or with Last of the one who wrote it last, as value_from: last_caller_id does (ST-DECL-INV119,
// ST-SUP-RP10-LC70). Of gives the field of a value, and OfOptional that of an optional field, which is nil on a row that
// is older than the field. Exactly one of the two is given.
type CallerField[T any] struct {
	Field      string
	Last       bool
	Of         func(v *T) *string
	OfOptional func(v *T) **string
}

// get gives the subject ID that the field of v holds, and empty for none.
func (f CallerField[T]) get(v *T) string {
	if f.Of != nil {
		return *f.Of(v)
	}
	if id := *f.OfOptional(v); id != nil {
		return *id
	}
	return ""
}

// set writes the subject ID id into the field of v, and no value when id is empty and the field is optional.
func (f CallerField[T]) set(v *T, id string) {
	switch {
	case f.Of != nil:
		*f.Of(v) = id
	case id == "":
		*f.OfOptional(v) = nil
	default:
		*f.OfOptional(v) = &id
	}
}

// checkCaller refuses a caller field with no name or no place in a value, or with two, and gives a copy of the fields.
func checkCaller[T any](spec EntitySpec[T]) ([]CallerField[T], error) {
	for _, f := range spec.Caller {
		if f.Field == "" || (f.Of == nil) == (f.OfOptional == nil) {
			return nil, fmt.Errorf("command: a caller field of %s needs its name and its one place in a value", spec.Name)
		}
	}
	return slices.Clone(spec.Caller), nil
}

// byCaller gives the value of a new row with each caller field set. In a command it is always the subject ID of the
// caller, whatever the fill gave, so no fill can make a row in the name of another person. A worker has no person as its
// caller: a value that its fill gives stays, such as the one of a row that it copies, and else it is the worker itself.
// Who wrote the row last is the worker itself in each case.
func (r *Repository[T]) byCaller(value T) T {
	for _, f := range r.entity.spec.Caller {
		if f.Last || r.st.mode == modeCommand || f.get(&value) == "" {
			f.set(&value, r.st.principal.Subject().ID)
		}
	}
	return value
}

// keepCaller gives value with each caller field of the stored row, so no fill changes one.
func (e *Entity[T]) keepCaller(stored, value T) T {
	for _, f := range e.spec.Caller {
		f.set(&value, f.get(&stored))
	}
	return value
}

// hasLast tells whether a field of the entity holds who wrote the row last.
func (e *Entity[T]) hasLast() bool {
	return slices.ContainsFunc(e.spec.Caller, func(f CallerField[T]) bool { return f.Last })
}

// lastCaller gives the value that s writes on a stored row: each field of the latest write names the principal of s.
func (e *Entity[T]) lastCaller(s *state, value T) T {
	for _, f := range e.spec.Caller {
		if f.Last {
			f.set(&value, s.principal.Subject().ID)
		}
	}
	return value
}
