package command

import (
	"fmt"
	"slices"
)

// CallerField is a field that holds the subject ID of the caller who created the row, such as value_from: caller_id
// declares it (ST-DECL-INV119, ST-SUP-RP10-LC70). Of gives the field of a value.
type CallerField[T any] struct {
	Field string
	Of    func(v *T) *string
}

// checkCaller refuses a caller field with no name or no Of, and gives a copy of the fields.
func checkCaller[T any](spec EntitySpec[T]) ([]CallerField[T], error) {
	for _, f := range spec.Caller {
		if f.Field == "" || f.Of == nil {
			return nil, fmt.Errorf("command: a caller field of %s needs its name and its place in a value", spec.Name)
		}
	}
	return slices.Clone(spec.Caller), nil
}

// byCaller gives the value of a new row with each caller field set. In a command it is always the subject ID of the
// caller, whatever the fill gave, so no fill can make a row in the name of another person. A worker has no person as its
// caller: a value that its fill gives stays, such as the one of a row that it copies, and else it is the worker itself.
func (r *Repository[T]) byCaller(value T) T {
	for _, f := range r.entity.spec.Caller {
		if field := f.Of(&value); r.st.mode == modeCommand || *field == "" {
			*field = r.st.principal.Subject().ID
		}
	}
	return value
}

// keepCaller gives the value of an update with each caller field of the stored row, which no write changes.
func (e *Entity[T]) keepCaller(stored, value T) T {
	for _, f := range e.spec.Caller {
		*f.Of(&value) = *f.Of(&stored)
	}
	return value
}
