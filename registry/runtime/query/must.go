package query

import "github.com/910-software-solutions/stego/registry/runtime/internal/fault"

// Must gives v, a declaration that the generator checked, such as one of NewEntity or NewListQuery. An error in the
// package initialisation of the generated code writes the failure record of the process and ends it, and an error outside
// it panics, as command.Must does.
func Must[T any](v T, err error) T { return fault.Must(v, err) }
