package pgtest

import (
	"strings"

	"github.com/910-software-solutions/stego/registry/runtime/internal/runtimeschema"
)

// RuntimeSchema gives the text that makes the schema of the runtime, as the step runtime_schema of the migration job
// does, with USAGE for roles. A test that runs a migration text of the runtime on its own runs this text first, as the
// role that then owns the tables.
func RuntimeSchema(roles ...string) string {
	text := "CREATE SCHEMA IF NOT EXISTS " + runtimeschema.Schema + ";\nREVOKE ALL ON SCHEMA " + runtimeschema.Schema + " FROM PUBLIC;\n"
	if len(roles) > 0 {
		text += "GRANT USAGE ON SCHEMA " + runtimeschema.Schema + " TO " + strings.Join(roles, ", ") + ";\n"
	}
	return text
}
