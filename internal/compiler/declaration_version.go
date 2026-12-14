package compiler

import (
	"fmt"
	"strings"

	"github.com/910-software-solutions/stego/internal/registry"
	"github.com/910-software-solutions/stego/internal/types"
)

// DeclarationVersion gives the declaration version a declaration is written in: the version it states, or
// registry.DefaultDeclarationVersion when it states none (ST-DECL-EN01, Declaration version).
func DeclarationVersion(svc *types.ServiceDeclaration) string {
	if svc == nil || svc.DeclarationVersion == "" {
		return registry.DefaultDeclarationVersion
	}
	return svc.DeclarationVersion
}

// validateDeclarationVersion holds ST-GEN-UC10-R01: checking refuses a declaration whose declaration version the
// registry does not accept, and names the versions the registry accepts and the command that moves the
// declaration to the next one. A policy file that states the versions wrongly is a fault of the registry, which it
// names. Plan and apply check the declaration with the same rule, so they refuse it too (ST-DECL-UC03-R03).
func validateDeclarationVersion(svc *types.ServiceDeclaration, reg *registry.Registry) []ValidationError {
	versions, err := reg.AcceptedDeclarationVersions()
	if err != nil {
		return []ValidationError{{Category: "declaration", Rule: "declaration-version", Path: "declaration_version", Found: DeclarationVersion(svc),
			Message: fmt.Sprintf("the registry states the declaration versions it accepts wrongly: %v", err)}}
	}
	version := DeclarationVersion(svc)
	for _, accepted := range versions.Accepted {
		if accepted == version {
			return nil
		}
	}
	message := fmt.Sprintf("declaration version %s is not a version the registry accepts; it accepts %s", version, strings.Join(versions.Accepted, ", "))
	if next := versions.Next(version); next != "" && versions.Rewrite(version) != nil {
		message += fmt.Sprintf("; run stego fix to rewrite the declaration to version %s", next)
	}
	return []ValidationError{{Category: "declaration", Rule: "declaration-version", Path: "declaration_version", Found: version,
		Allowed: versions.Accepted, Message: message}}
}
