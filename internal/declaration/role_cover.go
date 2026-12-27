package declaration

import (
	"fmt"
	"sort"

	core "github.com/authzed/spicedb/pkg/proto/core/v1"
)

// The proof that a person gives another person no more than they have (ST-DECL-INV121). A role is a relation R of the
// type of the service-level resource. A new tuple of R changes a decision only where the schema uses R: in a permission
// of the type, in an arrow that ends at R, or in a relation that admits the subject set type#R. So a giver who holds
// each permission that uses R gains nothing by R, whatever the schema builds on these permissions.

// arrowOf gives the tupleset relation and the target name of an arrow, and whether the child is one. plain is false for
// an arrow .all(), which gives no proof.
func arrowOf(child *core.SetOperation_Child) (tupleset, computed string, plain, ok bool) {
	switch {
	case child.GetTupleToUserset() != nil:
		arrow := child.GetTupleToUserset()
		return arrow.GetTupleset().GetRelation(), arrow.GetComputedUserset().GetRelation(), true, true
	case child.GetFunctionedTupleToUserset() != nil:
		arrow := child.GetFunctionedTupleToUserset()
		return arrow.GetTupleset().GetRelation(), arrow.GetComputedUserset().GetRelation(), arrow.GetFunction() == core.FunctionedTupleToUserset_FUNCTION_ANY, true
	}
	return "", "", false, false
}

// eachChild calls visit for each term of the expression, at each depth: also those of an intersection and of an
// exclusion.
func eachChild(rewrite *core.UsersetRewrite, visit func(*core.SetOperation_Child)) {
	var children []*core.SetOperation_Child
	switch {
	case rewrite.GetUnion() != nil:
		children = rewrite.GetUnion().GetChild()
	case rewrite.GetIntersection() != nil:
		children = rewrite.GetIntersection().GetChild()
	case rewrite.GetExclusion() != nil:
		children = rewrite.GetExclusion().GetChild()
	}
	for _, child := range children {
		visit(child)
		if child.GetUsersetRewrite() != nil {
			eachChild(child.GetUsersetRewrite(), visit)
		}
	}
}

// giver is one way to hold the permission that gives a role: a relation of the type, or an arrow of it.
type giver struct{ relation, tupleset, computed string }

func (g giver) String() string {
	if g.relation != "" {
		return g.relation
	}
	return g.tupleset + "->" + g.computed
}

// giversOf gives each relation and each arrow that reaches the permission, in a fixed order. ok is false for an
// expression that the proof does not read.
func (s *AuthzSchema) giversOf(typeName, permission string) (givers []giver, ok bool) {
	definition := s.definitions[typeName]
	seen, found, ok := map[string]bool{}, map[giver]bool{}, true
	var walk func(name string)
	walk = func(name string) {
		if !definition.permissions[name] {
			found[giver{relation: name}] = true
			return
		}
		if seen[name] {
			return
		}
		seen[name] = true
		eachChild(definition.rewrites[name], func(child *core.SetOperation_Child) {
			if child.GetComputedUserset() != nil {
				walk(child.GetComputedUserset().GetRelation())
			} else if tupleset, computed, _, arrow := arrowOf(child); arrow {
				found[giver{tupleset: tupleset, computed: computed}] = true
			} else if child.GetUsersetRewrite() == nil {
				ok = false
			}
		})
	}
	walk(permission)
	for g := range found {
		givers = append(givers, g)
	}
	sort.Slice(givers, func(i, j int) bool { return givers[i].String() < givers[j].String() })
	return givers, ok
}

// covers tells whether each holder of the giver holds the name of the type too, through unions only.
func (s *AuthzSchema) covers(typeName string, g giver, name string) bool {
	if g.relation != "" {
		return s.HoldsTerm(typeName, g.relation, name)
	}
	return s.proves(typeName, name, func(child *core.SetOperation_Child) bool {
		tupleset, computed, plain, ok := arrowOf(child)
		return ok && plain && tupleset == g.tupleset && computed == g.computed
	})
}

// uncovered gives, in a fixed order, each use of the relation role of the type that a holder of the giver may not hold:
// with none, a person who holds the giver and gets the role gains nothing.
func (s *AuthzSchema) uncovered(typeName string, g giver, role string) []string {
	if g.relation == role {
		return nil
	}
	var out []string
	for _, other := range s.typeNames() {
		definition := s.definitions[other]
		for _, relation := range sortedKeys(definition.subjects) {
			for _, subject := range definition.subjects[relation] {
				if subject.namespace == typeName && subject.relation == role {
					out = append(out, fmt.Sprintf("the relation %s of %s, which admits %s#%s", relation, other, typeName, role))
				}
			}
		}
		for _, permission := range sortedKeys(definition.permissions) {
			held := true
			eachChild(definition.rewrites[permission], func(child *core.SetOperation_Child) {
				if other == typeName && child.GetComputedUserset() != nil && child.GetComputedUserset().GetRelation() == role {
					held = held && s.covers(typeName, g, permission)
				}
				tupleset, computed, _, ok := arrowOf(child)
				if !ok || computed != role || !s.admitsType(other, tupleset, typeName) {
					return
				}
				held = held && s.proves(other, permission, func(term *core.SetOperation_Child) bool {
					relation, target, plain, ok := arrowOf(term)
					return ok && plain && relation == tupleset && s.covers(typeName, g, target)
				})
			})
			if !held {
				out = append(out, fmt.Sprintf("the permission %s of %s", permission, other))
			}
		}
	}
	return out
}

// admitsType tells whether the relation of the type admits an object of the type subjectType, in any form.
func (s *AuthzSchema) admitsType(typeName, relation, subjectType string) bool {
	for _, subject := range s.definitions[typeName].subjects[relation] {
		if subject.namespace == subjectType {
			return true
		}
	}
	return false
}
