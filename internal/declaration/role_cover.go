package declaration

import (
	"fmt"
	"slices"
	"sort"

	core "github.com/authzed/spicedb/pkg/proto/core/v1"
)

// The proof that a person gives another person no more than they have (ST-DECL-INV121). A role is a relation R of the
// type of the service-level resource. A new tuple of R changes a decision only where the schema uses R: in a permission
// of the type, in an arrow that ends at R, in a relation that admits the subject set type#R, or in a name that is built
// on one of these. The giver must hold each of them through unions only.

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

// limitedGrant gives a relation by which a person holds the giver and whose grants can have a caveat or an expiration, as
// type#relation, or "": the relation of the giver, that of its arrow, and each one that the arrow reaches.
func (s *AuthzSchema) limitedGrant(typeName string, g giver) string {
	seen := map[use]bool{}
	var find func(at use) string
	find = func(at use) string {
		if seen[at] {
			return ""
		}
		seen[at] = true
		definition := s.definitions[at.typeName]
		for _, subject := range definition.subjects[at.name] {
			if subject.caveat != "" || subject.expiration {
				return at.typeName + "#" + at.name
			}
			if subject.relation != "" && subject.relation != "..." {
				if found := find(use{subject.namespace, subject.relation}); found != "" {
					return found
				}
			}
		}
		if !definition.permissions[at.name] {
			return ""
		}
		found := ""
		eachChild(definition.rewrites[at.name], func(child *core.SetOperation_Child) {
			if found == "" && child.GetComputedUserset() != nil {
				found = find(use{at.typeName, child.GetComputedUserset().GetRelation()})
			} else if tupleset, computed, _, ok := arrowOf(child); ok && found == "" {
				found = s.limitedArrow(at.typeName, tupleset, computed, find)
			}
		})
		return found
	}
	if g.relation != "" {
		return find(use{typeName, g.relation})
	}
	return s.limitedArrow(typeName, g.tupleset, g.computed, find)
}

// limitedArrow is find for the arrow tupleset->computed of the type: its own relation, and the name on each type that it
// leads to.
func (s *AuthzSchema) limitedArrow(typeName, tupleset, computed string, find func(use) string) string {
	if found := find(use{typeName, tupleset}); found != "" {
		return found
	}
	for _, subject := range s.definitions[typeName].subjects[tupleset] {
		if found := find(use{subject.namespace, computed}); found != "" {
			return found
		}
	}
	return ""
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

// use is a relation or a permission of a type.
type use struct{ typeName, name string }

// roleProof is the proof for one giver and one role. A new tuple of the role changes a name only where the name uses the
// role, directly or through other names, so the proof takes each name that does (reached).
type roleProof struct {
	schema   *AuthzSchema
	typeName string
	giver    giver
	role     string
	reached  map[use]bool
	// taken holds each pair that holds met since its first call, and lacking those that failed. A pair that meets itself, as
	// in view = viewer + parent->view, counts as held: a gain has a finite derivation, and each step goes to a shorter one.
	taken, lacking map[[2]use]bool
}

func (s *AuthzSchema) roleProof(typeName string, g giver, role string) *roleProof {
	p := &roleProof{schema: s, typeName: typeName, giver: g, role: role, reached: map[use]bool{{typeName, role}: true}, lacking: map[[2]use]bool{}}
	for grown := true; grown; {
		grown = false
		for _, other := range s.typeNames() {
			definition := s.definitions[other]
			for _, names := range [][]string{sortedKeys(definition.subjects), sortedKeys(definition.permissions)} {
				for _, name := range names {
					if at := (use{other, name}); !p.reached[at] && len(p.uses(at)) > 0 {
						p.reached[at], grown = true, true
					}
				}
			}
		}
	}
	return p
}

// step is one use of a reached name: by a computed name of the type itself, by an arrow through tupleset, or by a subject
// set of a relation.
type step struct {
	tupleset string
	subject  bool
	to       use
}

// uses gives each use of a reached name in the name at, at each depth of its expression.
func (p *roleProof) uses(at use) []step {
	definition := p.schema.definitions[at.typeName]
	var steps []step
	for _, subject := range definition.subjects[at.name] {
		if to := (use{subject.namespace, subject.relation}); p.reached[to] {
			steps = append(steps, step{subject: true, to: to})
		}
	}
	if !definition.permissions[at.name] {
		return steps
	}
	eachChild(definition.rewrites[at.name], func(child *core.SetOperation_Child) {
		if child.GetComputedUserset() != nil {
			if to := (use{at.typeName, child.GetComputedUserset().GetRelation()}); p.reached[to] {
				steps = append(steps, step{to: to})
			}
		} else if tupleset, computed, _, ok := arrowOf(child); ok {
			for _, subject := range definition.subjects[tupleset] {
				if to := (use{subject.namespace, computed}); p.reached[to] {
					steps = append(steps, step{tupleset: tupleset, to: to})
				}
			}
		}
	})
	return steps
}

// holds tells whether the giver holds the name want on each object on which a person gets the name got by the role. It
// reads want through unions only: what an exclusion or an intersection gives is not proved, because the giver may be held
// back there, and a second account of the giver is not.
func (p *roleProof) holds(got use, want string) bool {
	for {
		// A pair can rest on one that failed after it, so the proof runs again until no other pair fails.
		failed := len(p.lacking)
		p.taken = map[[2]use]bool{}
		if held := p.holdsNow(got, want); len(p.lacking) == failed {
			return held
		}
	}
}

func (p *roleProof) holdsNow(got use, want string) bool {
	if got == (use{p.typeName, p.role}) {
		return p.schema.covers(p.typeName, p.giver, want)
	}
	pair := [2]use{got, {got.typeName, want}}
	if p.lacking[pair] {
		return false
	}
	if p.taken[pair] {
		return true
	}
	p.taken[pair] = true
	for _, step := range p.uses(got) {
		held := false
		switch {
		case step.subject:
			held = p.holdsNow(step.to, step.to.name) && p.schema.HoldsTerm(got.typeName, got.name, want)
		case step.tupleset == "":
			held = p.holdsNow(step.to, want)
		default:
			held = p.schema.proves(got.typeName, want, func(term *core.SetOperation_Child) bool {
				tupleset, computed, plain, ok := arrowOf(term)
				return ok && plain && tupleset == step.tupleset && p.holdsNow(step.to, computed)
			})
		}
		if !held {
			p.lacking[pair] = true
			return false
		}
	}
	return true
}

// uncovered gives, in a fixed order, each name that the relation role of the type reaches and that a holder of the giver
// may not hold: with none, a person who holds the giver gives nobody more than they have. A name that uses another one of
// them is left out, unless each one does.
func (s *AuthzSchema) uncovered(typeName string, g giver, role string) []string {
	p := s.roleProof(typeName, g, role)
	lacks := map[use]bool{}
	for at := range p.reached {
		lacks[at] = at != (use{typeName, role}) && !p.holds(at, at.name)
	}
	var first, all []string
	add := func(at use, text string) {
		if !lacks[at] {
			return
		}
		all = append(all, text)
		if !slices.ContainsFunc(p.uses(at), func(step step) bool { return step.to != at && lacks[step.to] }) {
			first = append(first, text)
		}
	}
	for _, other := range s.typeNames() {
		for _, relation := range sortedKeys(s.definitions[other].subjects) {
			if at := (use{other, relation}); lacks[at] {
				admitted := p.uses(at)[0].to
				add(at, fmt.Sprintf("the relation %s of %s, which admits %s#%s", relation, other, admitted.typeName, admitted.name))
			}
		}
		for _, permission := range sortedKeys(s.definitions[other].permissions) {
			add(use{other, permission}, fmt.Sprintf("the permission %s of %s", permission, other))
		}
	}
	if len(first) == 0 {
		return all
	}
	return first
}
