package authz

import (
	"context"
	"errors"
	"fmt"
	"slices"
)

// Permission is one permission that the conformance suite checks: a subject that the grant tuple gives the
// permission on the resource must be allowed, and a subject with no relation must be denied.
type Permission struct {
	// Name is the permission, such as view.
	Name string
	// Grant is a tuple that gives its subject the permission on its resource, such as document:<id>#viewer@user:alice
	// for view. The resource ID is the tenant-qualified form of ResourceID, as every resource ID that STEGO sends to
	// the provider is (ST-SUP-RP06-LC22).
	Grant Tuple
	// Stranger is a subject with no relation to the resource.
	Stranger Subject
}

// Suite is what the conformance suite runs against: the provider's two ports and the permissions of the declared
// schema, which the provider must have loaded.
type Suite struct {
	Decision      Decision
	Relationships Relationships
	Permissions   []Permission
}

// CaseResult is the result of one case of the suite.
type CaseResult struct {
	Name   string
	Passed bool
	Detail string
}

// Report is the result of a run of the suite.
type Report struct {
	// Cases holds one allow and one deny case per permission, the other-tenant case and the new-enemy case.
	Cases []CaseResult
	// Search holds the cases of the search group; it is empty when the provider does not search.
	Search []CaseResult
	// Searches reports whether the provider searches. When it does not, the search group is not run and every list
	// uses batch evaluation.
	Searches bool
	// Grants holds the cases of the group of direct grants; it is empty when the provider is no GrantReader.
	Grants []CaseResult
	// Note says what the run left out, such as the search group of a provider that does not search.
	Note string
}

// Passed reports whether every case of the run passed.
func (r Report) Passed() bool {
	if len(r.Cases) == 0 {
		return false
	}
	for _, c := range slices.Concat(r.Cases, r.Search, r.Grants) {
		if !c.Passed {
			return false
		}
	}
	return true
}

// Conform runs the conformance suite that every provider passes (ST-SUP-RP06-LC11): for each permission, one allow
// and one deny; the other-tenant case, in which the subject of the first grant is denied on the same key of another
// tenant (ST-SUP-RP06-LC22); the new-enemy case, in which a check at least as fresh as the token of a removed relation denies;
// and, as an optional group, a search for the allowed resource. A provider that does not search reports so, and
// the group is not run. A provider that is a GrantReader also runs the group of direct grants (ST-SUP-RP06-LC28).
// Each case checks at least as fresh as the token of its own write, through Port, so a provider that answers from an
// older state fails.
func Conform(ctx context.Context, suite Suite) (Report, error) {
	if suite.Decision == nil || suite.Relationships == nil {
		return Report{}, errors.New("authz: the suite needs the decision port and the relationships port")
	}
	if len(suite.Permissions) == 0 {
		return Report{}, errors.New("authz: the suite needs at least one permission")
	}
	for _, permission := range suite.Permissions {
		if err := permission.Grant.Resource.qualified(); err != nil {
			return Report{}, fmt.Errorf("authz: the grant of the permission %s: %w", permission.Name, err)
		}
	}
	port, err := NewPort(suite.Decision, nil)
	if err != nil {
		return Report{}, err
	}
	report := Report{Searches: suite.Decision.Searches()}
	for _, permission := range suite.Permissions {
		report.Cases = append(report.Cases, allowAndDeny(ctx, port, suite.Relationships, permission)...)
	}
	report.Cases = append(report.Cases, otherTenant(ctx, port, suite.Relationships, suite.Permissions[0]),
		newEnemy(ctx, port, suite.Relationships, suite.Permissions[0]))
	if _, ok := suite.Decision.(GrantReader); ok {
		for _, permission := range suite.Permissions {
			if permission.Grant.SubjectRelation == "" {
				report.Grants = append(report.Grants, grantsCase(ctx, port, suite.Relationships, permission))
			}
		}
	}
	if !report.Searches {
		report.Note = "the provider does not search: the search group is not run, and every list uses batch evaluation"
		return report, nil
	}
	report.Search = append(report.Search, searchCase(ctx, port, suite.Relationships, suite.Permissions[0]))
	return report, nil
}

func allowAndDeny(ctx context.Context, port *Port, relationships Relationships, permission Permission) []CaseResult {
	allow := CaseResult{Name: "allow " + permission.Name}
	deny := CaseResult{Name: "deny " + permission.Name}
	token, err := relationships.Touch(ctx, []Tuple{permission.Grant}, nil)
	if err != nil {
		allow.Detail = fmt.Sprintf("touch %s: %v", permission.Grant.Name(), err)
		deny.Detail = allow.Detail
		return []CaseResult{allow, deny}
	}
	allow.Passed, allow.Detail = expect(ctx, port, permission.Grant.Subject, permission, token, true)
	deny.Passed, deny.Detail = expect(ctx, port, permission.Stranger, permission, token, false)
	return []CaseResult{allow, deny}
}

// otherTenant grants the permission on the grant's key of its tenant and expects a deny for the grant's subject on the
// same key of another tenant: the same key in two tenants shares no permission (ST-SUP-RP06-LC22).
func otherTenant(ctx context.Context, port *Port, relationships Relationships, permission Permission) CaseResult {
	result := CaseResult{Name: "other tenant " + permission.Name}
	tenantID, key, _ := splitResourceID(permission.Grant.Resource.ID)
	other := permission
	other.Grant.Resource.ID = qualify(tenantID+"-other", key)
	token, err := relationships.Touch(ctx, []Tuple{permission.Grant}, nil)
	if err != nil {
		result.Detail = fmt.Sprintf("touch %s: %v", permission.Grant.Name(), err)
		return result
	}
	result.Passed, result.Detail = expect(ctx, port, permission.Grant.Subject, other, token, false)
	return result
}

func newEnemy(ctx context.Context, port *Port, relationships Relationships, permission Permission) CaseResult {
	result := CaseResult{Name: "new enemy " + permission.Name}
	if _, err := relationships.Touch(ctx, []Tuple{permission.Grant}, nil); err != nil {
		result.Detail = fmt.Sprintf("touch %s: %v", permission.Grant.Name(), err)
		return result
	}
	token, err := relationships.Delete(ctx, []Filter{FilterOf(permission.Grant)}, nil)
	if err != nil {
		result.Detail = fmt.Sprintf("delete %s: %v", permission.Grant.Name(), err)
		return result
	}
	result.Passed, result.Detail = expect(ctx, port, permission.Grant.Subject, permission, token, false)
	return result
}

func searchCase(ctx context.Context, port *Port, relationships Relationships, permission Permission) CaseResult {
	result := CaseResult{Name: "search " + permission.Name}
	token, err := relationships.Touch(ctx, []Tuple{permission.Grant}, nil)
	if err != nil {
		result.Detail = fmt.Sprintf("touch %s: %v", permission.Grant.Name(), err)
		return result
	}
	page := Page{}
	for range 1000 {
		found, err := port.search(ctx, SearchRequest{Subject: permission.Grant.Subject,
			Action: Action{Name: permission.Name}, ResourceType: permission.Grant.Resource.Type,
			Consistency: AtLeast(token), Page: page}, Token{})
		if err != nil {
			result.Detail = fmt.Sprintf("search: %v", err)
			return result
		}
		for _, resource := range found.Resources {
			if resource == permission.Grant.Resource {
				result.Passed = true
				return result
			}
		}
		if found.Next.IsZero() {
			break
		}
		page.Token = found.Next
	}
	result.Detail = fmt.Sprintf("the search did not find %s", permission.Grant.Resource)
	return result
}

// grantsCase writes the grant and expects it in the direct grants of its subject and not in those of the stranger, then
// removes it and expects it in neither, each read at least as fresh as the token of the write before it.
func grantsCase(ctx context.Context, port *Port, relationships Relationships, permission Permission) CaseResult {
	result := CaseResult{Name: "grants " + permission.Name}
	grant := permission.Grant
	holds := func(subject Subject, token Token) (bool, error) {
		tenantID, _, _ := splitResourceID(grant.Resource.ID)
		request := GrantRequest{ResourceType: grant.Resource.Type, ResourceIDPrefix: tenantPrefix(tenantID), Relation: grant.Relation,
			Subject: subject, Consistency: AtLeast(token)}
		for range 1000 {
			found, err := port.grants(ctx, request)
			if err != nil {
				return false, err
			}
			if slices.Contains(found.Resources, grant.Resource) {
				return true, nil
			}
			if found.Next.IsZero() {
				return false, nil
			}
			request.Page.Token = found.Next
		}
		return false, errors.New("the read of the grants does not end")
	}
	token, err := relationships.Touch(ctx, []Tuple{grant}, nil)
	if err != nil {
		result.Detail = fmt.Sprintf("touch %s: %v", grant.Name(), err)
		return result
	}
	for _, step := range []struct {
		what    string
		subject Subject
		remove  bool
		want    bool
	}{
		{"the subject of the grant", grant.Subject, false, true},
		{"the stranger", permission.Stranger, false, false},
		{"the subject of the removed grant", grant.Subject, true, false},
	} {
		if step.remove {
			if token, err = relationships.Delete(ctx, []Filter{FilterOf(grant)}, nil); err != nil {
				result.Detail = fmt.Sprintf("delete %s: %v", grant.Name(), err)
				return result
			}
		}
		got, err := holds(step.subject, token)
		if err != nil {
			result.Detail = fmt.Sprintf("read the grants of %s: %v", step.what, err)
			return result
		}
		if got != step.want {
			result.Detail = fmt.Sprintf("the grants of %s hold %s: %t, want %t", step.what, grant.Name(), got, step.want)
			return result
		}
	}
	result.Passed = true
	return result
}

func expect(ctx context.Context, port *Port, subject Subject, permission Permission, token Token, allowed bool) (bool, string) {
	result, err := port.Evaluate(ctx, EvaluationRequest{Subject: subject, Action: Action{Name: permission.Name},
		Resource: permission.Grant.Resource, Consistency: AtLeast(token)})
	if err != nil {
		return false, fmt.Sprintf("evaluate %s on %s: %v", permission.Name, permission.Grant.Resource, err)
	}
	if result.Allowed != allowed {
		return false, fmt.Sprintf("%s on %s: allowed %t, want %t", permission.Name, permission.Grant.Resource,
			result.Allowed, allowed)
	}
	return true, ""
}
