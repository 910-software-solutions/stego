// Package seal holds the sealed tenant sources of the tenant runtime (ST-SUP-RP04-LC01). The data of a Decision and of a
// Principal lives in a mark of this package, and only the constructors of this package make a mark that is not zero.
// Only a package of github.com/910-software-solutions/stego/registry/runtime can import this package: the authorization
// runtime makes the marks of its Decision and of its Principal values.
//
// DecisionOf and SubjectOf read the data of the mark through an unexported method of this package, which returns the
// mark itself. An outer type that embeds a genuine value cannot declare that method again, so it cannot change the
// data; methods that an outer type can declare again are never read here. A zero mark, a nil embedded interface or
// pointer, and a nil value give no tenant and no subject.
//
// No mark holds a tenant that a token names: the authentication runtime verifies who the caller is, and never which
// tenant a request is for.
package seal

// decisionData is the data of a DecisionMark. Only NewDecisionMark makes one.
type decisionData struct {
	tenant string
	action string
}

// DecisionMark holds the tenant ID that a decided Provision or Retire request is allowed for, and the action it was
// decided for, provision or retire (ST-SUP-RP04-LC01). Embed it in the Decision type. The zero DecisionMark allows
// nothing.
type DecisionMark struct {
	data *decisionData
}

// NewDecisionMark makes the mark of a request that the authorization port allowed for the tenant and the action,
// for the authorization runtime only. A denied request gets no mark: its Decision holds the zero DecisionMark.
func NewDecisionMark(tenant, action string) DecisionMark {
	return DecisionMark{data: &decisionData{tenant: tenant, action: action}}
}

func (m DecisionMark) sealedDecision() DecisionMark { return m }

// Decision is the decided permission of one Provision or Retire request: a value whose type embeds a DecisionMark.
type Decision interface {
	sealedDecision() DecisionMark
}

// DecisionOf gives the allowed tenant ID and the action of the decision's mark, and false for a nil decision, a zero
// mark, an empty tenant ID or action, and a decision whose embedded value is nil.
func DecisionOf(decision Decision) (tenant, action string, ok bool) {
	if decision == nil {
		return "", "", false
	}
	defer func() {
		if recover() != nil {
			tenant, action, ok = "", "", false
		}
	}()
	mark := decision.sealedDecision()
	if mark.data == nil || mark.data.tenant == "" || mark.data.action == "" {
		return "", "", false
	}
	return mark.data.tenant, mark.data.action, true
}

// PrincipalMark holds the subject of a principal of the authorization runtime, in the form type:id. Embed it in the
// Principal type; only NewPrincipalMark makes one with a subject. The zero PrincipalMark holds no subject. It is a
// value with no pointer, so two principals of one subject stay equal.
type PrincipalMark struct {
	subject string
}

// NewPrincipalMark makes the mark of a principal with the subject subject. Only the authorization runtime calls it.
func NewPrincipalMark(subject string) PrincipalMark { return PrincipalMark{subject: subject} }

func (m PrincipalMark) sealedPrincipal() PrincipalMark { return m }

// Principal is a value that carries a PrincipalMark. Only a type that embeds a PrincipalMark satisfies it, so a
// package outside the runtime module cannot make a principal with a subject of its own choice.
type Principal interface {
	sealedPrincipal() PrincipalMark
}

// SubjectOf reads the subject of principal from its mark. It gives no subject for a nil value, a nil embedded value
// and a zero mark.
func SubjectOf(principal Principal) (subject string, ok bool) {
	if principal == nil {
		return "", false
	}
	defer func() {
		if recover() != nil {
			subject, ok = "", false
		}
	}()
	mark := principal.sealedPrincipal()
	if mark.subject == "" {
		return "", false
	}
	return mark.subject, true
}
