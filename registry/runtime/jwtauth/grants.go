package jwtauth

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"strings"
	"unicode/utf8"
)

// Grant permits one operation for one verified issuer and subject.
// Resource and operation are application-defined names. Target is an exact
// scope value; an empty target permits only operations with an empty target.
// There are no wildcard, prefix, role, or administrator fallbacks.
type Grant struct {
	Issuer    string `json:"issuer"`
	Subject   string `json:"subject"`
	Resource  string `json:"resource"`
	Operation string `json:"operation"`
	Target    string `json:"target"`
}

// GrantPolicy is immutable after construction and supports concurrent reads.
// A nil policy and the zero value deny all operations. Authenticate the caller
// before use; this policy does not verify tokens or infer resource ownership.
type GrantPolicy struct{ grants map[Grant]struct{} }

func NewGrantPolicy(grants []Grant) (*GrantPolicy, error) {
	if len(grants) > 1024 {
		return nil, errors.New("grant count exceeds its limit")
	}
	policy := &GrantPolicy{grants: make(map[Grant]struct{}, len(grants))}
	for _, grant := range grants {
		if !validGrant(grant) {
			return nil, errors.New("invalid authorization grant")
		}
		if _, exists := policy.grants[grant]; exists {
			return nil, errors.New("repeated authorization grant")
		}
		policy.grants[grant] = struct{}{}
	}
	return policy, nil
}

func (p *GrantPolicy) Allows(identity Identity, resource, operation, target string) bool {
	if p == nil {
		return false
	}
	grant := Grant{Issuer: identity.Issuer, Subject: identity.UserID, Resource: resource, Operation: operation, Target: target}
	if !validGrant(grant) {
		return false
	}
	_, ok := p.grants[grant]
	return ok
}

func validGrant(grant Grant) bool {
	return grantText(grant.Issuer, 1024, false) && grantText(grant.Subject, 512, false) && grantName(grant.Resource) && grantName(grant.Operation) && grantText(grant.Target, 256, true)
}
func grantText(value string, limit int, empty bool) bool {
	return (empty || value != "") && len(value) <= limit && utf8.ValidString(value) && strings.TrimSpace(value) == value && !strings.ContainsRune(value, 0)
}
func grantName(value string) bool {
	if len(value) < 1 || len(value) > 128 {
		return false
	}
	for i, ch := range value {
		if ch >= 'a' && ch <= 'z' || ch >= 'A' && ch <= 'Z' {
			continue
		}
		if i > 0 && (ch >= '0' && ch <= '9' || ch == '_' || ch == '-' || ch == '.' || ch == ':') {
			continue
		}
		return false
	}
	return true
}

// ParseGrantPolicy accepts a bounded JSON array. All five string members are
// required. Unknown, repeated, incorrectly cased, and null members fail.
func ParseGrantPolicy(data []byte) (*GrantPolicy, error) {
	invalid := errors.New("invalid authorization grant document")
	if len(data) > 262144 || !utf8.Valid(data) || !validUnicodeEscapes(data) {
		return nil, invalid
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	start, err := decoder.Token()
	if err != nil || start != json.Delim('[') {
		return nil, invalid
	}
	grants := make([]Grant, 0)
	for decoder.More() {
		if len(grants) >= 1024 {
			return nil, invalid
		}
		token, err := decoder.Token()
		if err != nil || token != json.Delim('{') {
			return nil, invalid
		}
		values := map[string]string{}
		for decoder.More() {
			name, err := decoder.Token()
			if err != nil {
				return nil, invalid
			}
			key, ok := name.(string)
			if !ok {
				return nil, invalid
			}
			switch key {
			case "issuer", "subject", "resource", "operation", "target":
			default:
				return nil, invalid
			}
			if _, duplicate := values[key]; duplicate {
				return nil, invalid
			}
			token, err := decoder.Token()
			if err != nil {
				return nil, invalid
			}
			value, ok := token.(string)
			if !ok {
				return nil, invalid
			}
			values[key] = value
		}
		end, err := decoder.Token()
		if err != nil || end != json.Delim('}') || len(values) != 5 {
			return nil, invalid
		}
		grants = append(grants, Grant{Issuer: values["issuer"], Subject: values["subject"], Resource: values["resource"], Operation: values["operation"], Target: values["target"]})
	}
	end, err := decoder.Token()
	if err != nil || end != json.Delim(']') {
		return nil, invalid
	}
	if _, err := decoder.Token(); err != io.EOF {
		return nil, invalid
	}
	return NewGrantPolicy(grants)
}
