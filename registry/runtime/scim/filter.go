package scim

import (
	"encoding/json"
	"strings"
)

const (
	maxFilterBytes = 2_048
	maxTerms       = 5
)

// Term is one comparison of a Filter: the attribute, by its path in lower case such as username or emails.value, is
// equal to Value. Bool tells that the value is true or false and no string.
type Term struct {
	Attribute, Value string
	Bool             bool
}

// Filter is a filter whose terms must all hold: eq and and are all that Entra and Okta send, and all that this package
// takes. The type of an address, as in emails[type eq "work"].value, is a term of its own, emails.type.
type Filter []Term

// ParseFilter reads the filter of a query. An empty text gives none. It gives invalidFilter for each other operator, so a
// directory never gets everybody for a question that this service did not understand.
func ParseFilter(text string) (Filter, error) {
	if strings.TrimSpace(text) == "" {
		return nil, nil
	}
	p := parser{text: text, fault: refuse(InvalidFilter, "the filter is not one that this service takes: attribute eq \"value\", and more of them with and")}
	if len(text) > maxFilterBytes {
		return nil, p.fault
	}
	f, err := p.terms("")
	if err != nil {
		return nil, err
	}
	if p.skip(); p.at != len(p.text) || len(f) > maxTerms {
		return nil, p.fault
	}
	return f, nil
}

// parser reads the small part of the grammar of RFC 7644, figure 1, that filters and paths share.
type parser struct {
	text  string
	at    int
	fault error
}

func (p *parser) skip() {
	for p.at < len(p.text) && p.text[p.at] == ' ' {
		p.at++
	}
}

// word reads an attribute path or an operator: letters, digits and the signs of a URN and a path.
func (p *parser) word() string {
	p.skip()
	from := p.at
	for p.at < len(p.text) {
		c := p.text[p.at]
		if (c|0x20 < 'a' || c|0x20 > 'z') && (c < '0' || c > '9') && !strings.ContainsRune(".:_-$", rune(c)) {
			break
		}
		p.at++
	}
	return p.text[from:p.at]
}

func (p *parser) take(c byte) bool {
	if p.at < len(p.text) && p.text[p.at] == c {
		p.at++
		return true
	}
	return false
}

// value reads a JSON string, true or false.
func (p *parser) value() (string, bool, error) {
	p.skip()
	if p.at < len(p.text) && p.text[p.at] == '"' {
		for end := p.at + 1; end < len(p.text); end++ {
			switch p.text[end] {
			case '\\':
				end++
			case '"':
				var value string
				if json.Unmarshal([]byte(p.text[p.at:end+1]), &value) != nil {
					return "", false, p.fault
				}
				p.at = end + 1
				return value, false, nil
			}
		}
		return "", false, p.fault
	}
	switch word := strings.ToLower(p.word()); word {
	case "true", "false":
		return word, true, nil
	}
	return "", false, p.fault
}

// terms reads comparisons with and between them. prefix is the attribute in whose brackets they stand, or "".
func (p *parser) terms(prefix string) (Filter, error) {
	var f Filter
	for {
		attribute := prefix + canonical(p.word())
		if attribute == prefix {
			return nil, p.fault
		}
		if prefix == "" && p.take('[') {
			inner, err := p.terms(attribute + ".")
			if err != nil {
				return nil, err
			}
			if p.skip(); !p.take(']') {
				return nil, p.fault
			}
			f = append(f, inner...)
			if !p.take('.') {
				// The brackets alone are the whole term, as in members[value eq "..."].
				if more, err := p.more(); err != nil || !more {
					return f, err
				}
				continue
			}
			attribute += "." + strings.ToLower(p.word())
		}
		if !strings.EqualFold(p.word(), "eq") {
			return nil, p.fault
		}
		value, isBool, err := p.value()
		if err != nil {
			return nil, err
		}
		f = append(f, Term{Attribute: attribute, Value: value, Bool: isBool})
		if more, err := p.more(); err != nil || !more {
			return f, err
		}
	}
}

// more tells whether and follows.
func (p *parser) more() (bool, error) {
	p.skip()
	if p.at == len(p.text) || p.text[p.at] == ']' {
		return false, nil
	}
	if !strings.EqualFold(p.word(), "and") {
		return false, p.fault
	}
	return true, nil
}

// canonical gives an attribute path in lower case with no URN of the two core schemas before it. The path of another
// schema, such as the enterprise extension, keeps its URN, and so is an attribute that this package does not know.
func canonical(attribute string) string {
	lower := strings.ToLower(attribute)
	for _, schema := range []string{UserSchema, GroupSchema} {
		if rest, ok := strings.CutPrefix(lower, strings.ToLower(schema)); ok {
			return strings.TrimPrefix(rest, ":")
		}
	}
	return lower
}

// path is the target of an operation of a PATCH: an attribute, the filter in its brackets, and the part after them.
type path struct {
	attribute string
	filter    Filter
	filtered  bool
	sub       string
}

func parsePath(text string) (path, error) {
	p := parser{text: strings.TrimSpace(text), fault: refuse(InvalidPath, "a path of the change is not one that this service takes")}
	if len(text) > maxFilterBytes {
		return path{}, p.fault
	}
	word := canonical(p.word())
	if word == "" {
		return path{}, p.fault
	}
	var out path
	if p.take('[') {
		out.attribute, out.filtered = word, true
		var err error
		if out.filter, err = p.terms("."); err != nil {
			return path{}, err
		}
		if p.skip(); !p.take(']') {
			return path{}, p.fault
		}
		for i := range out.filter {
			out.filter[i].Attribute = strings.TrimPrefix(out.filter[i].Attribute, ".")
		}
		if p.take('.') {
			if out.sub = strings.ToLower(p.word()); out.sub == "" {
				return path{}, p.fault
			}
		}
	} else if strings.HasPrefix(word, "urn:") {
		out.attribute = word
	} else {
		out.attribute, out.sub, _ = strings.Cut(word, ".")
	}
	if p.at != len(p.text) {
		return path{}, p.fault
	}
	return out, nil
}
