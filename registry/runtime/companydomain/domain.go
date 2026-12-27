package companydomain

import (
	"errors"
	"net/netip"
	"strings"

	"golang.org/x/net/idna"
	"golang.org/x/net/publicsuffix"
)

const (
	// maxDomainBytes is the most bytes of a domain name in the text form of DNS, and maxAddressBytes of an address.
	maxDomainBytes  = 253
	maxAddressBytes = 254
)

var (
	// ErrDomain is the error of a text that is no domain name with two labels or more.
	ErrDomain = errors.New("companydomain: the text is no domain name")
	// ErrPublicSuffix is the error of a domain under which anybody can get a name, such as co.uk or github.io, and of one
	// that no public registry has: no company owns the first, and nobody can prove the second.
	ErrPublicSuffix = errors.New("companydomain: the domain is a public suffix, or no public registry has it")
)

// names gives a name as DNS looks it up: lower case, and each label of other letters in its ASCII form.
var names = idna.New(idna.MapForLookup(), idna.BidiRule(), idna.StrictDomainName(true), idna.VerifyDNSLength(true))

// Domain is a domain name in lower-case ASCII, so two of them are the same domain only when they are equal. A subdomain
// is another domain. The zero Domain is none.
type Domain struct{ name string }

// String gives the name in ASCII, with no dot at the end.
func (d Domain) String() string { return d.name }

// IsZero tells whether d is no domain.
func (d Domain) IsZero() bool { return d.name == "" }

// Parse gives the domain that a person typed, also with letters outside ASCII. Its error does not hold the text.
func Parse(text string) (Domain, error) {
	name, err := names.ToASCII(text)
	if err != nil || len(name) > maxDomainBytes || !strings.Contains(name, ".") || strings.HasSuffix(name, ".") {
		return Domain{}, ErrDomain
	}
	if _, err := netip.ParseAddr(name); err == nil {
		return Domain{}, ErrDomain
	}
	return Domain{name: name}, nil
}

// ParseASCII is Parse for the value of a claim. It takes ASCII only, so no other letter that looks the same, or that
// maps to the same name, makes one domain of two.
func ParseASCII(text string) (Domain, error) {
	for i := range len(text) {
		if text[i] <= ' ' || text[i] > '~' {
			return Domain{}, ErrDomain
		}
	}
	return Parse(text)
}

// OfAddress gives the domain of an e-mail address, and false for a text that is not one name, one @ and one domain. A
// quoted name that holds an @ is refused, because two readers can take another part of it for the domain.
func OfAddress(address string) (Domain, bool) {
	name, domain, found := strings.Cut(address, "@")
	if !found || name == "" || len(address) > maxAddressBytes || strings.ContainsAny(name, "\"\\ ") {
		return Domain{}, false
	}
	d, err := ParseASCII(domain)
	return d, err == nil
}

// Ownable refuses, with ErrPublicSuffix, a domain that one company cannot own: a public suffix, by the list that
// golang.org/x/net holds, and a name with no suffix of that list, such as a name of a private network.
func (d Domain) Ownable() error {
	if d.IsZero() {
		return ErrDomain
	}
	suffix, managed := publicsuffix.PublicSuffix(d.name)
	if suffix == d.name || !managed && !strings.Contains(suffix, ".") {
		return ErrPublicSuffix
	}
	return nil
}
