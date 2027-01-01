package companydomain

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"net"
	"strings"
	"time"
)

const (
	// TokenSize is the count of the random bytes of a token.
	TokenSize = 32
	// LookupTimeout is the longest time of one lookup.
	LookupTimeout = 5 * time.Second

	challengeSuffix = "-challenge"
	maxLabelBytes   = 63
	// maxRecords is the most TXT values of one name that Seen reads.
	maxRecords = 100
)

var (
	// ErrLabel is the error of a service name that gives no label of a record name, and of a domain that is too long for one.
	ErrLabel = errors.New("companydomain: the service name and the domain give no record name")
	// ErrLookup is the error of a lookup that gave no answer: DNS did not tell whether the record is there. It says
	// nothing of the domain, so it is never a reason to end a proof at once.
	ErrLookup = errors.New("companydomain: DNS gave no answer")
)

// Challenge is the TXT record that proves a domain to one tenant. It is no secret: DNS shows it to everybody. A store
// keeps both values, because the record name must stay the same when the service gets another name.
type Challenge struct {
	// Name is the name of the record, with no dot at the end, such as _docs-challenge.example.com.
	Name string
	// Token is the random text that the record must hold.
	Token string
}

// NewChallenge gives a new challenge for d, which must be Ownable. The record name begins with the name of the service,
// so an administrator of DNS sees what the record is for; a name that is too long for a label is cut.
func NewChallenge(service string, d Domain) (Challenge, error) {
	if err := d.Ownable(); err != nil {
		return Challenge{}, err
	}
	if !label(service) {
		return Challenge{}, ErrLabel
	}
	service = strings.TrimRight(service[:min(len(service), maxLabelBytes-len("_"+challengeSuffix))], "-")
	name := "_" + service + challengeSuffix + "." + d.name
	if len(name) > maxDomainBytes {
		return Challenge{}, ErrLabel
	}
	token := make([]byte, TokenSize)
	if _, err := rand.Read(token); err != nil {
		return Challenge{}, err
	}
	return Challenge{Name: name, Token: base64.RawURLEncoding.EncodeToString(token)}, nil
}

// label tells whether name is lower-case letters, digits and hyphens, with no hyphen at either end.
func label(name string) bool {
	if name == "" || name[0] == '-' || name[len(name)-1] == '-' {
		return false
	}
	for i := range len(name) {
		if c := name[i]; (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '-' {
			return false
		}
	}
	return true
}

// Value is the text of the TXT record. Its expiry says that the record must stay: the proof holds while it is there.
func (c Challenge) Value() string { return "token=" + c.Token + " expiry=never" }

// ValueUntil is Value for a record that is good until then, so who reads the DNS knows that it can go.
func (c Challenge) ValueUntil(then time.Time) string {
	return "token=" + c.Token + " expiry=" + then.UTC().Format(time.RFC3339)
}

// Resolver looks up the TXT values of a name, as *net.Resolver does.
type Resolver interface {
	LookupTXT(ctx context.Context, name string) ([]string, error)
}

// Seen looks the record of c up one time, and tells whether it is there now. Other values of the same name do not count
// against it, so two tenants can prove one domain. It gives false for a name with no such record, and ErrLookup when
// DNS gave no answer. The caller decides what the time since the last sight means.
func Seen(ctx context.Context, r Resolver, c Challenge) (bool, error) {
	if c.Name == "" || c.Token == "" {
		return false, ErrLabel
	}
	ctx, cancel := context.WithTimeout(ctx, LookupTimeout)
	defer cancel()
	// The dot at the end stops the search list of the host, which would ask for a name in another domain.
	values, err := r.LookupTXT(ctx, c.Name+".")
	if err != nil {
		var fault *net.DNSError
		if errors.As(err, &fault) && fault.IsNotFound {
			return false, nil
		}
		return false, ErrLookup
	}
	for _, value := range values[:min(len(values), maxRecords)] {
		if proves(value, c.Token) {
			return true, nil
		}
	}
	return false, nil
}

// proves tells whether value is a record with token: the token is the first of its pairs of key and value, and its
// expiry, when it has one, is never or a time in RFC 3339 that has not come. Some DNS panels keep the quotation marks that a person pastes, so one pair around
// the value does not count.
func proves(value, token string) bool {
	if len(value) > 1 && value[0] == '"' && value[len(value)-1] == '"' {
		value = value[1 : len(value)-1]
	}
	for i, pair := range strings.Fields(value) {
		key, text, _ := strings.Cut(pair, "=")
		switch {
		case i == 0 && (!strings.EqualFold(key, "token") || text != token):
			return false
		case i > 0 && strings.EqualFold(key, "expiry") && !strings.EqualFold(text, "never"):
			if ends, err := time.Parse(time.RFC3339, text); err != nil || !time.Now().Before(ends) {
				return false
			}
		}
	}
	return strings.TrimSpace(value) != ""
}
