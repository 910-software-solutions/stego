package tenant

import "errors"

// Header is the request header, and MetadataKey the gRPC metadata key, with which a client names the tenant of its
// request. In a service whose tenancy source is membership it selects one of the tenants that the verified person belongs
// to; in a service with a tenancy claim, a request that names another tenant than the one of the claim is refused
// (ST-SUP-RC27-OC11). No tenant is built from it.
const (
	Header      = "Stego-Tenant"
	MetadataKey = "stego-tenant"
)

// ErrNoSelection is the error of a request that does not name exactly one tenant with the header or the metadata key.
var ErrNoSelection = errors.New("tenant: the request must name one tenant in " + Header)

// SelectionOf gives the one tenant ID that values, the values of Header or MetadataKey in a request, name: from 1 to 255
// bytes of visible ASCII. It gives ErrNoSelection for no value, more than one, or another value, and it never picks one
// of two.
func SelectionOf(values []string) (string, error) {
	if len(values) != 1 || !Selectable(values[0]) {
		return "", ErrNoSelection
	}
	return values[0], nil
}

// Selectable tells whether id is a tenant ID that a request can name with Header: from 1 to 255 bytes, each a visible
// ASCII character. A service whose tenancy source is membership provisions no other ID, or nobody could select it.
func Selectable(id string) bool {
	if id == "" || len(id) > maxIDLength {
		return false
	}
	for i := range len(id) {
		if id[i] <= ' ' || id[i] > '~' {
			return false
		}
	}
	return true
}
