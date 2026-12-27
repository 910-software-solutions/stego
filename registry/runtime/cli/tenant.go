package cli

import (
	"errors"
	"net/http"
)

// tenantHeader is the header with which a request selects one of the tenants of its person, in a service whose tenancy
// source is membership (ST-SUP-RC27-OC11).
const tenantHeader = "Stego-Tenant"

// tenantFlag is the flag of a command that states Tenant, of apply and of login that gives the tenant.
const tenantFlag = "tenant"

// validTenant tells whether a header can carry the tenant ID: 1 to 255 visible ASCII characters.
func validTenant(id string) bool {
	if len(id) < 1 || len(id) > 255 {
		return false
	}
	for i := range len(id) {
		if id[i] < 0x21 || id[i] > 0x7e {
			return false
		}
	}
	return true
}

// takesTenant tells whether a command or an apply resource of the application states Tenant.
func takesTenant(app Application) bool {
	for _, c := range app.Commands {
		if c.Tenant {
			return true
		}
	}
	for _, r := range app.Resources {
		if r.Tenant {
			return true
		}
	}
	return false
}

// selectTenant puts in headers the tenant of a request that states it needs one: the one of the flag --tenant, or the
// one that login --tenant kept in the configuration. With neither it refuses the request, and it never picks a tenant,
// so a write does not go to a tenant that the person did not name (ST-SUP-RC04-OC39).
func selectTenant(headers http.Header, flag string, cfg configuration) error {
	id := flag
	if id == "" {
		id = cfg.Tenant
	}
	if id == "" {
		return errors.New("this command needs a tenant: give --tenant ID, or keep one with login --tenant ID")
	}
	headers.Set(tenantHeader, id)
	return nil
}

// errTenant is the refusal of a --tenant that no header can carry. It does not repeat the value.
var errTenant = errors.New("--tenant needs a tenant ID of 1 to 255 visible ASCII characters")
