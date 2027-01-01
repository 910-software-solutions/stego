// Package companydomain is the company domain of the runtime library: the domain that an administrator of a tenant
// proves with a DNS TXT record, and the domain of the address of a sign-in. It holds the form of a domain, the record
// that proves it, by the IETF draft "Domain Control Validation using DNS", and the lookup of that record.
//
// A domain opens a tenant to a new member. It never names a person: nothing here finds, matches or links an account.
//
// It is a library, not a framework (ST-STD-RUNTIME-R01): it reads no setting, writes no log line and owns no main loop.
package companydomain
