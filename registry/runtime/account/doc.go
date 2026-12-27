// Package account keeps who a person is, apart from how the person signs in (ST-SUP-RP33). An account is a random ID
// that this package makes. It is the person in each grant, membership, row and audit row. A sign-in is the issuer and
// the subject of a verified token, and it belongs to one account; an account may have more than one sign-in, so a change
// of the sign-in provider changes no grant.
//
// Accounts.With gives a verified identity the account of its sign-in, and is the step that the verifier of a service runs
// after each token (authn.Settings.Accounts). It makes no account, so a stranger with a good token writes no row.
// Accounts.Ensure makes the account of a sign-in in the transaction of the act that first gives the person something, so
// a refused act leaves none.
//
// Nothing here compares an email or another claim: two sign-ins of one email are two people until an explicit act says
// that they are one.
package account
