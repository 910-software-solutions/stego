package seal

// Account is the account of one sign-in and the ID of that sign-in, as the list of accounts gave them: a mark that only
// NewAccount makes, so the authentication runtime puts no other account in an Identity (ST-SUP-RP33-LC03). The zero
// Account is no account.
type Account struct {
	issuer, subject, id, signIn string
}

// NewAccount makes the mark of the account id of the sign-in signIn, of issuer and subject. Only the account runtime
// calls it.
func NewAccount(issuer, subject, id, signIn string) Account {
	return Account{issuer: issuer, subject: subject, id: id, signIn: signIn}
}

// Of gives the account ID and the sign-in ID when the mark is one of the sign-in of issuer and subject, and false for
// each other sign-in and for the zero Account.
func (a Account) Of(issuer, subject string) (id, signIn string, ok bool) {
	if a.id == "" || a.signIn == "" || a.issuer == "" || a.subject == "" || a.issuer != issuer || a.subject != subject {
		return "", "", false
	}
	return a.id, a.signIn, true
}
