package authn

import "net/url"

// KnownAs states that an issuer names the same persons as an earlier issuer, so each of them keeps the ID that they
// have (ST-SUP-RP13-LC25). It is one statement of two parts: a later change of the issuer makes For wrong, and New
// then refuses the settings until the statement is made again for the new issuer, so no third issuer takes the
// persons over in silence.
//
// Issuer is text. The package never opens it, takes no key from it and accepts no token that names it as its iss.
type KnownAs struct {
	// Issuer is the issuer in the ID of each person: the first issuer of the service.
	Issuer string
	// For is the present issuer, which the statement is made for.
	For string
}

// PersonIssuer gives the person issuer of the persons of issuer: known.Issuer when known states one, else issuer. It
// is the only function that makes one, for the identity of a verified token and for a person that a setting or a
// request names. It refuses one part of the statement without the other, a statement for another issuer and a known-as
// issuer that is not of the form of an issuer (ST-SUP-RP13-LC05). No refusal holds an issuer.
func PersonIssuer(issuer string, known KnownAs) (string, error) {
	switch {
	case known == KnownAs{}:
		return issuer, nil
	case known.Issuer == "" || known.For == "":
		return "", setting("the known-as issuer and the issuer that it is stated for are one statement, and one of them is missing")
	case known.For != issuer:
		return "", setting("the known-as issuer is stated for another issuer")
	case !issuerURL(known.Issuer):
		return "", setting("the known-as issuer is not an HTTPS URL")
	}
	return known.Issuer, nil
}

// IsIssuer reports whether the text has the form of an issuer that New takes, for a caller that names the setting at
// fault (ST-SUP-RP13-LC05).
func IsIssuer(text string) bool { return issuerURL(text) }

// issuerURL reports whether the text has the form of an issuer: an HTTPS URL with a host and no user, query or
// fragment, which is the same text after TrimSpace and holds no control character (ST-SUP-RP13-LC05).
func issuerURL(text string) bool {
	issuer, err := url.Parse(text)
	return err == nil && issuer.Scheme == "https" && issuer.Host != "" && issuer.User == nil && issuer.Fragment == "" &&
		issuer.RawQuery == "" && !issuer.ForceQuery && issuer.Opaque == "" && httpsURL(text)
}
