// Package scim reads the requests of a company directory and writes the answers, by SCIM 2.0: RFC 7643 for the people
// and the groups, and RFC 7644 for the protocol. It holds no connection, no table and no decision: it turns bytes into a
// User, a Group or a change of one, and back.
//
// The package answers by the standard, and is lenient in what it reads only where Microsoft Entra ID or Okta sends
// something else: the name of an operation in any case, the text True or False for active, a change with no path, a key
// such as name.givenName in an object, and a remove of members with a list. A value of active that it does not know is an
// error, never "still active", so a person whom the company switched off does not stay by a misread request.
//
// Only what the runtime needs is kept: the two IDs, the state, the names and the addresses of a person, and the name and
// the members of a group. Each other attribute, a password first of all, is dropped here and reaches no caller.
package scim
