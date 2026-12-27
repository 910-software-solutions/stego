package scim

import (
	"encoding/json"
	"errors"
	"io"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	"bytes"
)

const (
	// MaxBody is the largest body that a caller hands to this package.
	MaxBody = 1 << 20
	// maxText is the longest text of one attribute, in bytes, and maxID that of an ID or a user name.
	maxText = 512
	maxID   = 255
	// maxEmails is the most addresses of one person.
	maxEmails = 20
)

// User is a person of a directory. ExternalID is the permanent ID that the directory has for them, and the only thing
// here that can tell who signs in: UserName and Emails are labels, which a directory gives to somebody else one day.
type User struct {
	ID, ExternalID, UserName, DisplayName string
	Name                                  Name
	Emails                                []Email
	Active                                bool
}

// Name is the parts of the name of a person.
type Name struct {
	Formatted  string `json:"formatted,omitempty"`
	FamilyName string `json:"familyName,omitempty"`
	GivenName  string `json:"givenName,omitempty"`
}

// Email is one address of a person.
type Email struct {
	Value   string `json:"value"`
	Type    string `json:"type,omitempty"`
	Primary bool   `json:"primary,omitempty"`
}

// Group is a group of a directory, whose members are named by the ID that this service gave them.
type Group struct {
	ID, ExternalID, DisplayName string
	Members                     []string
}

// object is a JSON object whose keys have no case (RFC 7643, section 2.1).
type object map[string]json.RawMessage

// decodeObject reads one JSON object and nothing after it. Two keys that differ in case only are refused: which of them
// counts would be a guess.
func decodeObject(data []byte) (object, error) {
	decoder := json.NewDecoder(bytes.NewReader(data))
	var raw map[string]json.RawMessage
	if err := decoder.Decode(&raw); err != nil || raw == nil {
		return nil, refuse(InvalidSyntax, "the body is no JSON object")
	}
	if _, err := decoder.Token(); !errors.Is(err, io.EOF) {
		return nil, refuse(InvalidSyntax, "the body has more than one JSON value")
	}
	o := make(object, len(raw))
	for key, value := range raw {
		lower := strings.ToLower(key)
		if _, twice := o[lower]; twice {
			return nil, refuse(InvalidSyntax, "the body gives one attribute two times")
		}
		o[lower] = value
	}
	return o, nil
}

func null(raw json.RawMessage) bool { return len(raw) == 0 || string(raw) == "null" }

// textOf reads a string of at most limit bytes with no control character. null and an absent value give "".
func textOf(raw json.RawMessage, attribute string, limit int) (string, error) {
	if null(raw) {
		return "", nil
	}
	var text string
	if raw[0] != '"' || json.Unmarshal(raw, &text) != nil {
		return "", refuse(InvalidValue, attribute+" is no string")
	}
	if len(text) > limit || !utf8.ValidString(text) || strings.ContainsFunc(text, unicode.IsControl) {
		return "", refuse(InvalidValue, attribute+" is too long or has a control character")
	}
	return text, nil
}

// activeOf reads the state of a person: a boolean, or the text True or False in any case, which Entra sends. Each other
// value is refused.
func activeOf(raw json.RawMessage) (bool, error) {
	text := string(raw)
	var quoted string
	if len(raw) > 0 && raw[0] == '"' && json.Unmarshal(raw, &quoted) == nil {
		text = strings.ToLower(quoted)
	}
	switch text {
	case "true":
		return true, nil
	case "false":
		return false, nil
	}
	return false, refuse(InvalidValue, "active is not true or false")
}

// boolOf reads a boolean of an address, such as primary, by the same rule.
func boolOf(raw json.RawMessage, attribute string) (bool, error) {
	if null(raw) {
		return false, nil
	}
	value, err := activeOf(raw)
	if err != nil {
		return false, refuse(InvalidValue, attribute+" is not true or false")
	}
	return value, nil
}

func emailOf(raw json.RawMessage) (Email, error) {
	o, err := decodeObject(raw)
	if err != nil {
		return Email{}, refuse(InvalidValue, "an entry of emails is no object")
	}
	var e Email
	if e.Value, err = textOf(o["value"], "emails.value", maxText); err != nil {
		return Email{}, err
	}
	if e.Type, err = textOf(o["type"], "emails.type", maxText); err != nil {
		return Email{}, err
	}
	if e.Primary, err = boolOf(o["primary"], "emails.primary"); err != nil {
		return Email{}, err
	}
	if e.Value == "" {
		return Email{}, refuse(InvalidValue, "an entry of emails has no value")
	}
	return e, nil
}

// listOf gives the items of a JSON array, or the one value of another kind. null gives none.
func listOf(raw json.RawMessage) ([]json.RawMessage, error) {
	if null(raw) {
		return nil, nil
	}
	if raw[0] != '[' {
		return []json.RawMessage{raw}, nil
	}
	var items []json.RawMessage
	if err := json.Unmarshal(raw, &items); err != nil {
		return nil, refuse(InvalidSyntax, "a list is no JSON")
	}
	return items, nil
}

func emailsOf(raw json.RawMessage) ([]Email, error) {
	items, err := listOf(raw)
	if err != nil {
		return nil, err
	}
	if len(items) > maxEmails {
		return nil, refuse(InvalidValue, "a person has too many emails")
	}
	var emails []Email
	for _, item := range items {
		e, err := emailOf(item)
		if err != nil {
			return nil, err
		}
		emails = append(emails, e)
	}
	return onePrimary(emails, -1), nil
}

// onePrimary leaves at most one primary address: the one at keep, or the first when keep is negative.
func onePrimary(emails []Email, keep int) []Email {
	for i := range emails {
		if emails[i].Primary && keep < 0 {
			keep = i
		}
	}
	for i := range emails {
		emails[i].Primary = emails[i].Primary && i == keep
	}
	return emails
}

func nameOf(raw json.RawMessage) (Name, error) {
	if null(raw) {
		return Name{}, nil
	}
	o, err := decodeObject(raw)
	if err != nil {
		return Name{}, refuse(InvalidValue, "name is no object")
	}
	var n Name
	for key, field := range n.fields() {
		if *field, err = textOf(o[key], "name."+key, maxText); err != nil {
			return Name{}, err
		}
	}
	return n, nil
}

// fields gives the parts of the name by their attribute in lower case.
func (n *Name) fields() map[string]*string {
	return map[string]*string{"formatted": &n.Formatted, "familyname": &n.FamilyName, "givenname": &n.GivenName}
}

// hasSchema tells whether the object names schema. A body with no schemas at all is taken, because its route says what it is.
func hasSchema(o object, schema string) bool {
	raw, ok := o["schemas"]
	if !ok {
		return true
	}
	var schemas []string
	return json.Unmarshal(raw, &schemas) == nil && slices.ContainsFunc(schemas, func(s string) bool { return strings.EqualFold(s, schema) })
}

// ParseUser reads the person of a POST, with before the zero User, or of a PUT, with before the stored one. A PUT
// replaces each attribute (RFC 7644, section 3.5.1), but for the state: with no active the person stays as they are, so a
// request that forgets it switches nobody on again. A new person with no active is active. The ID of the body is not
// read: this service gives it.
func ParseUser(body []byte, before User) (User, error) {
	o, err := decodeObject(body)
	if err != nil {
		return User{}, err
	}
	if !hasSchema(o, UserSchema) {
		return User{}, refuse(InvalidSyntax, "the schemas of the body do not name the schema of a user")
	}
	u := User{ID: before.ID, Active: before.Active || before.ID == ""}
	if raw, ok := o["active"]; ok && !null(raw) {
		if u.Active, err = activeOf(raw); err != nil {
			return User{}, err
		}
	}
	for _, field := range []struct {
		key, name string
		into      *string
		limit     int
	}{{"username", "userName", &u.UserName, maxID}, {"externalid", "externalId", &u.ExternalID, maxID}, {"displayname", "displayName", &u.DisplayName, maxText}} {
		if *field.into, err = textOf(o[field.key], field.name, field.limit); err != nil {
			return User{}, err
		}
	}
	if u.Name, err = nameOf(o["name"]); err != nil {
		return User{}, err
	}
	if u.Emails, err = emailsOf(o["emails"]); err != nil {
		return User{}, err
	}
	return u, u.check()
}

func (u User) check() error {
	if strings.TrimSpace(u.UserName) == "" {
		return refuse(InvalidValue, "userName is required")
	}
	if len(u.Emails) > maxEmails {
		return refuse(InvalidValue, "a person has too many emails")
	}
	return nil
}

// membersOf reads the IDs of members, each once and in order. A group in a group is refused.
func membersOf(raw json.RawMessage) ([]string, error) {
	items, err := listOf(raw)
	if err != nil {
		return nil, err
	}
	members := make([]string, 0, len(items))
	for _, item := range items {
		o, err := decodeObject(item)
		if err != nil {
			return nil, refuse(InvalidValue, "an entry of members is no object")
		}
		kind, err := textOf(o["type"], "members.type", maxText)
		if err != nil {
			return nil, err
		}
		if strings.EqualFold(kind, "Group") {
			return nil, refuse(InvalidValue, "a group cannot be a member of a group here")
		}
		id, err := textOf(o["value"], "members.value", maxID)
		if err != nil {
			return nil, err
		}
		if id == "" {
			return nil, refuse(InvalidValue, "an entry of members has no value")
		}
		members = append(members, id)
	}
	slices.Sort(members)
	return slices.Compact(members), nil
}

// ParseGroup reads the group of a POST or a PUT. The ID of the body is not read.
func ParseGroup(body []byte, id string) (Group, error) {
	o, err := decodeObject(body)
	if err != nil {
		return Group{}, err
	}
	if !hasSchema(o, GroupSchema) {
		return Group{}, refuse(InvalidSyntax, "the schemas of the body do not name the schema of a group")
	}
	g := Group{ID: id}
	if g.DisplayName, err = textOf(o["displayname"], "displayName", maxText); err != nil {
		return Group{}, err
	}
	if g.ExternalID, err = textOf(o["externalid"], "externalId", maxID); err != nil {
		return Group{}, err
	}
	if g.Members, err = membersOf(o["members"]); err != nil {
		return Group{}, err
	}
	if strings.TrimSpace(g.DisplayName) == "" {
		return Group{}, refuse(InvalidValue, "displayName is required")
	}
	return g, nil
}
