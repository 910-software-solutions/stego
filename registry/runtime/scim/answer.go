package scim

import (
	"encoding/json"
	"net/url"
	"strconv"
	"strings"
	"time"
)

const (
	// DefaultCount and MaxCount bound the resources of one page.
	DefaultCount = 100
	MaxCount     = 200
)

// Query is the parameters of a list, and of a read, whose filter and page are not used.
type Query struct {
	Filter Filter
	// StartIndex is the place of the first resource, from 1, and Count the most resources of the page; 0 asks for the
	// total alone.
	StartIndex, Count int
	Selection         Selection
}

// ParseQuery reads the parameters of a GET. A start or a count that is out of its range is taken as the nearest one in
// it, as RFC 7644 says in section 3.4.2.4. A sorting is not declared and is not read.
func ParseQuery(values url.Values) (Query, error) {
	q := Query{StartIndex: 1, Count: DefaultCount}
	var err error
	if q.Filter, err = ParseFilter(values.Get("filter")); err != nil {
		return Query{}, err
	}
	for _, field := range []struct {
		name      string
		into      *int
		low, high int
	}{{"startIndex", &q.StartIndex, 1, 1 << 30}, {"count", &q.Count, 0, MaxCount}} {
		text := values.Get(field.name)
		if text == "" {
			continue
		}
		n, err := strconv.Atoi(text)
		if err != nil {
			return Query{}, refuse(InvalidValue, field.name+" is no number")
		}
		*field.into = min(max(n, field.low), field.high)
	}
	q.Selection = Selection{only: names(values.Get("attributes")), without: names(values.Get("excludedAttributes"))}
	return q, nil
}

// Selection says which attributes an answer has. The zero Selection is all of them. The ID and the schemas are always
// there.
type Selection struct{ only, without map[string]bool }

func names(list string) map[string]bool {
	var out map[string]bool
	for _, name := range strings.Split(list, ",") {
		if name = canonical(strings.TrimSpace(name)); name == "" {
			continue
		}
		if out == nil {
			out = map[string]bool{}
		}
		if !strings.HasPrefix(name, "urn:") {
			name, _, _ = strings.Cut(name, ".") // A part of an attribute brings the attribute.
		}
		out[name] = true
	}
	return out
}

// Has tells whether the answer has attribute, so a caller need not read the members of a group for an answer without them.
func (s Selection) Has(attribute string) bool {
	name := strings.ToLower(attribute)
	if len(s.only) > 0 {
		return s.only[name]
	}
	return !s.without[name]
}

// Meta is what the service knows of a stored resource.
type Meta struct {
	Created, Changed time.Time
	Version          int64
	// Location is the URL of the resource.
	Location string
}

// ETag gives the version as a weak entity tag.
func (m Meta) ETag() string { return `W/"` + strconv.FormatInt(m.Version, 10) + `"` }

// Matches tells whether header, the value of If-Match, names the version; an empty one names each. Neither Entra nor
// Okta sends it, so a change without it is served.
func (m Meta) Matches(header string) bool {
	if header = strings.TrimSpace(header); header == "" || header == "*" {
		return true
	}
	for _, tag := range strings.Split(header, ",") {
		if tag = strings.TrimSpace(tag); tag == m.ETag() || "W/"+tag == m.ETag() {
			return true
		}
	}
	return false
}

type attributes map[string]any

func (a attributes) put(s Selection, name string, value any, there bool) {
	if there && s.Has(name) {
		a[name] = value
	}
}

func (a attributes) meta(s Selection, kind string, m Meta) {
	a.put(s, "meta", map[string]string{"resourceType": kind, "created": m.Created.UTC().Format(time.RFC3339Nano), "lastModified": m.Changed.UTC().Format(time.RFC3339Nano),
		"location": m.Location, "version": m.ETag()}, true)
}

// Resource gives the person as an answer.
func (u User) Resource(m Meta, s Selection) json.Marshaler {
	a := attributes{"schemas": []string{UserSchema}, "id": u.ID}
	a.put(s, "externalId", u.ExternalID, u.ExternalID != "")
	a.put(s, "userName", u.UserName, true)
	a.put(s, "displayName", u.DisplayName, u.DisplayName != "")
	a.put(s, "name", u.Name, u.Name != Name{})
	a.put(s, "emails", u.Emails, len(u.Emails) > 0)
	a.put(s, "active", u.Active, true)
	a.meta(s, "User", m)
	return a
}

// Resource gives the group as an answer. userURL is the URL of the people, with no slash at the end.
func (g Group) Resource(m Meta, s Selection, userURL string) json.Marshaler {
	a := attributes{"schemas": []string{GroupSchema}, "id": g.ID}
	a.put(s, "externalId", g.ExternalID, g.ExternalID != "")
	a.put(s, "displayName", g.DisplayName, true)
	if s.Has("members") {
		members := make([]map[string]string, len(g.Members))
		for i, id := range g.Members {
			members[i] = map[string]string{"value": id, "$ref": userURL + "/" + id, "type": "User"}
		}
		a["members"] = members
	}
	a.meta(s, "Group", m)
	return a
}

func (a attributes) MarshalJSON() ([]byte, error) { return json.Marshal(map[string]any(a)) }

// List gives a page of a list: the count of all that fit, the place of the first one here, and the resources of the page.
func List(total, startIndex int, resources []json.Marshaler) json.Marshaler {
	if resources == nil {
		resources = []json.Marshaler{}
	}
	return attributes{"schemas": []string{ListSchema}, "totalResults": total, "startIndex": startIndex, "itemsPerPage": len(resources), "Resources": resources}
}
