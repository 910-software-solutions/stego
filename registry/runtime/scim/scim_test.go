package scim

import (
	"encoding/json"
	"errors"
	"net/url"
	"reflect"
	"strings"
	"testing"
	"time"
)

func scimType(err error) string {
	var fault *Error
	if errors.As(err, &fault) {
		return fault.ScimType
	}
	return ""
}

const patchHead = `{"schemas":["urn:ietf:params:scim:api:messages:2.0:PatchOp"],"Operations":[`

var jane = User{ID: "u1", ExternalID: "x1", UserName: "jane@corp.com", DisplayName: "Jane", Name: Name{GivenName: "Jane", FamilyName: "Doe"},
	Emails: []Email{{Value: "jane@corp.com", Type: "work", Primary: true}}, Active: true}

func TestUser(t *testing.T) {
	t.Run("ST-SUP-RP38-LC01-T01 A person of each large directory is read, and a body that is not good is refused with no value of it", func(t *testing.T) {
		t.Run("A new person of Entra and one of Okta are read, and a password and an unknown attribute reach nobody", func(t *testing.T) {
			entra := `{"schemas":["urn:ietf:params:scim:schemas:core:2.0:User","urn:ietf:params:scim:schemas:extension:enterprise:2.0:User"],"externalId":"x1","userName":"jane@corp.com",
			"active":true,"displayName":"Jane","emails":[{"primary":true,"type":"work","value":"jane@corp.com"}],"meta":{"resourceType":"User"},
			"name":{"formatted":"","familyName":"Doe","givenName":"Jane"},"roles":[],"urn:ietf:params:scim:schemas:extension:enterprise:2.0:User":{"department":"Yard"}}`
			okta := `{"schemas":["urn:ietf:params:scim:schemas:core:2.0:User"],"userName":"jane@corp.com","name":{"givenName":"Jane","familyName":"Doe"},
			"emails":[{"primary":true,"value":"jane@corp.com","type":"work"}],"displayName":"Jane","locale":"en-US","externalId":"x1","groups":[],"password":"1mz050nq","active":true}`
			want := jane
			want.ID = ""
			for name, body := range map[string]string{"Entra": entra, "Okta": okta} {
				if got, err := ParseUser([]byte(body), User{}); err != nil || !reflect.DeepEqual(got, want) {
					t.Errorf("%s: got %+v and %v", name, got, err)
				}
			}
		})
		t.Run("A replacement with no active keeps the state, and a new person with none is active", func(t *testing.T) {
			off := jane
			off.Active = false
			if got, err := ParseUser([]byte(`{"userName":"jane@corp.com"}`), off); err != nil || got.Active || got.ID != "u1" || got.DisplayName != "" || got.Emails != nil {
				t.Errorf("got %+v and %v", got, err)
			}
			if got, err := ParseUser([]byte(`{"USERNAME":"jo"}`), User{}); err != nil || !got.Active || got.UserName != "jo" {
				t.Errorf("got %+v and %v", got, err)
			}
		})
		t.Run("A body that is not good is refused, and the refusal holds no value of it", func(t *testing.T) {
			for body, want := range map[string]string{
				`[]`: InvalidSyntax, `null`: InvalidSyntax, `{"userName":"secretjane"} x`: InvalidSyntax, `{"userName":"secretjane","username":"b"}`: InvalidSyntax,
				`{"schemas":["urn:ietf:params:scim:schemas:core:2.0:Group"],"userName":"secretjane"}`: InvalidSyntax,
				`{}`: InvalidValue, `{"userName":" "}`: InvalidValue, `{"userName":7}`: InvalidValue, `{"userName":"secretjane\u0000"}`: InvalidValue,
				`{"userName":"` + strings.Repeat("secretjane", 26) + `"}`: InvalidValue,
				`{"userName":"a","active":"secretjane"}`:                  InvalidValue, `{"userName":"a","active":1}`: InvalidValue, `{"userName":"a","active":"0"}`: InvalidValue, `{"userName":"a","active":[true]}`: InvalidValue,
				`{"userName":"a","emails":[{"type":"secretjane"}]}`: InvalidValue, `{"userName":"a","name":"secretjane"}`: InvalidValue,
			} {
				_, err := ParseUser([]byte(body), User{})
				if scimType(err) != want || strings.Contains(err.Error(), "secretjane") {
					t.Errorf("%s gives %v, want %s", body, err, want)
				}
			}
		})
	})
}

func TestPatchUser(t *testing.T) {
	t.Run("ST-SUP-RP38-LC01-T02 Each form of a change of a person is read, and one that is not good is refused as a whole", func(t *testing.T) {
		with := func(change func(*User)) User {
			u := jane
			u.Emails = append([]Email(nil), jane.Emails...)
			change(&u)
			return u
		}
		off := with(func(u *User) { u.Active = false })
		for _, c := range []struct {
			name, operations string
			want             User
		}{
			{"Entra switches a person off with a text", `{"op":"Replace","path":"active","value":"False"}`, off},
			{"Entra switches a person off with a boolean", `{"op":"replace","path":"active","value":false}`, off},
			{"Okta switches a person off with no path", `{"op":"replace","value":{"active":false}}`, off},
			{"A path with the URN of the schema", `{"op":"replace","path":"urn:ietf:params:scim:schemas:core:2.0:User:active","value":false}`, off},
			{"The last of two operations counts", `{"op":"replace","path":"active","value":"True"},{"op":"replace","path":"active","value":"False"}`, off},
			{"Entra changes the work address and a name", `{"op":"Replace","path":"emails[type eq \"work\"].value","value":"jd@corp.com"},{"op":"Replace","path":"name.familyName","value":"Roe"}`,
				with(func(u *User) { u.Emails[0].Value, u.Name.FamilyName = "jd@corp.com", "Roe" })},
			{"Entra sets the address of a kind that is not there", `{"op":"Add","path":"emails[type eq \"other\"].value","value":"j@home.org"}`,
				with(func(u *User) { u.Emails = append(u.Emails, Email{Value: "j@home.org", Type: "other"}) })},
			{"Several values in one object with keys that are paths", `{"op":"replace","value":{"displayName":"J","name.givenName":"Jo","emails[type eq \"work\"].value":"jo@corp.com","urn:ietf:params:scim:schemas:extension:enterprise:2.0:User:department":"Yard"}}`,
				with(func(u *User) { u.DisplayName, u.Name.GivenName, u.Emails[0].Value = "J", "Jo", "jo@corp.com" })},
			{"An object of the name keeps the parts that it does not name", `{"op":"replace","path":"name","value":{"givenName":"Jo"}}`, with(func(u *User) { u.Name.GivenName = "Jo" })},
			{"A new primary address takes the place of the one before", `{"op":"add","path":"emails","value":[{"value":"b@corp.com","type":"other","primary":true}]}`,
				with(func(u *User) { u.Emails = []Email{{"jane@corp.com", "work", false}, {"b@corp.com", "other", true}} })},
			{"A remove of an address and of a name", `{"op":"Remove","path":"emails[type eq \"work\"]"},{"op":"remove","path":"displayName"}`, with(func(u *User) { u.Emails, u.DisplayName = []Email{}, "" })},
			{"An attribute that is not kept changes nothing", `{"op":"Add","path":"title","value":"Boss"},{"op":"remove","path":"phoneNumbers[type eq \"work\"]"},{"op":"replace","path":"password","value":"p"}`, jane},
		} {
			t.Run(c.name, func(t *testing.T) {
				before := jane.Emails[0]
				got, err := PatchUser([]byte(patchHead+c.operations+`]}`), jane)
				if err != nil || !reflect.DeepEqual(got, c.want) {
					t.Errorf("got %+v and %v, want %+v", got, err, c.want)
				}
				if jane.Emails[0] != before {
					t.Error("the person before was changed")
				}
			})
		}
		t.Run("A change that is not good is refused as a whole, above all a state that is not known", func(t *testing.T) {
			for operations, want := range map[string]string{
				`{"op":"replace","path":"active","value":"no"}`: InvalidValue, `{"op":"replace","path":"active","value":null}`: InvalidValue, `{"op":"replace","path":"active","value":0}`: InvalidValue,
				`{"op":"remove","path":"active"}`: InvalidValue, `{"op":"replace","path":"active","value":{"value":false}}`: InvalidValue, `{"op":"replace","path":"active"}`: InvalidValue,
				`{"op":"replace","value":{"active":"off"}}`: InvalidValue, `{"op":"replace","value":{"active":true,"Active":false}}`: InvalidValue, `{"op":"replace","value":false}`: InvalidValue,
				`{"op":"set","path":"active","value":false}`: InvalidSyntax, `{"path":"active","value":false}`: InvalidSyntax, `{"op":"remove"}`: NoTarget, ``: InvalidSyntax,
				`{"op":"replace","path":"id","value":"u2"}`: Mutability, `{"op":"remove","path":"userName"}`: InvalidValue, `{"op":"remove","path":"emails","value":null}`: InvalidValue,
				`{"op":"replace","path":"active x","value":false}`: InvalidPath, `{"op":"replace","path":"emails[type eq \"work\"","value":"a"}`: InvalidPath,
				`{"op":"replace","path":"emails[type ne \"work\"].value","value":"a"}`: InvalidPath, `{"op":"replace","path":"emails[display eq \"work\"].value","value":"a"}`: InvalidFilter,
			} {
				if got, err := PatchUser([]byte(patchHead+operations+`]}`), jane); scimType(err) != want {
					t.Errorf("%s gives %+v and %v, want %s", operations, got, err, want)
				}
			}
			many := strings.TrimSuffix(strings.Repeat(`{"op":"replace","path":"active","value":true},`, MaxOperations+1), ",")
			if _, err := PatchUser([]byte(patchHead+many+`]}`), jane); scimType(err) != TooMany {
				t.Errorf("got %v", err)
			}
		})
	})
}

func TestGroup(t *testing.T) {
	t.Run("ST-SUP-RP38-LC01-T03 A change of a group adds and removes only the members that it names", func(t *testing.T) {
		name := "Crew"
		for _, c := range []struct {
			name, operations string
			want             GroupChange
		}{
			{"Entra adds members", `{"op":"Add","path":"members","value":[{"$ref":null,"value":"b"},{"$ref":null,"value":"a"}]}`, GroupChange{Add: []string{"a", "b"}}},
			{"Entra removes with a list, and the others stay", `{"op":"Remove","path":"members","value":[{"$ref":null,"value":"a"}]}`, GroupChange{Remove: []string{"a"}}},
			{"A remove with an empty list removes nobody", `{"op":"Remove","path":"members","value":[]}`, GroupChange{}},
			{"Okta removes one by a filter", `{"op":"remove","path":"members[value eq \"a\"]"}`, GroupChange{Remove: []string{"a"}}},
			{"A remove of all", `{"op":"remove","path":"members"}`, GroupChange{Reset: true}},
			{"Okta replaces the members and the name", `{"op":"replace","path":"members","value":[{"value":"a"}]},{"op":"replace","value":{"id":"g","displayName":"Crew"}}`, GroupChange{DisplayName: &name, Reset: true, Add: []string{"a"}}},
			{"The last operation on a member counts", `{"op":"add","path":"members","value":[{"value":"a"},{"value":"b"}]},{"op":"remove","path":"members[value eq \"b\"]"}`,
				GroupChange{Add: []string{"a"}, Remove: []string{"b"}}},
			{"What follows a replacement changes the new list", `{"op":"replace","path":"members","value":[{"value":"a"},{"value":"b"}]},{"op":"remove","path":"members","value":[{"value":"b"}]}`,
				GroupChange{Reset: true, Add: []string{"a"}}},
			{"A new name", `{"op":"Replace","path":"displayName","value":"Crew"}`, GroupChange{DisplayName: &name}},
		} {
			t.Run(c.name, func(t *testing.T) {
				got, err := PatchGroup([]byte(patchHead + c.operations + `]}`))
				if err != nil || !reflect.DeepEqual(got, c.want) {
					t.Errorf("got %+v and %v, want %+v", got, err, c.want)
				}
			})
		}
		t.Run("A change that is not good is refused", func(t *testing.T) {
			for operations, want := range map[string]string{
				`{"op":"add","path":"members","value":[{"value":"g","type":"Group"}]}`: InvalidValue, `{"op":"add","path":"members","value":["a"]}`: InvalidValue, `{"op":"add","path":"members","value":[{}]}`: InvalidValue,
				`{"op":"remove","path":"members","value":null}`: InvalidValue, `{"op":"remove","path":"members[type eq \"User\"]"}`: InvalidPath, `{"op":"remove","path":"members[value eq \"a\"].value"}`: InvalidPath,
				`{"op":"add","path":"members[value eq \"a\"]","value":{"value":"a"}}`: InvalidPath, `{"op":"remove","path":"displayName"}`: InvalidValue,
			} {
				if got, err := PatchGroup([]byte(patchHead + operations + `]}`)); scimType(err) != want {
					t.Errorf("%s gives %+v and %v, want %s", operations, got, err, want)
				}
			}
		})
		t.Run("A new group is read, with no members too", func(t *testing.T) {
			got, err := ParseGroup([]byte(`{"schemas":["urn:ietf:params:scim:schemas:core:2.0:Group"],"externalId":"x","displayName":"Crew","meta":{"resourceType":"Group"}}`), "g")
			if err != nil || got.ID != "g" || got.DisplayName != "Crew" || got.ExternalID != "x" || len(got.Members) != 0 {
				t.Errorf("got %+v and %v", got, err)
			}
			if _, err := ParseGroup([]byte(`{"members":[]}`), ""); scimType(err) != InvalidValue {
				t.Errorf("got %v", err)
			}
		})
	})
}

func TestFilter(t *testing.T) {
	t.Run("ST-SUP-RP38-LC01-T04 A filter of a directory is read, and each other one is refused", func(t *testing.T) {
		for text, want := range map[string]Filter{
			"": nil, `userName eq "a@b.com"`: {{Attribute: "username", Value: "a@b.com"}}, `USERNAME EQ "a \"b\" and c"`: {{Attribute: "username", Value: `a "b" and c`}},
			`externalId eq "x" and active eq true`:                       {{Attribute: "externalid", Value: "x"}, {Attribute: "active", Value: "true", Bool: true}},
			`emails[type eq "work"].value eq "a@b.com"`:                  {{Attribute: "emails.type", Value: "work"}, {Attribute: "emails.value", Value: "a@b.com"}},
			`id eq "g" and members[value eq "u"]`:                        {{Attribute: "id", Value: "g"}, {Attribute: "members.value", Value: "u"}},
			`members[value eq "u"] and id eq "g"`:                        {{Attribute: "members.value", Value: "u"}, {Attribute: "id", Value: "g"}},
			`urn:ietf:params:scim:schemas:core:2.0:User:userName eq "a"`: {{Attribute: "username", Value: "a"}},
		} {
			if got, err := ParseFilter(text); err != nil || !reflect.DeepEqual(got, want) {
				t.Errorf("%s gives %+v and %v, want %+v", text, got, err, want)
			}
		}
		for _, text := range []string{`userName`, `userName eq`, `userName eq a`, `userName eq "a`, `userName co "a"`, `userName pr`, `userName eq "a" or userName eq "b"`, `not (userName eq "a")`, `(userName eq "a")`,
			`userName eq "a" and`, `userName eq "a" userName eq "b"`, `eq "a"`, `userName eq null`, `userName eq 1`, `emails[type eq "work"`, `emails[type eq "work"].value`, `emails[a[b eq "c"]]`, `userName eq "a"]`,
			strings.Repeat(`userName eq "a" and `, 6) + `userName eq "a"`, `userName eq "` + strings.Repeat("a", 3000) + `"`} {
			if got, err := ParseFilter(text); scimType(err) != InvalidFilter {
				t.Errorf("%.60s gives %+v and %v, want invalidFilter", text, got, err)
			}
		}
	})
}

func TestAnswers(t *testing.T) {
	t.Run("ST-SUP-RP38-LC02-T01 An answer, a list, an error and the documents have the form of the standard", func(t *testing.T) {
		meta := Meta{Created: time.Unix(0, 0), Changed: time.Unix(60, 0), Version: 3, Location: "https://api/scim/v2/Users/u1"}
		text := func(t *testing.T, m json.Marshaler) string {
			t.Helper()
			data, err := json.Marshal(m)
			if err != nil {
				t.Fatal(err)
			}
			return string(data)
		}
		t.Run("An answer that is read again gives the same person", func(t *testing.T) {
			got, err := ParseUser([]byte(text(t, jane.Resource(meta, Selection{}))), User{ID: "u1"})
			if err != nil || !reflect.DeepEqual(got, jane) {
				t.Errorf("got %+v and %v", got, err)
			}
		})
		t.Run("The query says what an answer has and which page it is", func(t *testing.T) {
			q, err := ParseQuery(url.Values{"filter": {`userName eq "a"`}, "startIndex": {"-4"}, "count": {"5000"}, "excludedAttributes": {"members, urn:ietf:params:scim:schemas:core:2.0:User:name.givenName"}})
			if err != nil || q.StartIndex != 1 || q.Count != MaxCount || len(q.Filter) != 1 || q.Selection.Has("members") || q.Selection.Has("name") || !q.Selection.Has("userName") {
				t.Errorf("got %+v and %v", q, err)
			}
			if got := text(t, Group{ID: "g", DisplayName: "Crew", Members: []string{"a"}}.Resource(meta, q.Selection, "https://api/Users")); strings.Contains(got, "members") {
				t.Errorf("got %s", got)
			}
			if q, err = ParseQuery(url.Values{"attributes": {"userName"}, "count": {"0"}}); err != nil || q.Count != 0 {
				t.Errorf("got %+v and %v", q, err)
			}
			if got := text(t, jane.Resource(meta, q.Selection)); got != `{"id":"u1","schemas":["urn:ietf:params:scim:schemas:core:2.0:User"],"userName":"jane@corp.com"}` {
				t.Errorf("got %s", got)
			}
			if _, err := ParseQuery(url.Values{"count": {"all"}}); scimType(err) != InvalidValue {
				t.Errorf("got %v", err)
			}
		})
		t.Run("An empty list is a list, an error has its status as a text, and a version matches as the standard says", func(t *testing.T) {
			if got := text(t, List(0, 1, nil)); got != `{"Resources":[],"itemsPerPage":0,"schemas":["urn:ietf:params:scim:api:messages:2.0:ListResponse"],"startIndex":1,"totalResults":0}` {
				t.Errorf("got %s", got)
			}
			if got := text(t, &Error{Status: 409, ScimType: Uniqueness, Detail: "taken"}); got != `{"schemas":["urn:ietf:params:scim:api:messages:2.0:Error"],"status":"409","scimType":"uniqueness","detail":"taken"}` {
				t.Errorf("got %s", got)
			}
			for header, want := range map[string]bool{"": true, "*": true, `W/"3"`: true, `"3"`: true, `W/"2", W/"3"`: true, `W/"2"`: false, `3`: false} {
				if meta.Matches(header) != want {
					t.Errorf("%s matches %t", header, !want)
				}
			}
		})
		t.Run("The three documents of the service are JSON and name no attribute that is dropped", func(t *testing.T) {
			all := text(t, Configuration("https://api"))
			for _, m := range ResourceTypes("https://api") {
				all += text(t, m)
			}
			for _, m := range Schemas("https://api") {
				all += text(t, m)
			}
			if strings.Contains(all, "phoneNumbers") || strings.Contains(all, `"password"`) || !strings.Contains(all, `"userName"`) {
				t.Error("the schemas do not say what is kept")
			}
		})
	})
}

// FuzzPatchUser holds each change to two rules: a refusal is an *Error, and a person whom no operation names active for
// is in the state of before.
func FuzzPatchUser(f *testing.F) {
	for _, operations := range []string{`{"op":"Replace","path":"active","value":"False"}`, `{"op":"replace","value":{"name.givenName":"Jo"}}`, `{"op":"Add","path":"emails[type eq \"x\"].value","value":"a"}`,
		`{"op":"remove","path":"emails[primary eq true].type"}`} {
		f.Add(patchHead + operations + `]}`)
	}
	f.Fuzz(func(t *testing.T, body string) {
		off := jane
		off.Active = false
		got, err := PatchUser([]byte(body), off)
		var fault *Error
		if err != nil && !errors.As(err, &fault) {
			t.Fatalf("the refusal %v has no answer", err)
		}
		if err == nil && got.Active && !strings.Contains(strings.ToLower(body), "active") && !strings.Contains(body, `\u`) {
			t.Fatal("a person was switched on by a change that does not name the state")
		}
		_, _ = PatchGroup([]byte(body))
		_, _ = ParseUser([]byte(body), User{})
	})
}
