package apinames

import (
	"encoding/json"
	"slices"
	"testing"
)

var fields = Fields{
	{ID: "phone", Names: []string{"mobile", "phone"}},
	{ID: "due", Names: []string{"deadline", "due"}, Kind: Time},
	{ID: "meta", Names: []string{"details", "meta"}},
	{ID: "pin", Names: []string{"code", "pin"}, Fixed: true},
	{ID: "made", Names: []string{"created", "made"}, Ignored: true},
	{ID: "gone", Names: []string{"present"}},
}

func TestRead(t *testing.T) {
	t.Run("ST-SUP-RC20-OC73-T02 A request with both names and one value is taken as a request with one name", func(t *testing.T) {
		for _, c := range []struct{ name, body, want, unknown string }{
			{"the new name", `{"mobile":"a","x":1}`, `{"phone":"a","x":1}`, ""},
			{"the old name", `{"phone":"a"}`, `{"phone":"a"}`, ""},
			{"both names with one value", `{"phone":"a","mobile":"a"}`, `{"phone":"a"}`, ""},
			{"one instant in two zones", `{"deadline":"2026-01-01T10:00:00+01:00","due":"2026-01-01T09:00:00Z"}`, `{"due":"2026-01-01T10:00:00+01:00"}`, ""},
			{"one object in two orders", `{"details":{"a":1,"b":2},"meta":{"b":2.0,"a":1}}`, `{"meta":{"a":1,"b":2}}`, ""},
			{"null twice", `{"mobile":null,"phone":null}`, `{"phone":null}`, ""},
			{"a value that the server sets", `{"created":"a","made":"b"}`, `{"made":"a"}`, ""},
			{"an ID that is no name", `{"gone":1}`, `{}`, "gone"},
			{"a member twice", `{"mobile":"a","mobile":"b"}`, `{"mobile":"a","mobile":"b"}`, ""},
			{"no object", `[1]`, `[1]`, ""},
		} {
			read := fields.Read([]byte(c.body))
			if string(read.JSON) != c.want || read.Unknown != c.unknown || len(read.Disputed()) != 0 {
				t.Errorf("%s: got %s, unknown %q, disputed %v", c.name, read.JSON, read.Unknown, read.Disputed())
			}
		}
	})
}

func TestSettle(t *testing.T) {
	t.Run("ST-SUP-RC20-OC73-T03 A request with both names and different values takes the one that changed, and gets 400 with no change when both differ from the stored value", func(t *testing.T) {
		stored := map[string]any{"phone": "a", "due": "2026-01-01T09:00:00Z", "pin": "1"}
		for _, c := range []struct {
			name, body, want string
			refused          []string
		}{
			{"the new name changed", `{"mobile":"b","phone":"a"}`, `{"phone":"b"}`, nil},
			{"the old name changed", `{"mobile":"a","phone":"b"}`, `{"phone":"b"}`, nil},
			{"null is a change", `{"mobile":null,"phone":"a"}`, `{"phone":null}`, nil},
			{"null is the stored value", `{"details":{"a":1},"meta":null}`, `{"meta":{"a":1}}`, nil},
			{"an instant in another zone is the stored value", `{"deadline":"2026-01-01T10:00:00+01:00","due":"2027-01-01T09:00:00Z"}`, `{"due":"2027-01-01T09:00:00Z"}`, nil},
			{"both changed", `{"mobile":"b","phone":"c"}`, "", []string{"mobile", "phone"}},
			{"a secret is never compared", `{"code":"1","pin":"2"}`, "", []string{"code", "pin"}},
		} {
			read := fields.Read([]byte(c.body))
			if len(read.Disputed()) != 2 {
				t.Errorf("%s: disputed %v", c.name, read.Disputed())
			}
			got, refused, err := read.Settle(stored)
			if err != nil || string(got) != c.want || !slices.Equal(refused, c.refused) {
				t.Errorf("%s: got %s, refused %v, %v", c.name, got, refused, err)
			}
		}
	})
}

func TestAnswerAndNames(t *testing.T) {
	t.Run("ST-SUP-RC20-OC73-T01 A write under either name changes the one stored value, and each answer gives it under both names", func(t *testing.T) {
		data, err := json.Marshal(fields.Answer(map[string]any{"id": "1", "phone": "a", "gone": 9007199254740993}))
		if err != nil || string(data) != `{"id":"1","mobile":"a","phone":"a","present":9007199254740993}` {
			t.Errorf("the answer is %s, %v", data, err)
		}
		read := fields.Read([]byte(`{"phone":"a"}`))
		if read.Missing("phone") != "" || read.Missing("phone", "due") != "deadline" {
			t.Error("Missing does not find the field that the body leaves out")
		}
		two := fields.Read([]byte(`{"mobile":"a","phone":"b","code":"1","pin":"2"}`))
		if got := two.Refused(); !slices.Equal(got, []string{"code", "pin"}) {
			t.Errorf("Refused gives %v", got)
		}
		if got := two.Refused("phone"); !slices.Equal(got, []string{"mobile", "phone", "code", "pin"}) {
			t.Errorf("Refused with the key gives %v", got)
		}
		ctx := With(t.Context(), read)
		for id, want := range map[string]string{"phone": "phone", "due": "deadline", "x": "x", "phone, due": "phone, deadline"} {
			if got := Name(ctx, id); got != want {
				t.Errorf("the name of %s is %s, not %s", id, got, want)
			}
		}
		if Name(t.Context(), "due") != "due" {
			t.Error("a context with no body changes a name")
		}
		if fields.ID("mobile") != "phone" || fields.ID("x") != "x" {
			t.Error("a name gives the wrong ID")
		}
	})
}
