package command

import (
	"strings"
	"testing"

	"github.com/910-software-solutions/stego/internal/gen"
	"github.com/910-software-solutions/stego/internal/types"
)

// filesProto has the members that name a file of a request, and the members that cannot.
var filesProto = strings.Replace(ordersProto, "  string card_last4 = 5;\n}\n", `  string card_last4 = 5;
  string cover = 6;
  repeated string scans = 7;
  repeated Line lines = 8;
  Line first = 9;
  map<string, Line> by_name = 10;
  string note = 11 [debug_redact = true];
}

// Line is one line of the order.
message Line {
  string photo_file = 1;
  repeated string more = 2;
}
`, 1)

// filesContext is the context of the test service whose command takes files at the members, and whose Reservation has
// a file field.
func filesContext(t *testing.T, members ...string) gen.Context {
	t.Helper()
	svc := declaration(t)
	for i := range svc.Entities {
		if svc.Entities[i].Name == "Reservation" {
			svc.Entities[i].Fields = append(svc.Entities[i].Fields, types.Field{Name: "photo", Type: types.FieldTypeFile, MediaTypes: types.MediaTypes{"image/png"}})
		}
	}
	svc.Commands[0].Files = &types.CommandFiles{Members: members}
	ctx := commandContext(t, svc, commandSlot)
	ctx.Inputs["proto/orders.proto"] = []byte(filesProto)
	return ctx
}

func TestCommandFileMembers(t *testing.T) {
	t.Run("ST-SUP-RC20-OC66-T07 The generated command reads the names of its files at each declared member, also in a list and in each message of a list", func(t *testing.T) {
		var all strings.Builder
		for path, data := range generated(t, filesContext(t, "cover", "scans", "lines.photoFile", "lines.more", "first.photo_file")) {
			if strings.HasSuffix(path, ".go") {
				all.Write(data)
			}
		}
		for _, want := range []string{
			"Count: 100,", "Bytes: 4194304,",
			"names = append(names, request.GetCover())",
			"names = append(names, request.GetScans()...)",
			"for _, v0 := range request.GetLines() {",
			"names = append(names, v0.GetPhotoFile())",
			"names = append(names, v0.GetMore()...)",
			"names = append(names, request.GetFirst().GetPhotoFile())",
		} {
			if !strings.Contains(strings.Join(strings.Fields(all.String()), " "), strings.Join(strings.Fields(want), " ")) {
				t.Errorf("the generated code holds no %s", want)
			}
		}
	})
	t.Run("ST-SUP-RC20-OC66-T08 A member that is not there, not a string, a map, marked secret or below no message stops the generation with its name", func(t *testing.T) {
		for _, c := range []struct{ member, want string }{
			{"picture", "has no member picture"},
			{"lines.picture", "has no member picture"},
			{"qty", "the member qty of ReserveAndChargeRequest is not a string"},
			{"lines", "the member lines of ReserveAndChargeRequest is not a string"},
			{"cover.name", "the member cover of ReserveAndChargeRequest is not a message"},
			{"byName", "the member byName of ReserveAndChargeRequest is a map"},
			{"byName.photoFile", "the member byName of ReserveAndChargeRequest is a map"},
			{"note", "the member note of ReserveAndChargeRequest is marked debug_redact"},
		} {
			_, _, err := new(Generator).Generate(filesContext(t, c.member))
			if err == nil || !strings.Contains(err.Error(), c.want) || !strings.Contains(err.Error(), "reserve-and-charge") {
				t.Errorf("the member %s gives the error %v, want the command and %q", c.member, err, c.want)
			}
		}
	})
}
