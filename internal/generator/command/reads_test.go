package command

import (
	"fmt"
	"go/token"
	gotypes "go/types"
	"regexp"
	"slices"
	"sort"
	"strings"
	"testing"

	"github.com/910-software-solutions/stego/internal/localtest"
	"github.com/910-software-solutions/stego/internal/types"
	"gopkg.in/yaml.v3"
)

// readsDeclaration is the test declaration with reserve-and-charge reading Order and Charge, which it writes no more,
// and writing Reservation and Hold, whose rows go under an Order: a read-only value of Order is the parent of a Hold
// (ST-SUP-RP10-LC53). The relation order#holder goes, because the command writes no entity of the type order. The
// list open-orders reads Order, an entity of its reads (decision ST-SUP-Q257 (a)). Charge has a readable and a
// compare-only secret.
func readsDeclaration(t testing.TB) *types.ServiceDeclaration {
	t.Helper()
	svc := declaration(t)
	c := &svc.Commands[0]
	c.Writes = []string{"Reservation", "Hold"}
	c.Reads = []string{"Order", "Charge"}
	c.RelationshipsWritten = nil
	c.Lists = append(c.Lists, types.WorkerList{Name: "open-orders", Entity: "Order", Filter: []types.ListTerm{{Field: "sku", Op: types.ListEquals, Param: "sku"}}})
	// Charge also holds a readable secret api_key and a compare-only secret pin, which its view leaves out
	// (security review sec-104, E3).
	var secrets []types.Field
	if err := yaml.Unmarshal([]byte("- {name: api_key, type: string, sensitivity: secret}\n- {name: pin, type: string, sensitivity: secret, compare_only: true}\n"), &secrets); err != nil {
		t.Fatal(err)
	}
	for i := range svc.Entities {
		if svc.Entities[i].Name == "Charge" {
			svc.Entities[i].Fields = append(svc.Entities[i].Fields, secrets...)
		}
	}
	return svc
}

func TestCommandReads(t *testing.T) {
	t.Run("ST-SUP-RC32-OC31-T01 A command with reads gets a view, a read-only declaration and a reader of each read entity, and no repository of it", func(t *testing.T) {
		ctx := commandContext(t, readsDeclaration(t), commandSlot)
		files := generated(t, ctx)
		squash := func(b []byte) string { return regexp.MustCompile(`[ \t]+`).ReplaceAllString(string(b), " ") }
		contract, handlers := squash(files["commands/commands.go"]), squash(files["commands/handlers/handlers.go"])
		for _, want := range []string{
			"type OrderView struct {\n ID string\n Sku string\n}",
			"type LoadedOrderView = command.Loaded[OrderView]",
			"var OrderViewEntity = command.Must(command.NewEntity(command.EntitySpec[OrderView]{\n Name: \"Order\",\n ReadOnly: true,\n ResourceType: \"order\",\n ReadPermission: \"view\",\n ListPermission: \"view\",",
			"func OrderReader[P any](h *command.Handle[P]) (*command.Reader[OrderView], error) {\n return command.ReadRepo(h, OrderViewEntity)\n}",
			// The view of Charge keeps its pii field, and its reads are audited.
			"type ChargeView struct {\n ID string\n OrderID string\n AmountCents int64\n CardLast4 string\n}",
			"Fields: audit.Fields{\"card_last4\": audit.PII},\n PII: true,",
			"func ChargeReader[P any](h *command.Handle[P]) (*command.Reader[ChargeView], error)",
			// The list of an entity that the command reads is a list of its view, with no lock.
			"var ReserveAndChargeOpenOrders = command.Must(command.NewList(OrderViewEntity, command.ListSpec{Name: \"open-orders\",",
			"func ReserveAndChargeOpenOrdersWith(sku string) *command.List[OrderView]",
			"var reserveAndChargeDeclaredLists = command.Snapshot(ReserveAndChargeOfOrder, ReserveAndChargeOpenOrders)",
		} {
			if !strings.Contains(contract, want) {
				t.Errorf("the contract does not hold %s:\n%s", want, contract)
			}
		}
		for _, absent := range []string{"func OrderRepository", "func ChargeRepository", "type Order struct", "type Charge struct",
			"var OrderEntity", "var ChargeEntity"} {
			if strings.Contains(contract, absent) {
				t.Errorf("the contract holds %s, a write part of an entity that the command only reads:\n%s", absent, contract)
			}
		}
		// No secret of Charge is in its view type, its Select or its Scan (ST-SUP-RC32-OC31; security review sec-104, E3).
		chargeView, _, _ := strings.Cut(contract[strings.Index(contract, "type ChargeView struct"):], "}")
		chargeEntity, _, _ := strings.Cut(contract[strings.Index(contract, "var ChargeViewEntity"):], "}))")
		selectRow := chargeEntity[strings.Index(chargeEntity, "Select:"):]
		selectRow, _, _ = strings.Cut(selectRow, "\n")
		scan := chargeEntity[strings.Index(chargeEntity, "Scan:"):]
		for name, part := range map[string]string{"the view type": chargeView, "the Select": selectRow, "the Scan": scan} {
			for _, secret := range []string{"api_key", "ApiKey", "APIKey", "pin", "Pin", "sealed.", "Sealed", "Compared"} {
				if strings.Contains(part, secret) {
					t.Errorf("%s of ChargeView holds %s, a part of a secret field:\n%s", name, secret, part)
				}
			}
		}
		if !strings.Contains(selectRow, "card_last4") || !strings.Contains(scan, "&v.CardLast4") {
			t.Errorf("the Select or the Scan of ChargeView does not read card_last4:\n%s\n%s", selectRow, scan)
		}
		list := contract[strings.Index(contract, "var ReserveAndChargeOpenOrders"):]
		list, _, _ = strings.Cut(list, "}))")
		if strings.Contains(list, "Lock:") || strings.Contains(list, "FOR ") {
			t.Errorf("the list open-orders locks:\n%s", list)
		}
		for _, want := range []string{
			"Writes: []command.Declared{commands.ReservationEntity, commands.HoldEntity},\n Reads: []command.Declared{commands.OrderViewEntity, commands.ChargeViewEntity},",
		} {
			if !strings.Contains(handlers, want) {
				t.Errorf("the handlers do not hold %s:\n%s", want, handlers)
			}
		}
		if got := ContractRuntimeImports(ctx.Entities, []types.Command{readsDeclaration(t).Commands[0]}); !strings.Contains(strings.Join(got, " "), "runtime/audit") {
			t.Errorf("ContractRuntimeImports of a command that reads a pii field gives %v, with no audit package", got)
		}
	})

	t.Run("ST-SUP-RC32-OC31-T02 A fill that reads through the reader compiles, and a write of an entity that the command only reads does not compile", func(t *testing.T) {
		const head = "package %s\n\nimport (\n\t\"context\"\n\n\tcommands \"example.com/orders/out/commands\"\n)\n\n" +
			"func Run(ctx context.Context, h *commands.ReserveAndChargeHandle, id string) error {\n" +
			"\torders, err := commands.OrderReader(h)\n\tif err != nil {\n\t\treturn err\n\t}\n" +
			"\torder, err := orders.Get(ctx, id)\n\tif err != nil {\n\t\treturn err\n\t}\n" +
			"\topen, err := orders.List(ctx, commands.ReserveAndChargeOpenOrdersWith(order.Value().Sku), 10)\n\tif err != nil {\n\t\treturn err\n\t}\n" +
			"\t_ = open\n%s\treturn nil\n}\n"
		cases := []struct{ pkg, body, refusal string }{
			// A read-only value of Order is the parent of a new Hold (ST-SUP-RP10-LC53).
			{"good", "\tholds, err := commands.HoldRepository(h)\n\tif err != nil {\n\t\treturn err\n\t}\n" +
				"\tif _, err := holds.Create(ctx, commands.Hold{OrderID: order.ID()}, order); err != nil {\n\t\treturn err\n\t}\n" +
				"\tcharges, err := commands.ChargeReader(h)\n\tif err != nil {\n\t\treturn err\n\t}\n" +
				"\tcharge, err := charges.Get(ctx, id)\n\tif err != nil {\n\t\treturn err\n\t}\n\t_ = charge.Value().CardLast4\n", ""},
			{"repository", "\tif _, err := commands.OrderRepository(h); err != nil {\n\t\treturn err\n\t}\n", "undefined: commands.OrderRepository"},
			{"create", "\tif _, err := orders.Create(ctx, order.Value()); err != nil {\n\t\treturn err\n\t}\n", "orders.Create undefined"},
			{"update", "\tif _, err := orders.Update(ctx, order, order.Value()); err != nil {\n\t\treturn err\n\t}\n", "orders.Update undefined"},
			{"delete", "\tif err := orders.Delete(ctx, order); err != nil {\n\t\treturn err\n\t}\n", "orders.Delete undefined"},
			{"lock", "\tif _, err := orders.GetForUpdate(ctx, id); err != nil {\n\t\treturn err\n\t}\n", "orders.GetForUpdate undefined"},
			{"listlock", "\tif _, err := orders.ListForUpdate(ctx, commands.ReserveAndChargeOpenOrders, 10); err != nil {\n\t\treturn err\n\t}\n", "orders.ListForUpdate undefined"},
			{"entity", "\tif _, err := commands.HoldRepository(h); err != nil {\n\t\treturn err\n\t}\n\t_ = commands.OrderEntity\n", "undefined: commands.OrderEntity"},
		}
		// The fill of reserve-and-charge, which the handlers import, reads an order through its reader.
		extra := map[string][]byte{"fills/reserve-and-charge/fill.go": []byte("package reservecharge\n\nimport (\n\t\"context\"\n\n\tcommands \"example.com/orders/out/commands\"\n)\n\n" +
			"func New() commands.ReserveAndChargeFill {\n\treturn func(ctx context.Context, request *commands.ReserveAndChargeRequest, h *commands.ReserveAndChargeHandle) (*commands.ReserveAndChargeResponse, error) {\n" +
			"\t\torders, err := commands.OrderReader(h)\n\t\tif err != nil {\n\t\t\treturn nil, err\n\t\t}\n\t\tif _, err := orders.Get(ctx, request.OrderId); err != nil {\n\t\t\treturn nil, err\n\t\t}\n" +
			"\t\treturn &commands.ReserveAndChargeResponse{}, nil\n\t}\n}\n")}
		for _, c := range cases {
			extra["fills/"+c.pkg+"/fill.go"] = []byte(fmt.Sprintf(head, c.pkg, c.body))
		}
		p := newProject(t, commandContext(t, readsDeclaration(t), commandSlot), extra)
		for _, c := range cases {
			output, err := p.goCommand("build", "-trimpath", localtest.FixtureSymbols, "./fills/"+c.pkg)
			switch {
			case c.refusal == "" && err != nil:
				t.Errorf("%s: go build gave %v:\n%s", c.pkg, err, output)
			case c.refusal != "" && (err == nil || !strings.Contains(output, c.refusal)):
				t.Errorf("%s: go build gave %v, want the refusal %q:\n%s", c.pkg, err, c.refusal, output)
			}
		}
		// The reader of Order has only Get and List: no method that writes, locks or reveals.
		fset := token.NewFileSet()
		pkg, err := exportImporter(t, p, fset, "./out/commands").Import(testModule + "/out/commands")
		if err != nil {
			t.Fatal(err)
		}
		reader := pkg.Scope().Lookup("OrderReader").Type().(*gotypes.Signature).Results().At(0).Type()
		methods := gotypes.NewMethodSet(reader)
		var names []string
		for i := 0; i < methods.Len(); i++ {
			names = append(names, methods.At(i).Obj().Name())
		}
		sort.Strings(names)
		if got := strings.Join(names, " "); got != "Get List" {
			t.Errorf("the reader of Order has the methods %s, want Get List", got)
		}
	})

	t.Run("ST-SUP-RC32-OC31-T03 A command that names an entity in both lists, an undeclared one, or locks a list of an entity it reads is refused", func(t *testing.T) {
		for _, c := range []struct {
			name  string
			edit  func(*types.ServiceDeclaration)
			wants []string
		}{
			{"one entity in both", func(s *types.ServiceDeclaration) { s.Commands[0].Reads = append(s.Commands[0].Reads, "Hold") }, []string{"reserve-and-charge", "Hold", "both writes and reads"}},
			{"one entity twice in reads", func(s *types.ServiceDeclaration) { s.Commands[0].Reads = append(s.Commands[0].Reads, "Order") }, []string{"reserve-and-charge", "Order", "twice"}},
			{"an undeclared entity", func(s *types.ServiceDeclaration) { s.Commands[0].Reads = append(s.Commands[0].Reads, "Invoice") }, []string{"reserve-and-charge", "Invoice", "does not declare"}},
			{"a locked list of a read entity", func(s *types.ServiceDeclaration) { s.Commands[0].Lists[1].Lock = true }, []string{"open-orders", "which the command only reads"}},
			{"a list of an entity it neither writes nor reads", func(s *types.ServiceDeclaration) {
				s.Commands[0].Reads = []string{"Charge"}
			}, []string{"open-orders", "does not write or read"}},
		} {
			svc := readsDeclaration(t)
			c.edit(svc)
			_, _, err := new(Generator).Generate(commandContext(t, svc, commandSlot))
			if err == nil {
				t.Errorf("%s: the generator accepted the command", c.name)
				continue
			}
			for _, want := range c.wants {
				if !strings.Contains(err.Error(), want) {
					t.Errorf("%s: the refusal %q does not name %q", c.name, err, want)
				}
			}
		}
	})

	t.Run("ST-SUP-RC32-OC31-T04 The handle of a command on the service-level resource reads an entity of its reads as its view only", func(t *testing.T) {
		ctx := placeContext(t, func(s *types.ServiceDeclaration) {
			var customer types.Entity
			if err := yaml.Unmarshal([]byte("name: Customer\nresource_type: customer\npermissions: {read: view, list: view}\nfields:\n  - {name: name, type: string}\n"), &customer); err != nil {
				t.Fatal(err)
			}
			s.Entities = append(s.Entities, customer)
			s.Commands[0].Reads = []string{"Customer"}
		})
		ctx.Inputs["authz/schema.zed"] = []byte(placeSchema + "\ndefinition customer {\n\trelation owner: user\n\tpermission view = owner\n}\n")
		fill := []byte(strings.Replace(string(placeFill), "\t\torder, err := h.CreateOrder(", "\t\tif _, err := h.GetCustomerView(ctx, request.Sku); err != nil {\n\t\t\treturn nil, err\n\t\t}\n\t\torder, err := h.CreateOrder(", 1))
		p := newProject(t, ctx, map[string][]byte{"fills/place-order/fill.go": fill})
		p.mustGo("vet", "-trimpath", localtest.FixtureSymbols, "./...")
		fset := token.NewFileSet()
		pkg, err := exportImporter(t, p, fset, "./out/commands").Import(testModule + "/out/commands")
		if err != nil {
			t.Fatal(err)
		}
		methods := gotypes.NewMethodSet(gotypes.NewPointer(pkg.Scope().Lookup("PlaceOrderHandle").Type()))
		var names []string
		for i := 0; i < methods.Len(); i++ {
			names = append(names, methods.At(i).Obj().Name())
		}
		sort.Strings(names)
		if got, want := strings.Join(names, " "), "CreateOrder Effects GetCustomerView GetOrder Principal Probe Tenant"; got != want {
			t.Errorf("the handle of place-order has the methods %s, want %s", got, want)
		}
	})
}

func TestChildReadPermission(t *testing.T) {
	t.Run("ST-SUP-RC32-OC31-T05 The reference of a child entity names the read permission of its parent, in the written entity and in its view, and no other reference does", func(t *testing.T) {
		// Reservation, which the command writes, and Charge, which it only reads, become children of Order: no resource
		// type and a reference to Order, whose read permission is view (ST-SUP-RP10-LC13; security review sec-104, I1).
		children := func(read string, writes []string) string {
			svc := declaration(t)
			for i := range svc.Entities {
				switch svc.Entities[i].Name {
				case "Order":
					svc.Entities[i].Permissions[types.OpRead] = read
				case "Reservation", "Charge":
					svc.Entities[i].Fields[0] = types.Field{Name: "order_id", Type: types.FieldTypeRef, To: "Order"}
				}
			}
			c := &svc.Commands[0]
			c.Writes, c.Reads, c.Lists = writes, []string{"Charge"}, nil
			if !slices.Contains(writes, "Hold") {
				c.RelationshipsWritten = nil
			}
			return strings.Join(strings.Fields(string(generated(t, commandContext(t, svc, commandSlot))["commands/commands.go"])), " ")
		}
		contract := children("view", []string{"Reservation", "Order", "Hold"})
		for _, want := range []string{
			`{Entity: "Order", ResourceType: "order", ID: func(v Reservation) string { return v.OrderID }, ReadPermission: "view"}`,
			`{Entity: "Order", ResourceType: "order", ID: func(v ChargeView) string { return v.OrderID }, ReadPermission: "view"}`,
			// Hold has a resource type of its own: its reads decide its own read permission, not the one of Order.
			`{Entity: "Order", ResourceType: "order", ID: func(v Hold) string { return v.OrderID }, Permission: "reserve", Relation: "order"}`,
		} {
			if !strings.Contains(contract, want) {
				t.Errorf("the contract does not hold %s:\n%s", want, contract)
			}
		}
		// A parent whose read is public is read with no decision: its children name ReadPublic and no read permission.
		public := children(types.PermissionPublic, []string{"Reservation"})
		if strings.Contains(public, "ReadPermission: \"public\"") || !strings.Contains(public, `ID: func(v Reservation) string { return v.OrderID }, ReadPublic: true}`) {
			t.Errorf("the contract of a child of an entity with a public read does not hold the reference with ReadPublic and no read permission:\n%s", public)
		}
		if strings.Contains(contract, "ReadPublic") {
			t.Errorf("the contract of the children of an entity with the read view names ReadPublic:\n%s", contract)
		}
	})
	t.Run("ST-SUP-RC32-OC31-T06 A command that writes or reads a child of an entity with no declared read, or a child of a child, is refused", func(t *testing.T) {
		// Security review sec-105: an undeclared read of the parent is not public (L1), and a child whose references
		// reach a resource type only through another child has no parent that the runtime can decide (M1).
		for _, c := range []struct {
			name, want string
			edit       func(*types.ServiceDeclaration)
		}{
			{"a written child of Order with no read", "refers to Order (field order_id), which has the resource type order and no permissions.read", func(svc *types.ServiceDeclaration) {
				svc.Commands[0].Writes = []string{"Reservation"}
				svc.Commands[0].Reads = nil
			}},
			{"a read child of Order with no read", "refers to Order (field order_id), which has the resource type order and no permissions.read", func(svc *types.ServiceDeclaration) {
				svc.Commands[0].Writes = []string{"Hold"}
				svc.Commands[0].Reads = []string{"Charge"}
			}},
			{"a written child of a child", "refers only to entities with none (reservation_id to Reservation)", func(svc *types.ServiceDeclaration) {
				svc.Commands[0].Writes = []string{"Charge"}
				svc.Commands[0].Reads = nil
			}},
			{"a read child of a child", "refers only to entities with none (reservation_id to Reservation)", func(svc *types.ServiceDeclaration) {
				svc.Commands[0].Writes = []string{"Hold"}
				svc.Commands[0].Reads = []string{"Charge"}
			}},
		} {
			svc := declaration(t)
			grandchild := strings.Contains(c.name, "child of a child")
			for i := range svc.Entities {
				switch svc.Entities[i].Name {
				case "Order":
					if !grandchild {
						delete(svc.Entities[i].Permissions, types.OpRead)
					}
				case "Reservation":
					svc.Entities[i].Fields[0] = types.Field{Name: "order_id", Type: types.FieldTypeRef, To: "Order"}
				case "Charge":
					if grandchild {
						svc.Entities[i].Fields[0] = types.Field{Name: "reservation_id", Type: types.FieldTypeRef, To: "Reservation"}
					} else {
						svc.Entities[i].Fields[0] = types.Field{Name: "order_id", Type: types.FieldTypeRef, To: "Order"}
					}
				}
			}
			svc.Commands[0].Lists, svc.Commands[0].RelationshipsWritten = nil, nil
			c.edit(svc)
			_, _, err := new(Generator).Generate(commandContext(t, svc, commandSlot))
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Errorf("%s gave %v, want a refusal that says %q", c.name, err, c.want)
			}
		}
	})
}
