// Package ledger generates the ledger wiring of a service on the runtime ledger,
// github.com/910-software-solutions/stego/registry/runtime/ledger (ST-SUP-RC31). It emits only what changes with the
// declaration: the settings and the account codes of each entity of kind ledger, the CHECK constraints of the
// declared transfer codes and account limits that the migration adds to the runtime ledger's DDL text, the ledger
// port that posts through the runtime ledger, the registration of the snapshot, ledger_check and expiry sweep jobs
// for controller mode, the endpoints of the declared operations and their OpenAPI document. The tables, the owner
// functions, the guard triggers, the posting with its row locks and the jobs are the runtime's, so the generator
// emits no posting SQL and no function of its own (ST-STD-RUNTIME-R05).
package ledger

import (
	"bytes"
	"crypto/sha256"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"go/format"
	"go/token"
	"path"
	"regexp"
	"slices"
	"strings"
	"text/template"
	"time"

	"github.com/910-software-solutions/stego/internal/gen"
	"github.com/910-software-solutions/stego/internal/types"
)

// The tables of the runtime ledger (ST-SUP-RP08-LC09), which every declared ledger shares, in the schema of the
// service.
var tables = []string{"accounts", "transfers", "entries", "balance_snapshots"}

const schema = "public"

// DefaultSnapshotEvery is the snapshot interval of a ledger that declares none: the entries per account between two
// balance snapshots.
const DefaultSnapshotEvery = 1000

// nameForm is the form of a transfer code, an account code and a ledger ID, which the emitted SQL holds as text
// (ST-DECL-INV86).
var nameForm = regexp.MustCompile(`^[a-z][a-z0-9_]{0,62}$`)

// floatTypes are the field types that hold a number with a fraction, which loses minor units of money.
var floatTypes = []types.FieldType{types.FieldTypeFloat, types.FieldTypeDouble, "decimal"}

var (
	//go:embed ledger.go.tmpl
	ledgerSource string
	//go:embed http.go.tmpl
	httpSource string

	ledgerTemplate = template.Must(template.New("ledger.go").Parse(ledgerSource))
	httpTemplate   = template.Must(template.New("http.go").Parse(httpSource))
)

// Generator is the generator of the ledger component.
type Generator struct{}

// MinimumGoVersion is the Go version of the runtime module.
func (*Generator) MinimumGoVersion() string { return "1.26.12" }

// ConsumedSlots is empty: the component binds no slot.
func (*Generator) ConsumedSlots() []string { return []string{} }

type plan struct {
	Package string
	// SubjectType is the type of a person in the authorization schema, as whom the endpoints read the tenant of a request.
	SubjectType string
	Ledgers     []ledgerPlan
	Routes      []routePlan
	Constraints string
}

type ledgerPlan struct {
	Entity, ID, Currency string
	Codes                []string
	TwoPhase             bool
	TimeoutNanos         int64
	SnapshotEvery        int64
	Accounts             []accountPlan
}

type accountPlan struct {
	Code, Normal, Owner string
	Hot, HasMin         bool
	Min                 int64
}

// routePlan is one endpoint: its path pattern, its handler, and the resource type and permission that the ledger
// entity states for its operation; Public is true for an operation that the entity declares public.
type routePlan struct {
	Collection, Entity, Operation, Method, Path, Pattern, Handler string
	ResourceType, Permission                                      string
	Public                                                        bool
}

// ValidateContext refuses a context that the ledger wiring cannot serve, with the same checks as Generate.
func (*Generator) ValidateContext(ctx gen.Context) error {
	_, err := read(ctx)
	return err
}

func read(ctx gen.Context) (plan, error) {
	if err := gen.ValidateGoPackageNamespace(ctx.OutputNamespace); err != nil {
		return plan{}, err
	}
	p := plan{Package: path.Base(ctx.OutputNamespace), SubjectType: "user"}
	if ctx.Authorization != nil && ctx.Authorization.SubjectFromIdentity != "" {
		p.SubjectType = ctx.Authorization.SubjectFromIdentity
	}
	// A money field is integer minor units with its currency; a float or a decimal one loses minor units
	// (ST-SUP-RC31-OC02, ST-DECL-SP09).
	for _, e := range ctx.Entities {
		for _, f := range e.Fields {
			if (f.Currency != "" || f.Type == types.FieldTypeMoney) && slices.Contains(floatTypes, f.Type) {
				return plan{}, fmt.Errorf("ledger: the field %s of the entity %s holds money as %s, which loses minor units; a money field is type money: integer minor units with its currency", f.Name, e.Name, f.Type)
			}
		}
	}
	ledgers := map[string]types.Entity{}
	ids := map[string]string{}
	for _, e := range ctx.Entities {
		if e.Kind != types.EntityKindLedger {
			continue
		}
		l, err := readLedger(e)
		if err != nil {
			return plan{}, err
		}
		if other, taken := ids[l.ID]; taken {
			return plan{}, fmt.Errorf("ledger: the ledger entities %s and %s have the one ledger ID %s", other, e.Name, l.ID)
		}
		ids[l.ID] = e.Name
		ledgers[e.Name] = e
		p.Ledgers = append(p.Ledgers, l)
	}
	if len(p.Ledgers) == 0 {
		return plan{}, errors.New("ledger: the declaration has no entity of kind ledger, so the service must not use the ledger component")
	}
	routes, err := readRoutes(ctx.Collections, ledgers)
	if err != nil {
		return plan{}, err
	}
	p.Routes = routes
	p.Constraints = constraints(p.Ledgers)
	return p, nil
}

func readLedger(e types.Entity) (ledgerPlan, error) {
	if !token.IsIdentifier(e.Name) || !token.IsExported(e.Name) {
		return ledgerPlan{}, fmt.Errorf("ledger: the ledger entity name %q is not an exported Go name", e.Name)
	}
	l := ledgerPlan{Entity: e.Name, ID: snake(e.Name)}
	if !nameForm.MatchString(l.ID) {
		return ledgerPlan{}, fmt.Errorf("ledger: the ledger entity %s gives the ledger ID %q, which is not a lower-case name of at most 63 characters", e.Name, l.ID)
	}
	s := e.Ledger
	if s == nil {
		return ledgerPlan{}, fmt.Errorf("ledger: the ledger entity %s states no ledger settings", e.Name)
	}
	// One currency for each ledger (ST-SUP-RC31-OC02, ST-DECL-INV26).
	if len(s.Currency) != 1 || !regexp.MustCompile(`^[A-Z]{3}$`).MatchString(s.Currency[0]) {
		return ledgerPlan{}, fmt.Errorf("ledger: the ledger entity %s states the currencies %v; a ledger holds one ISO 4217 currency", e.Name, []string(s.Currency))
	}
	l.Currency = s.Currency[0]
	if len(s.TransferCodes) == 0 {
		return ledgerPlan{}, fmt.Errorf("ledger: the ledger entity %s states no transfer code", e.Name)
	}
	for _, code := range s.TransferCodes {
		c := code.Name
		if !nameForm.MatchString(c) {
			return ledgerPlan{}, fmt.Errorf("ledger: the transfer code %q of the ledger entity %s is not a lower-case name", c, e.Name)
		}
		if slices.Contains(l.Codes, c) {
			return ledgerPlan{}, fmt.Errorf("ledger: the ledger entity %s states the transfer code %s twice", e.Name, c)
		}
		l.Codes = append(l.Codes, c)
	}
	l.TwoPhase = s.TwoPhase != nil && *s.TwoPhase
	switch {
	case l.TwoPhase && s.PendingTimeout == "":
		return ledgerPlan{}, fmt.Errorf("ledger: the ledger entity %s is two phase and states no pending_timeout", e.Name)
	case l.TwoPhase:
		d, err := time.ParseDuration(s.PendingTimeout)
		if err != nil || d <= 0 {
			return ledgerPlan{}, fmt.Errorf("ledger: the pending_timeout %q of the ledger entity %s is not a positive duration such as 15m", s.PendingTimeout, e.Name)
		}
		l.TimeoutNanos = int64(d)
	}
	l.SnapshotEvery = DefaultSnapshotEvery
	if s.SnapshotEvery != nil {
		if *s.SnapshotEvery < 1 {
			return ledgerPlan{}, fmt.Errorf("ledger: the snapshot_every %d of the ledger entity %s is not a positive number", *s.SnapshotEvery, e.Name)
		}
		l.SnapshotEvery = *s.SnapshotEvery
	}
	if len(s.Accounts) == 0 {
		return ledgerPlan{}, fmt.Errorf("ledger: the ledger entity %s states no account", e.Name)
	}
	seen := map[string]bool{}
	for _, a := range s.Accounts {
		if !nameForm.MatchString(a.Name) {
			return ledgerPlan{}, fmt.Errorf("ledger: the account code %q of the ledger entity %s is not a lower-case name", a.Name, e.Name)
		}
		if seen[a.Name] {
			return ledgerPlan{}, fmt.Errorf("ledger: the ledger entity %s states the account code %s twice", e.Name, a.Name)
		}
		seen[a.Name] = true
		account := accountPlan{Code: a.Name, Hot: a.Hot, Owner: a.Owner}
		switch a.Normal {
		case "debit":
			account.Normal = "rtledger.Debit"
		case "credit":
			account.Normal = "rtledger.Credit"
		default:
			return ledgerPlan{}, fmt.Errorf("ledger: the account %s of the ledger entity %s has the normal balance %q, not debit or credit", a.Name, e.Name, a.Normal)
		}
		if a.MinBalance != nil {
			switch {
			case a.Hot:
				return ledgerPlan{}, fmt.Errorf("ledger: the hot account %s of the ledger entity %s states a minimum balance; a hot account has no limit", a.Name, e.Name)
			case !a.MinBalance.Amount.Whole:
				return ledgerPlan{}, fmt.Errorf("ledger: the minimum balance %q of the account %s of the ledger entity %s is not whole minor units", a.MinBalance.Amount.Text, a.Name, e.Name)
			case a.MinBalance.Currency != "" && a.MinBalance.Currency != l.Currency:
				return ledgerPlan{}, fmt.Errorf("ledger: the minimum balance of the account %s of the ledger entity %s is in %s, not in the ledger's %s", a.Name, e.Name, a.MinBalance.Currency, l.Currency)
			}
			account.HasMin, account.Min = true, a.MinBalance.Amount.Value
		}
		l.Accounts = append(l.Accounts, account)
	}
	return l, nil
}

// snake is the ledger ID of an entity name: its words in lower case joined by underscores, such as customer_wallet
// for CustomerWallet.
func snake(name string) string {
	var b strings.Builder
	for i, r := range name {
		if r >= 'A' && r <= 'Z' {
			if i > 0 {
				b.WriteByte('_')
			}
			r += 'a' - 'A'
		}
		b.WriteRune(r)
	}
	return b.String()
}

// The endpoints of the operations of a collection over a ledger (ST-SUP-RC31-OC09), in the order of
// types.LedgerOperations.
var operationRoutes = map[types.Operation]struct{ method, suffix, handler string }{
	types.OpCreate:  {"POST", "", "createHandler"},
	types.OpPost:    {"POST", "/{id}/post", "postHandler"},
	types.OpVoid:    {"POST", "/{id}/void", "voidHandler"},
	types.OpReverse: {"POST", "/{id}/reverse", "reverseHandler"},
	types.OpRead:    {"GET", "/{id}", "readHandler"},
	types.OpList:    {"GET", "", "listHandler"},
}

var collectionName = regexp.MustCompile(`^[a-z][a-z0-9_-]{0,62}$`)

// permissionName is the form of a permission and a resource type of the authorization schema.
var permissionName = regexp.MustCompile(`^[a-z][a-z0-9_]{0,62}$`)

// pathPrefix checks the path prefix of a collection: lower-case path segments of the form of a collection name,
// the slashes at its ends ignored, such as /api/v1, so it holds no pattern syntax of the mux, such as {id}, a space,
// a dot segment or an empty segment (sec-71 F4). It gives the prefix without the slashes at its ends.
func pathPrefix(c types.Collection) (string, error) {
	prefix := strings.Trim(c.PathPrefix, "/")
	if prefix == "" {
		return "", nil
	}
	for _, segment := range strings.Split(prefix, "/") {
		if !collectionName.MatchString(segment) {
			return "", fmt.Errorf("ledger: the path prefix %q of the collection %s is not lower-case path segments such as /api/v1", c.PathPrefix, c.Name)
		}
	}
	return prefix, nil
}

// readRoutes gives the endpoints of the declared operations of each collection over a ledger, and refuses update,
// delete and every other operation on such a collection, naming the collection and the operation. Each endpoint
// decides the permission that the ledger entity states for its operation (ST-SUP-RC31-OC13), so an operation whose
// permission the entity does not state is refused too.
func readRoutes(collections []types.Collection, ledgers map[string]types.Entity) ([]routePlan, error) {
	var routes []routePlan
	for _, c := range collections {
		e, ok := ledgers[c.Entity]
		if !ok {
			continue
		}
		if !collectionName.MatchString(c.Name) {
			return nil, fmt.Errorf("ledger: the collection name %q is not a lower-case path segment", c.Name)
		}
		base := "/" + c.Name
		prefix, err := pathPrefix(c)
		if err != nil {
			return nil, err
		}
		if prefix != "" {
			base = "/" + prefix + base
		}
		for _, op := range c.Operations {
			if !slices.Contains(types.LedgerOperations, op) {
				return nil, fmt.Errorf("ledger: the collection %s over the ledger %s declares the operation %s; a ledger is append-only, so a ledger collection allows only create, post, void, reverse, read and list", c.Name, c.Entity, op)
			}
		}
		for _, op := range types.LedgerOperations {
			if !slices.Contains(c.Operations, op) {
				continue
			}
			r := operationRoutes[op]
			route := routePlan{Collection: c.Name, Entity: c.Entity, Operation: string(op), Method: r.method,
				Path: base + r.suffix, Pattern: r.method + " " + base + r.suffix, Handler: r.handler}
			switch permission := e.Permissions[op]; {
			case permission == types.PermissionPublic:
				route.Public = true
			case permission == "":
				return nil, fmt.Errorf("ledger: the collection %s declares the operation %s, whose permission the ledger entity %s does not state; each ledger endpoint decides the permission of its operation", c.Name, op, c.Entity)
			case !permissionName.MatchString(permission) || !permissionName.MatchString(e.ResourceType):
				return nil, fmt.Errorf("ledger: the ledger entity %s states the permission %q for %s on the resource type %q; each is a lower-case name of the schema", c.Entity, permission, op, e.ResourceType)
			default:
				route.ResourceType, route.Permission = e.ResourceType, permission
			}
			routes = append(routes, route)
		}
	}
	return routes, nil
}

// literal quotes s as an SQL string literal; s has the form of nameForm, so it holds no quote.
func literal(s string) string { return "'" + s + "'" }

// constraints writes the CHECK constraints that the declaration adds to the runtime ledger's tables: one on
// transfers that holds each ledger to its declared transfer codes, and on accounts one for each account code with a
// declared minimum balance, which pins that minimum (ST-SUP-RC31-OC01).
func constraints(ledgers []ledgerPlan) string {
	var b strings.Builder
	var codes []string
	for _, l := range ledgers {
		list := make([]string, len(l.Codes))
		for i, c := range l.Codes {
			list[i] = literal(c)
		}
		codes = append(codes, fmt.Sprintf("(ledger_id = %s AND code IN (%s))", literal(l.ID), strings.Join(list, ", ")))
	}
	fmt.Fprintf(&b, "ALTER TABLE %s.transfers ADD CONSTRAINT transfers_code_declared CHECK (\n  %s);\n", schema, strings.Join(codes, "\n  OR "))
	for _, l := range ledgers {
		for _, a := range l.Accounts {
			if !a.HasMin {
				continue
			}
			fmt.Fprintf(&b, "ALTER TABLE %s.accounts ADD CONSTRAINT %s CHECK (\n  ledger_id <> %s OR code <> %s OR (min_balance IS NOT NULL AND min_balance = %d));\n",
				schema, minBalanceName(l.ID, a.Code), literal(l.ID), literal(a.Code), a.Min)
		}
	}
	return b.String()
}

// maxIdentifier is the most bytes of a PostgreSQL identifier; the server cuts a longer one to this length.
const maxIdentifier = 63

// minBalanceName is the name of the CHECK constraint that pins the minimum of the account code code of the ledger
// id: accounts_<id>_<code>_min_balance when that has at most 63 bytes; else accounts_min_balance_ with the first 16
// hex digits of the SHA-256 of the ledger ID and the code, so two long codes with one long common prefix get two names
// and PostgreSQL cuts neither (sec-71 F3).
func minBalanceName(id, code string) string {
	if name := "accounts_" + id + "_" + code + "_min_balance"; len(name) <= maxIdentifier {
		return name
	}
	sum := sha256.Sum256([]byte(id + "\x00" + code))
	return "accounts_min_balance_" + hex.EncodeToString(sum[:8])
}

// Generate emits the ledger wiring package: ledger.go, http.go and openapi.json.
func (g *Generator) Generate(ctx gen.Context) ([]gen.File, *gen.Wiring, error) {
	p, err := read(ctx)
	if err != nil {
		return nil, nil, err
	}
	var files []gen.File
	for _, t := range []*template.Template{ledgerTemplate, httpTemplate} {
		var b bytes.Buffer
		if err := t.Execute(&b, p); err != nil {
			return nil, nil, fmt.Errorf("ledger: rendering %s: %w", t.Name(), err)
		}
		source, err := format.Source(b.Bytes())
		if err != nil {
			return nil, nil, fmt.Errorf("ledger: formatting %s: %w", t.Name(), err)
		}
		files = append(files, gen.File{Path: path.Join(ctx.OutputNamespace, t.Name()), Content: source})
	}
	document, err := openAPI(ctx.ServiceName, p)
	if err != nil {
		return nil, nil, err
	}
	files = append(files, gen.File{Path: path.Join(ctx.OutputNamespace, "openapi.json"), Content: document})
	if err := gen.ValidateNamespace(ctx.OutputNamespace, files); err != nil {
		return nil, nil, err
	}
	wiring := &gen.Wiring{}
	for _, name := range tables {
		// The runtime role reads the ledger tables and writes them only through the owner functions
		// (ST-SUP-RC31-OC08, ST-SUP-RP08-LC09).
		wiring.DatabaseAccess = append(wiring.DatabaseAccess, gen.DatabaseObject{Schema: schema, Name: name, Kind: "table", Privileges: []string{"SELECT"}})
		wiring.BackupObjects = append(wiring.BackupObjects, gen.BackupObject{Schema: schema, Name: name, Kind: "table"})
	}
	return files, wiring, nil
}

// openAPI writes the OpenAPI document of the ledger endpoints (ST-SUP-RC31-OC10): each amount is an integer of minor
// units with format int64, and each currency a string of three capital letters; no money schema has a number type.
func openAPI(service string, p plan) ([]byte, error) {
	ref := func(name string) map[string]any { return map[string]any{"$ref": "#/components/schemas/" + name} }
	amount := map[string]any{"type": "integer", "format": "int64", "description": "Minor units of the currency."}
	currency := map[string]any{"type": "string", "pattern": "^[A-Z]{3}$", "description": "ISO 4217 code."}
	text := map[string]any{"type": "string"}
	schemas := map[string]any{
		"Entry": map[string]any{"type": "object", "required": []string{"account", "side", "amount", "currency"},
			"additionalProperties": false, "properties": map[string]any{
				"account": text, "side": map[string]any{"type": "string", "enum": []string{"debit", "credit"}},
				"amount": amount, "currency": currency}},
		"CreateTransfer": map[string]any{"type": "object", "required": []string{"idempotency_key", "code", "entries"},
			"additionalProperties": false, "properties": map[string]any{
				"idempotency_key": text, "code": text, "pending": map[string]any{"type": "boolean"},
				"effective_at": map[string]any{"type": "string", "format": "date-time"},
				"entries":      map[string]any{"type": "array", "minItems": 2, "items": ref("Entry")}}},
		"Settle": map[string]any{"type": "object", "required": []string{"idempotency_key"}, "additionalProperties": false,
			"properties": map[string]any{"idempotency_key": text, "amount": amount, "currency": currency}},
		"Transfer": map[string]any{"type": "object", "required": []string{"id", "kind", "code", "amount", "currency", "status", "entries"},
			"properties": map[string]any{
				"id": map[string]any{"type": "string", "format": "uuid"}, "kind": text, "code": text,
				"amount": amount, "currency": currency, "status": text,
				"pending_id": text, "reverses": text, "reversed_by": text,
				"expires_at":   map[string]any{"type": "string", "format": "date-time"},
				"effective_at": map[string]any{"type": "string", "format": "date-time"},
				"posted_at":    map[string]any{"type": "string", "format": "date-time"},
				"entries":      map[string]any{"type": "array", "items": ref("Entry")},
				"replayed":     map[string]any{"type": "boolean"}}},
		"TransferPage": map[string]any{"type": "object", "required": []string{"items"},
			"properties": map[string]any{"items": map[string]any{"type": "array", "items": ref("Transfer")}}},
		"Problem": map[string]any{"type": "object", "properties": map[string]any{
			"status": map[string]any{"type": "integer"}, "title": text, "detail": text}},
	}
	answer := func(schema string) map[string]any {
		return map[string]any{"content": map[string]any{"application/json": map[string]any{"schema": ref(schema)}}}
	}
	problem := map[string]any{"description": "Refused.", "content": map[string]any{"application/problem+json": map[string]any{"schema": ref("Problem")}}}
	idParameter := []any{map[string]any{"name": "id", "in": "path", "required": true, "schema": map[string]any{"type": "string", "format": "uuid"}}}
	paths := map[string]map[string]any{}
	for _, r := range p.Routes {
		op := map[string]any{"operationId": r.Operation + "_" + strings.ReplaceAll(r.Collection, "-", "_"),
			"responses": map[string]any{"400": problem, "401": problem, "404": problem, "409": problem, "422": problem}}
		responses := op["responses"].(map[string]any)
		switch r.Operation {
		case string(types.OpCreate):
			op["requestBody"] = map[string]any{"required": true, "content": map[string]any{"application/json": map[string]any{"schema": ref("CreateTransfer")}}}
			responses["201"] = merge(answer("Transfer"), "The transfer, or the pending transfer.")
			responses["200"] = merge(answer("Transfer"), "The transfer of an earlier request with the same key and body.")
		case string(types.OpPost), string(types.OpVoid), string(types.OpReverse):
			op["parameters"] = idParameter
			op["requestBody"] = map[string]any{"required": true, "content": map[string]any{"application/json": map[string]any{"schema": ref("Settle")}}}
			responses["201"] = merge(answer("Transfer"), "The new transfer row that names the transfer of the path.")
			responses["200"] = merge(answer("Transfer"), "The transfer row of an earlier request with the same key and body.")
		case string(types.OpRead):
			op["parameters"] = idParameter
			responses["200"] = merge(answer("Transfer"), "The transfer with its entries.")
		case string(types.OpList):
			op["parameters"] = []any{map[string]any{"name": "after", "in": "query", "schema": map[string]any{"type": "string", "format": "uuid"}}}
			responses["200"] = merge(answer("TransferPage"), "A page of the transfers, the oldest first.")
		}
		if paths[r.Path] == nil {
			paths[r.Path] = map[string]any{}
		}
		paths[r.Path][strings.ToLower(r.Method)] = op
	}
	document := map[string]any{
		"openapi":    "3.1.0",
		"info":       map[string]any{"title": service + " ledger", "version": "1"},
		"paths":      paths,
		"components": map[string]any{"schemas": schemas},
	}
	out, err := json.MarshalIndent(document, "", "  ")
	if err != nil {
		return nil, fmt.Errorf("ledger: the OpenAPI document: %w", err)
	}
	return append(out, '\n'), nil
}

func merge(m map[string]any, description string) map[string]any {
	m["description"] = description
	return m
}
