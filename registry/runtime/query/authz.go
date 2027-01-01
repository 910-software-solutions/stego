package query

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"math"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/910-software-solutions/stego/registry/runtime/audit"
	"github.com/910-software-solutions/stego/registry/runtime/authz"
	"github.com/910-software-solutions/stego/registry/runtime/otel"
	"github.com/910-software-solutions/stego/registry/runtime/tenant"

	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/metric"
)

// errForeignValue is the error of a call that takes a loaded value that this handle did not load.
var errForeignValue = errors.New("query: the value was not loaded through this handle")

// Authz is the authorization part of a query handle (ST-SUP-RP11-LC05). It decides only through the authorization
// runtime's handle, which is bound to the same transaction, tenant and principal: each decision has the principal as
// subject and runs at the consistency floor of ST-SUP-RP06-LC09, read through the bound transaction. It offers no
// other decision path, no bypass and no relationship write.
type Authz struct {
	core *core
}

// Evaluate decides action on the resource of a value that this handle loaded, with the row token that the read
// stored in it, so a fill cannot give a token of its own. A deny is false with a nil error. An entity with no
// resource type is not protected and is refused here, since it has no permission to decide.
func (a *Authz) Evaluate(ctx context.Context, action string, value LoadedValue) (bool, error) {
	c := a.core
	if err := c.life.enter(); err != nil {
		return false, err
	}
	defer c.life.leave()
	origin, e, id, token := rowOf(value)
	if origin != c || e == nil {
		return false, errForeignValue
	}
	if e.spec.ResourceType == "" {
		return false, errors.New("query: the entity " + e.spec.Name + " has no resource type to decide on")
	}
	resource, err := c.resource(e, id)
	if err != nil {
		return false, err
	}
	result, err := c.authz.Evaluate(ctx, action, resource, token, nil)
	if err != nil {
		return false, err
	}
	c.decide(result.Allowed)
	return result.Allowed, nil
}

// decide records a decision that gives a guest an answer: an allow on a row, and a list or a search of a protected
// entity, which is decided row by row also when it holds none.
func (c *core) decide(gives bool) {
	if gives {
		c.decided.Store(true)
	}
}

// nothingDecided reports whether the fill of a guest answers although no decision of the query gave it an answer, such as
// from a read whose refusal it dropped, a cache or another service. The guest gets not found (ST-SUP-RP11-LC31), as in a
// command (ST-SUP-RP10-LC78).
func (c *core) nothingDecided() bool { return c.principal.IsGuest() && !c.decided.Load() }

// resource is the resource at the provider of the row id of entity e in the handle's tenant: its ID is the
// tenant-qualified form that the authorization runtime builds (ST-SUP-RP06-LC22, ST-SUP-RC29-OC22).
func (c *core) resource(e *entity, id string) (authz.Resource, error) {
	return authz.NewResource(c.tenant, e.spec.ResourceType, id)
}

// allowRead decides the read permission that the entity declares on the row id, whose token is token, at the floor
// (ST-SUP-RP11-LC06). An entity with no resource type is not protected, and its rows need no decision; a guest reads none
// of them (hiddenFromGuest).
func (c *core) allowRead(ctx context.Context, e *entity, id string, token authz.Token) (bool, error) {
	if e.spec.ResourceType == "" {
		return !c.hiddenFromGuest(e), nil
	}
	resource, err := c.resource(e, id)
	if err != nil {
		return false, err
	}
	result, err := c.authz.Evaluate(ctx, e.spec.ReadPermission, resource, token, nil)
	if err != nil {
		return false, err
	}
	c.decide(result.Allowed)
	return result.Allowed, nil
}

// hiddenFromGuest reports whether no read of e decides a permission and the principal is a guest, who then reads no row
// of e; only the link by which a generated handler checks the path of a row stays readable (ST-SUP-RP11-LC31).
func (c *core) hiddenFromGuest(e *entity) bool {
	return c.principal.IsGuest() && e.spec.ResourceType == "" && !e.spec.Link
}

// Cursor is the position of a list: the zero Cursor is its start, and a ListResult gives the next one. A list in an
// order of declared fields holds the position of each order field too, and the order it is of (ST-SUP-RP11-LC18).
type Cursor struct {
	after   string
	started bool
	// order is the text form of the order of the list, and values the encoded position of each order field, in that
	// order (encodePosition).
	order  string
	values string
	// filter is the digest of the filter of the list (filterDigest), so a cursor is refused for another filter
	// (ST-SUP-RP11-LC20).
	filter string
}

// ListRequest is one page of a list: at most Limit allowed values after the cursor. A Limit of 0 is 100; the most
// is 1000. Order is the order of the list: the declared fields that the query gives, each ascending or descending,
// and then the key, ascending, as the last tie-breaker; an empty Order is the order of the key (ST-SUP-RP11-LC18).
type ListRequest struct {
	Limit int
	After Cursor
	Order []OrderBy
	// Where keeps only the rows whose declared fields equal the given values, or start with them for a prefix
	// condition, all of them (ST-SUP-RP11-LC20, ST-SUP-RP11-LC25). Each field is a column of the entity's Spec and
	// each value goes to the statement as a parameter, never as text.
	Where []Equal
}

// Equal is one condition of the filter of a list: the column Field of the entity's Spec equals Value. Value is a
// string, a bool, an int, int32 or int64, or a float64; NULL matches no condition.
//
// With Prefix true the condition is a prefix condition (ST-SUP-RP11-LC25): Value is a text that is not empty, and
// the column, in lower case, starts with it in lower case. Each character of the text, a \, % and _ too, matches only
// itself. The column is a text column with a prefix index: List refuses a prefix condition on a column that
// Spec.Types does not declare ColumnText, also when the entity declares no types (security review sec-73, L1), or
// that Spec.Prefixed does not name (decision on the security review sec-73, M2).
type Equal struct {
	Field  string
	Value  any
	Prefix bool
}

// MaxFilter is the most conditions of the filter of a list.
const MaxFilter = 8

// checkFilter refuses, before any row is read, a filter of more than MaxFilter conditions, a field that the entity
// does not declare or that the filter names twice, a field out of the search (ST-SUP-RP11-LC24), and a value of
// another type (ST-SUP-RP11-LC20). Its error names the field and not the value.
func (e *entity) checkFilter(where []Equal) error {
	if len(where) > MaxFilter {
		return fmt.Errorf("%w: a list of %s filters on at most %d fields", ErrBadRequest, e.spec.Name, MaxFilter)
	}
	seen := map[string]bool{}
	for _, w := range where {
		if !slices.Contains(e.spec.Columns, w.Field) || seen[w.Field] || e.spec.Fields[w.Field] != "" {
			return fmt.Errorf("%w: the entity %s declares no filter field %q that is not pii or secret, or the filter names it twice", ErrBadRequest, e.spec.Name, w.Field)
		}
		if slices.Contains(e.spec.Unsearched, w.Field) {
			return fmt.Errorf("%w: the field %s of %s is out of the search, and a list does not filter on it", ErrBadRequest, w.Field, e.spec.Name)
		}
		seen[w.Field] = true
		if w.Prefix {
			v, ok := w.Value.(string)
			if !ok || v == "" || e.spec.Types[w.Field] != ColumnText || !slices.Contains(e.spec.Prefixed, w.Field) {
				return fmt.Errorf("%w: the prefix condition on the field %s of %s needs a text field with a prefix index and a text that is not empty", ErrBadRequest, w.Field, e.spec.Name)
			}
		}
		switch v := w.Value.(type) {
		case string:
			if strings.ContainsRune(v, 0) {
				return fmt.Errorf("%w: the filter value of the field %s of %s holds a NUL", ErrBadRequest, w.Field, e.spec.Name)
			}
		case bool, int, int32, int64, float64:
		default:
			return fmt.Errorf("%w: the filter value of the field %s of %s has a type that a filter does not take", ErrBadRequest, w.Field, e.spec.Name)
		}
	}
	return nil
}

// filterDigest is the text that a cursor holds of a filter: a SHA-256 digest of its conditions in field order, each
// with the type and the value, so that a cursor of one filter is refused for another, and the cursor stays short.
func filterDigest(where []Equal) string {
	if len(where) == 0 {
		return ""
	}
	sorted := slices.Clone(where)
	slices.SortFunc(sorted, func(a, b Equal) int { return strings.Compare(a.Field, b.Field) })
	h := sha256.New()
	for _, w := range sorted {
		// A prefix condition starts with ^, and an equal one with a digit, so the two never give one digest
		// (ST-SUP-RP11-LC25); the digest of an equal filter is the one of the versions before the prefix.
		if w.Prefix {
			h.Write([]byte("^"))
		}
		fmt.Fprintf(h, "%d:%s%d:%T%d:%v", len(w.Field), w.Field, len(fmt.Sprintf("%T", w.Value)), w.Value, len(fmt.Sprint(w.Value)), w.Value)
	}
	return hex.EncodeToString(h.Sum(nil))
}

// padKey is the key of the resource of the padding decision of a list call that read no row: no row has it.
const padKey = "00000000-0000-0000-0000-000000000000"

// filterSQL gives the predicate of a filter, " AND field = $n" for each condition, with its parameters numbered from
// first, and the values; with keys that are not nil, also " AND key = ANY($n)", so only the rows of those keys are
// read (ST-SUP-RP11-LC20). A column of Collated is compared in the C collation (compared). A prefix condition is prefixCondition, a range of the lower-case copy of the column with
// the text as its parameter (ST-SUP-RP11-LC25): no SQL is made of the text.
func (e *entity) filterSQL(where []Equal, keys []string, first int) (string, []any) {
	var b strings.Builder
	args := make([]any, 0, len(where)+1)
	for i, w := range where {
		if w.Prefix {
			text, _ := w.Value.(string)
			b.WriteString(prefixCondition(LowerColumn(w.Field), first+i, text))
			args = append(args, text)
			continue
		}
		fmt.Fprintf(&b, " AND %s = $%d", e.compared(w.Field), first+i)
		args = append(args, w.Value)
	}
	if keys != nil {
		fmt.Fprintf(&b, " AND %s = ANY($%d)", e.spec.Key, first+len(where))
		args = append(args, keys)
	}
	return b.String(), args
}

// collateC is the clause that compares a text in the C collation, which is the order of the code points: one
// comparison costs about the same for each text, while a comparison of a glibc locale can cost seconds for long
// texts of rare characters. Each part is named with its schema pg_catalog.
const collateC = ` COLLATE pg_catalog."C"`

// compared gives the column as a list compares it: with collateC for a column of Collated, and as it is for every
// other column, as the key and a column that is not text take no collation.
func (e *entity) compared(column string) string {
	if slices.Contains(e.spec.Collated, column) {
		return column + collateC
	}
	return column
}

// tenantSQL gives the tenant predicate of a list statement, " WHERE tenant_id = $1". For an entity whose search
// indexes are in the C collation (CodePoint) it also gives " AND tenant_id COLLATE pg_catalog."C" = $1": the plain
// predicate is in the default collation of the primary key and of the row-level security policy, and the second
// one lets the planner use a search index that leads with the tenant column in the C collation.
func (e *entity) tenantSQL() string {
	if e.spec.CodePoint {
		return " WHERE " + TenantColumn + " = $1 AND " + TenantColumn + collateC + " = $1"
	}
	return " WHERE " + TenantColumn + " = $1"
}

// prefixCondition gives the predicate of a prefix condition on the lower-case copy of a column, copy, whose text is
// the parameter n (ST-SUP-RP11-LC25; decision on the security review sec-73, M2): the copy, the stored generated
// column lower(column) of the C collation (LowerColumn), lies in the range from lower($n) up to the least text that
// is greater than every text that starts with lower($n), each bound in the C collation. The C collation compares
// UTF-8 bytes, which is the order of the code points, so the texts that start with a prefix p are those from p up
// to, and not including, p with its last character one code point higher, after each U+10FFFF at its end is cut
// off: no character follows U+10FFFF, and one more of them only makes the text longer. The code point after U+D7FF
// is U+E000, as no text holds a surrogate. A text of U+10FFFF characters alone has no such bound, and every text
// from it on starts with it, so the predicate is the lower bound alone. The bounds hold no column and the operators
// >= and < of text are leakproof (text_ge, text_lt), so under row-level security the planner takes the range as the
// condition of the index of the tenant column and the copy, while lower(column) or LIKE, which are not leakproof,
// would read every row of the tenant. Each function, operator, type and collation is named with its schema, so no
// object of another schema on the search path takes its place (security review sec-73, I1). lower of the
// parameter runs in the database, with the same case mapping as the copy.
func prefixCondition(copy string, n int, text string) string {
	lower := fmt.Sprintf("pg_catalog.lower($%d::pg_catalog.text)", n)
	condition := fmt.Sprintf(" AND %s OPERATOR(pg_catalog.>=) (%s COLLATE pg_catalog.\"C\")", copy, lower)
	if strings.Trim(text, maxRune) == "" {
		return condition
	}
	trimmed := fmt.Sprintf("pg_catalog.rtrim(%s, pg_catalog.chr(1114111))", lower)
	last := fmt.Sprintf("pg_catalog.ascii(pg_catalog.right(%s, 1))", trimmed)
	next := fmt.Sprintf("(%[1]s OPERATOR(pg_catalog.+) (1 OPERATOR(pg_catalog.+) (pg_catalog.int4(%[1]s OPERATOR(pg_catalog.=) 55295) OPERATOR(pg_catalog.*) 2048)))", last)
	return condition + fmt.Sprintf(" AND %s OPERATOR(pg_catalog.<) ((pg_catalog.left(%s, -1) OPERATOR(pg_catalog.||) pg_catalog.chr(%s)) COLLATE pg_catalog.\"C\")", copy, trimmed, next)
}

// maxRune is U+10FFFF, the last code point, which lower keeps as it is.
const maxRune = "\U0010FFFF"

// LowerColumn gives the name of the lower-case copy of a column, as the generator names it (ST-SUP-RC01-OC55):
// <column>_lower, or, when that is longer than 63 bytes, its first 46 bytes, an underscore and the first 16
// hexadecimal digits of its SHA-256 digest. The schema check names the copy so too (manifest.LowerColumn).
func LowerColumn(column string) string {
	n := column + "_lower"
	if len(n) <= 63 {
		return n
	}
	sum := sha256.Sum256([]byte(n))
	return n[:46] + "_" + hex.EncodeToString(sum[:8])
}

// MaxSearchKeys is the most keys that a list of an entity of small expected cardinality takes from the
// resource search (ST-SUP-RP11-LC20).
const MaxSearchKeys = 10000

// MaxForeignResults is the most results of other tenants that a list of an entity of small expected cardinality reads
// from the resource search before it pages the table (ST-SUP-RP11-LC20).
const MaxForeignResults = authz.MaxSearchDropped

// ErrTooManyKeys is the error of a list of an entity of small expected cardinality whose resource search
// gives more than MaxSearchKeys keys: the entity is not small, and the list fails closed (ST-SUP-RP11-LC20).
var ErrTooManyKeys = errors.New("query: the resource search gives more keys than an entity of small expected cardinality may have")

// MaxGuestForeignResults is the most results of other tenants that a list of a guest reads in the resource search. It is
// larger than MaxForeignResults, because a guest of many tenants has no other way to a list: theirs never pages the table
// (ST-SUP-RP11-LC31). It is no larger, because each page of a search costs the provider more the more results there are:
// with this bound a list holds its place for about a second.
const MaxGuestForeignResults = 2 * MaxForeignResults

// ErrGuestList is the error of a list of a guest who may view more than MaxSearchKeys rows of the entity in the tenant, or
// whose search read MaxGuestForeignResults results of other tenants before its end. The caller gets 422 with the code
// ErrorCodeGuestList, and reads each row by its key.
var ErrGuestList = errors.New("query: the guest may view too many rows for a list")

// ErrorCodeGuestList is the fixed code of the answer of ErrGuestList.
const ErrorCodeGuestList = "share.list_too_large"

// overBound is the warning of a list over MaxSearchKeys: at most one log line in each overBoundEvery, which counts
// the lists over the bound since the last line, so a caller who repeats such a list cannot flood the log.
var overBound = &boundWarning{every: overBoundEvery, now: time.Now}

// overBoundEvery is the shortest time between two warnings of a list over MaxSearchKeys.
const overBoundEvery = time.Minute

// boundWarning logs a list over the bound at most once in each period every, with the count of lists since the
// last line.
type boundWarning struct {
	mu    sync.Mutex
	every time.Duration
	now   func() time.Time
	last  time.Time
	count int
}

func (b *boundWarning) warn(ctx context.Context, entity string) {
	b.mu.Lock()
	b.count++
	now := b.now()
	if !b.last.IsZero() && now.Sub(b.last) < b.every {
		b.mu.Unlock()
		return
	}
	count := b.count
	b.last, b.count = now, 0
	b.mu.Unlock()
	slog.WarnContext(ctx, "query: an entity of small expected cardinality has more visible rows than the bound; declare it large", otel.SlogEventKey, "query.cardinality.exceeded",
		"entity", entity, "bound", MaxSearchKeys, "lists", count)
}

// searchKeys gives every key that the resource search gives for the list permission, page by page, each key once: a
// provider can give a resource one time for each way in which the principal reaches it. It refuses more
// than MaxSearchKeys with ErrTooManyKeys, which it logs with the entity and the bound so that an operator sees a
// wrong cardinality declaration.
//
// The provider cannot search one tenant only, so it also gives what the principal reaches in other tenants. When the
// search read MaxForeignResults of those and has not ended, searchKeys gives no keys (nil), and the list pages the
// table, as for an entity of large expected cardinality; it counts the list in query.list.search_abandoned.
//
// A list of a guest never pages the table, because the pages would tell how many rows of the tenant they may not view. Over
// MaxSearchKeys or MaxGuestForeignResults it fails with ErrGuestList (ST-SUP-RP11-LC31).
//
// Each page after the first one needs the place of a long search (searchPlace), which the search holds until it ends, and
// so does the first page when the last search of the list was long. It tells whether the search had more than one page:
// between its first page and its end a removal can land, so the list decides the rows of such a search again.
func (r *Repository[T]) searchKeys(ctx context.Context) ([]string, bool, error) {
	c := r.core
	e := &r.entity.e
	keys, seen, foreign := []string{}, map[string]bool{}, 0
	guest := c.principal.IsGuest()
	var token authz.PageToken
	place := func() {}
	defer func() { place() }()
	list := longList{person: personOf(c.principal), entity: e.spec.Name}
	for page, known := 1, c.longLists.known(list); ; page++ {
		if page == 1 && known || page == 2 && !known {
			give, err := c.searchPlace(ctx, e)
			if err != nil {
				return nil, false, err
			}
			place = give
		}
		// Each step reads one page of the provider, so a search of other tenants' rows alone comes back here too.
		found, err := c.authz.Search(ctx, r.permission(), e.spec.ResourceType, nil, authz.Page{Token: token, Limit: MaxLimit, Single: true})
		if page == 1 {
			c.longLists.set(list, err != nil && !errors.Is(err, authz.ErrNoSearch) || ctx.Err() != nil || !found.Next.IsZero())
		}
		if errors.Is(err, authz.ErrNoSearch) {
			return nil, false, err
		}
		if err != nil {
			return nil, false, undecided(ctx, e.spec.Name, err)
		}
		foreign += found.Dropped
		for _, key := range found.Keys {
			if !seen[key] {
				seen[key] = true
				keys = append(keys, key)
			}
		}
		if guest && (len(keys) > MaxSearchKeys || foreign >= MaxGuestForeignResults && !found.Next.IsZero()) {
			c.countOverBound(ctx, e)
			return nil, false, fmt.Errorf("%w: the entity %s", ErrGuestList, e.spec.Name)
		}
		if len(keys) > MaxSearchKeys {
			overBound.warn(ctx, e.spec.Name)
			c.countOverBound(ctx, e)
			return nil, false, fmt.Errorf("%w: the entity %s, more than %d keys", ErrTooManyKeys, e.spec.Name, MaxSearchKeys)
		}
		if found.Next.IsZero() {
			return keys, page > 1, nil
		}
		if foreign >= MaxForeignResults && !guest {
			c.abandoned(ctx, e)
			return nil, false, nil
		}
		token = found.Next
	}
}

// countOverBound counts a list that fails closed because its search gives too much.
func (c *core) countOverBound(ctx context.Context, e *entity) {
	if c.overBound != nil {
		c.overBound.Add(ctx, 1, metric.WithAttributes(attribute.String("entity", e.spec.Name)))
	}
}

// abandoned counts a list whose search gave MaxForeignResults results of other tenants, so it pages the table.
func (c *core) abandoned(ctx context.Context, e *entity) {
	if c.searchAbandoned != nil {
		c.searchAbandoned.Add(ctx, 1, metric.WithAttributes(attribute.String("entity", e.spec.Name)))
	}
}

// OrderBy is one field of the order of a list: a column of the entity's Spec, and its direction. NULL values come
// after every other value, in either direction.
type OrderBy struct {
	Field      string
	Descending bool
}

// orderText is the text form of an order, which a cursor holds so that it is refused for another order.
func orderText(order []OrderBy) string {
	var b strings.Builder
	for _, o := range order {
		b.WriteString(o.Field)
		if o.Descending {
			b.WriteString(" desc,")
		} else {
			b.WriteString(" asc,")
		}
	}
	return b.String()
}

// ListResult is one page of a list: the allowed values in the order of the list, which is that of their key when the
// list has none, and when More is true the cursor of the next page. More can be true on a page with fewer values than
// its limit, or none, when the call read its ScanLimit rows: the fill goes on with Next.
type ListResult[T any] struct {
	Items []Loaded[T]
	Next  Cursor
	More  bool
}

// MaxLimit is the most values that one list page returns.
const MaxLimit = 1000

// ScanLimit is the most rows of the table that one list call reads, and MinChunk the fewest rows of one read
// (ST-SUP-RP11-LC07).
const (
	ScanLimit = 1000
	MinChunk  = 100
)

// List reads one page of the entity's rows in the tenant (ST-SUP-RP11-LC03, ST-SUP-RP11-LC07). For a protected
// entity it holds only the rows that the principal may see on the query's declared permission for a list query,
// and on the permission that the entity declares for list otherwise. For an entity with a small expected cardinality
// List takes the keys of all visible rows from the provider's resource search and reads only the rows of those keys;
// for any other entity, and when the search mostly gives rows of other tenants (MaxForeignResults), it pages the table.
// In both ways it reads in the order of the declared fields and then of the
// key, and decides each chunk of rows with one batch evaluation, except for the keys of a search of one page
// with no declared order, whose decision is the search. Each search and each batch runs at least as fresh as
// the revocation floor read at that page through the bound transaction (ST-SUP-RP06-LC04, ST-SUP-RP06-LC09). Each
// read of personal data is audited before List returns (ST-SUP-RP11-LC08).
func (r *Repository[T]) List(ctx context.Context, request ListRequest) (ListResult[T], error) {
	c := r.core
	if err := c.life.enter(); err != nil {
		return ListResult[T]{}, err
	}
	defer c.life.leave()
	limit := request.Limit
	switch {
	case limit == 0:
		limit = 100
	case limit < 0 || limit > MaxLimit:
		return ListResult[T]{}, fmt.Errorf("query: a list page holds 1 to %d values", MaxLimit)
	}
	e := &r.entity.e
	if c.hiddenFromGuest(e) {
		return ListResult[T]{}, ErrNotFound
	}
	if err := e.checkFilter(request.Where); err != nil {
		return ListResult[T]{}, err
	}
	filter := filterDigest(request.Where)
	if request.After.started && request.After.filter != filter {
		return ListResult[T]{}, ErrBadCursor
	}
	if len(request.Order) > 0 {
		if err := e.checkOrder(request.Order); err != nil {
			return ListResult[T]{}, err
		}
	}
	// The key is the last field of each order, and the only one of a list with no order (ST-SUP-RP11-LC18).
	if request.After.started && request.After.order != orderText(request.Order) {
		return ListResult[T]{}, ErrBadCursor
	}
	if len(request.Order) > 0 {
		if _, err := decodePosition(request.After.values, len(request.Order), request.After.started); err != nil {
			return ListResult[T]{}, err
		}
	}
	// An entity of small expected cardinality reads only the rows of the keys that the provider's resource search
	// gives, in the order of the list, also with a filter: so the work of a call does not grow with hidden rows, and
	// each row comes once although the search can give it more than once (ST-SUP-RP11-LC20, ST-SUP-Q111 c). A provider
	// with no search pages the table, and so does a search that mostly gives rows of other tenants: both ways read in
	// one order with one form of cursor, so a list may change between them at any page.
	// A guest holds few rows, of an entity of each size, so each list of a guest reads only the rows of the search: a page
	// of the table with few values would tell them how many rows of the tenant they may not see. So it also fails when the
	// provider does not search (ST-SUP-RP11-LC31).
	var keys []string
	var long bool
	if e.spec.ResourceType != "" && (e.spec.Search || c.principal.IsGuest()) && c.authz != nil {
		found, searched, err := r.searchKeys(ctx)
		if err != nil && (c.principal.IsGuest() || !errors.Is(err, authz.ErrNoSearch)) {
			return ListResult[T]{}, err
		}
		keys, long = found, searched
	}
	page, err := r.tablePage(ctx, limit, request.After, request.Order, request.Where, keys, long)
	c.decide(err == nil && e.spec.ResourceType != "")
	return page, err
}

// MaxOrder is the most fields of the order of a list.
const MaxOrder = 4

// checkOrder refuses an order field that the entity does not declare, a field given twice, a field out of the
// search (ST-SUP-RP11-LC24) and more than MaxOrder fields, before any row is read (ST-SUP-RP11-LC18).
func (e *entity) checkOrder(order []OrderBy) error {
	if len(order) > MaxOrder {
		return fmt.Errorf("query: a list of %s orders by at most %d fields", e.spec.Name, MaxOrder)
	}
	seen := map[string]bool{}
	for _, o := range order {
		if !slices.Contains(e.spec.Columns, o.Field) || seen[o.Field] || e.spec.Fields[o.Field] != "" {
			return fmt.Errorf("%w: the entity %s declares no order field %q, or the order names it twice", ErrBadRequest, e.spec.Name, o.Field)
		}
		if slices.Contains(e.spec.Unsearched, o.Field) {
			return fmt.Errorf("%w: the field %s of %s is out of the search, and a list does not order by it", ErrBadRequest, o.Field, e.spec.Name)
		}
		seen[o.Field] = true
	}
	return nil
}

// orderedStatement gives the statement of one chunk of a list in order, or of the whole rest of it when size is 0,
// and its arguments after the tenant: the
// rows after the position values and key, or from the start when started is false, in the order of the fields and
// then of the key, with NULL values last in either direction. A position value that is NULL has no row after it on
// its field but the rows that are NULL there too. A field of Collated is ordered and compared in the C collation, the
// order of the code points (compared), and the tenant predicate is tenantSQL.
func (e *entity) orderedStatement(order []OrderBy, started bool, values []any, key string, size int, where []Equal, keys []string) (string, []any) {
	var by []string
	for _, o := range order {
		if o.Descending {
			by = append(by, e.compared(o.Field)+" DESC NULLS LAST")
		} else {
			by = append(by, e.compared(o.Field)+" ASC NULLS LAST")
		}
	}
	by = append(by, e.spec.Key+" ASC")
	args := []any{}
	param := func(v any) string {
		args = append(args, v)
		return "$" + strconv.Itoa(len(args)+1)
	}
	after := ""
	if started {
		var alternatives, equal []string
		for i, o := range order {
			if values[i] == nil {
				// Only NULL is at or after NULL, which is last.
				equal = append(equal, o.Field+" IS NULL")
				continue
			}
			p := param(values[i])
			cmp := " > "
			if o.Descending {
				cmp = " < "
			}
			after := "(" + o.Field + " IS NULL OR " + e.compared(o.Field) + cmp + p + ")"
			alternatives = append(alternatives, "("+strings.Join(append(slices.Clone(equal), after), " AND ")+")")
			equal = append(equal, e.compared(o.Field)+" = "+p)
		}
		last := e.spec.Key + " > " + param(key)
		alternatives = append(alternatives, "("+strings.Join(append(equal, last), " AND ")+")")
		after = " AND (" + strings.Join(alternatives, " OR ") + ")"
	}
	filter, filterArgs := e.filterSQL(where, nil, len(args)+2)
	args = append(args, filterArgs...)
	var searched string
	if keys != nil {
		var keyArgs []any
		searched, keyArgs = e.filterSQL(nil, keys, len(args)+2)
		args = append(args, keyArgs...)
	}
	tail := " ORDER BY " + strings.Join(by, ", ")
	if size > 0 {
		tail += " LIMIT " + param(size)
	}
	if keys != nil {
		// The rows of the searched keys are read by key alone first, at most MaxSearchKeys of them, and only then
		// filtered and put in order, so the planner cannot walk an index of the order field or of a filter field and
		// test each row it passes, hidden rows included, against the keys: the work depends on the visible rows only
		// (ST-SUP-RP11-LC20).
		return "WITH v AS MATERIALIZED (SELECT * FROM " + e.table + e.tenantSQL() + searched + ") SELECT " +
			e.selectList + " FROM v WHERE true" + filter + after + tail, args
	}
	return "SELECT " + e.selectList + " FROM " + e.table + e.tenantSQL() + filter + after + tail, args
}

// position gives the encoded position values of a row on the fields of order, which a cursor of the list holds:
// for each value a tag and its bytes, so the cursor gives it back with its type.
func position(row Row, order []OrderBy) (string, error) {
	var b []byte
	for _, o := range order {
		v, _ := row.Value(o.Field)
		switch x := v.(type) {
		case nil:
			b = append(b, 'n')
		case string:
			b = appendText(append(b, 's'), x)
		case []byte:
			b = appendText(append(b, 'b'), string(x))
		case int64:
			b = binary.BigEndian.AppendUint64(append(b, 'i'), uint64(x))
		case float64:
			b = binary.BigEndian.AppendUint64(append(b, 'f'), math.Float64bits(x))
		case bool:
			if x {
				b = append(b, 't')
			} else {
				b = append(b, 'F')
			}
		case time.Time:
			text, err := x.MarshalBinary()
			if err != nil {
				return "", err
			}
			b = appendText(append(b, 'T'), string(text))
		default:
			return "", fmt.Errorf("query: the order field %s holds a value of a type that a cursor cannot hold", o.Field)
		}
	}
	return string(b), nil
}

// decodePosition reads the n position values that position encoded, and refuses with ErrBadCursor a text that does
// not hold exactly n. A cursor that has not started holds none.
func decodePosition(text string, n int, started bool) ([]any, error) {
	if !started {
		if text != "" {
			return nil, ErrBadCursor
		}
		return nil, nil
	}
	b := []byte(text)
	values := make([]any, 0, n)
	for len(b) > 0 {
		tag := b[0]
		b = b[1:]
		switch tag {
		case 'n':
			values = append(values, nil)
		case 't', 'F':
			values = append(values, tag == 't')
		case 'i', 'f':
			if len(b) < 8 {
				return nil, ErrBadCursor
			}
			u := binary.BigEndian.Uint64(b)
			b = b[8:]
			if tag == 'i' {
				values = append(values, int64(u))
			} else {
				values = append(values, math.Float64frombits(u))
			}
		case 's', 'b', 'T':
			text, rest, ok := readText(b)
			if !ok {
				return nil, ErrBadCursor
			}
			b = rest
			switch tag {
			case 's':
				values = append(values, text)
			case 'b':
				values = append(values, []byte(text))
			default:
				var t time.Time
				if err := t.UnmarshalBinary([]byte(text)); err != nil {
					return nil, ErrBadCursor
				}
				values = append(values, t)
			}
		default:
			return nil, ErrBadCursor
		}
	}
	if len(values) != n {
		return nil, ErrBadCursor
	}
	return values, nil
}

// permission is the permission of a list of the entity: the query's declared permission when the query lists this
// entity, and the entity's list permission otherwise.
func (r *Repository[T]) permission() string {
	if q := r.core.query; q.listEntity == &r.entity.e {
		return q.listPermission
	}
	return r.entity.e.spec.ListPermission
}

// searchedCursorPrefix starts the name of the cursor of the transaction through which an ordered list of searched
// keys reads its rows; the list closes it before it returns.
const searchedCursorPrefix = "stego_searched_list_"

// searchedCursors numbers the open cursors of each transaction. A list takes the lowest number that no open list of
// its transaction holds, so two lists on one transaction, such as one that a decision of another starts, never share
// a name (finding C1 of the security review of #261), and the names repeat from call to call: stego_searched_list_1,
// and _2 only while a second list is open. Statement text that repeats keeps pg_stat_statements and the statement
// cache of the driver small (finding L1 of the review of #277). The name holds only the prefix and a number, never a
// value of the request.
var searchedCursors = struct {
	sync.Mutex
	open map[*sql.Tx]map[int]bool
}{open: map[*sql.Tx]map[int]bool{}}

// takeCursor gives the name of a cursor for one list call on tx and the function that frees its number, which the
// call runs when it closes the cursor, also on a panic.
func takeCursor(tx *sql.Tx) (string, func()) {
	searchedCursors.Lock()
	defer searchedCursors.Unlock()
	held := searchedCursors.open[tx]
	if held == nil {
		held = map[int]bool{}
		searchedCursors.open[tx] = held
	}
	n := 1
	for held[n] {
		n++
	}
	held[n] = true
	return searchedCursorPrefix + strconv.Itoa(n), func() {
		searchedCursors.Lock()
		defer searchedCursors.Unlock()
		delete(held, n)
		if len(held) == 0 {
			delete(searchedCursors.open, tx)
		}
	}
}

// tablePage pages the table by its key, or in order and then by its key, and keeps the allowed rows of each page,
// until it holds limit values or the table ends.
func (r *Repository[T]) tablePage(ctx context.Context, limit int, after Cursor, order []OrderBy, where []Equal, keys []string, long bool) (ListResult[T], error) {
	c := r.core
	e := &r.entity.e
	var list *authz.List
	// A list with no order takes a short search itself, which ran at the floor of this call, as the decision of its rows;
	// an ordered one, and one after a long search, also decides the rows of the searched keys (ST-SUP-Q282,
	// ST-SUP-RP11-LC32).
	if e.spec.ResourceType != "" && (keys == nil || long || len(order) > 0) {
		list = c.authz.List(r.permission(), nil)
	}
	// The first page has no key predicate, so a key of any type, such as uuid, needs no lowest value.
	// The filter's values are the parameters after the tenant ($2 on), and then come the key and the limit.
	// The statements in the order of the key take no keys: a list of searched keys always reads through
	// orderedStatement, also when the key alone is its order.
	filter, filterArgs := e.filterSQL(where, nil, 2)
	n := len(filterArgs) + 2
	first, next := e.keyStatements(filter, n)
	digest := filterDigest(where)
	// One call reads at most ScanLimit rows, in chunks of at least MinChunk, so a principal who may see few rows
	// never makes one call read the whole table (ST-SUP-RP11-LC07).
	chunk := max(limit, MinChunk)
	var result ListResult[T]
	key, started, values := after.after, after.started, after.values
	ordered := orderText(order)
	if len(order) == 0 {
		ordered = ""
	}
	scanned := 0
	// A protected list makes at least one batch decision in each call, also when no row of the table matches, so
	// the cost of a call does not tell whether rows that the principal may not see match its filter
	// (ST-SUP-RP11-LC20).
	batches := 0
	pad := func() error {
		if list == nil || batches > 0 {
			return nil
		}
		resource, err := c.resource(e, padKey)
		if err != nil {
			return err
		}
		_, err = list.Page(ctx, []authz.Row{{Resource: resource}})
		return err
	}
	// A list of searched keys reads the rows of the keys once in the call, through a cursor of the
	// transaction from which each chunk is fetched, so the call does not read them again for each chunk.
	// The cursor's plan follows the server's work_mem: with a very low work_mem the planner reads the whole table,
	// which tells the size of the table but not which rows are hidden (C3 of the review of #261). The runtime keeps
	// the server default and sets no work_mem of its own.
	cursorOpen, cursor, free := false, "", func() {}
	defer func() {
		if cursorOpen {
			_, _ = c.tx.ExecContext(context.WithoutCancel(ctx), "CLOSE "+cursor)
		}
		free()
	}()
	for {
		size := min(chunk, ScanLimit-scanned)
		var rows *sql.Rows
		var err error
		switch {
		case keys != nil:
			if !cursorOpen {
				at, err := decodePosition(values, len(order), started)
				if err != nil {
					return ListResult[T]{}, err
				}
				statement, args := e.orderedStatement(order, started, at, key, 0, where, keys)
				cursor, free = takeCursor(c.tx)
				if _, err := c.tx.ExecContext(ctx, "DECLARE "+cursor+" NO SCROLL CURSOR FOR "+statement,
					append([]any{c.tenant.ID()}, args...)...); err != nil {
					return ListResult[T]{}, fmt.Errorf("query: list %s: %w", e.spec.Name, err)
				}
				cursorOpen = true
			}
			rows, err = c.tx.QueryContext(ctx, "FETCH FORWARD "+strconv.Itoa(size)+" FROM "+cursor)
		case len(order) > 0:
			// The position has an error of its own, so the error of the statement below is the err of the loop: an
			// err of this case would hide a failed statement, and the page would read rows that are nil (fu-98 run 26).
			at, posErr := decodePosition(values, len(order), started)
			if posErr != nil {
				return ListResult[T]{}, posErr
			}
			statement, args := e.orderedStatement(order, started, at, key, size, where, keys)
			rows, err = c.tx.QueryContext(ctx, statement, append([]any{c.tenant.ID()}, args...)...)
		case started:
			rows, err = c.tx.QueryContext(ctx, next, append(append([]any{c.tenant.ID()}, filterArgs...), key, size)...)
		default:
			rows, err = c.tx.QueryContext(ctx, first, append(append([]any{c.tenant.ID()}, filterArgs...), size)...)
		}
		if err != nil {
			return ListResult[T]{}, fmt.Errorf("query: list %s: %w", e.spec.Name, err)
		}
		page, tokens, err := readRows(rows, e)
		if err != nil {
			return ListResult[T]{}, err
		}
		if len(page) == 0 {
			if err := pad(); err != nil {
				return ListResult[T]{}, undecided(ctx, e.spec.Name, err)
			}
			return result, nil
		}
		scanned += len(page)
		ids := make([]string, len(page))
		for i, row := range page {
			if ids[i], err = row.Text(e.spec.Key); err != nil {
				return ListResult[T]{}, err
			}
		}
		positions := make([]string, len(page))
		if len(order) > 0 {
			for i, row := range page {
				if positions[i], err = position(row, order); err != nil {
					return ListResult[T]{}, err
				}
			}
			values = positions[len(page)-1]
		}
		key, started = ids[len(ids)-1], true
		allowed := map[string]bool{}
		if list != nil {
			candidates := make([]authz.Row, len(page))
			for i := range page {
				resource, err := c.resource(e, ids[i])
				if err != nil {
					return ListResult[T]{}, err
				}
				candidates[i] = authz.Row{Resource: resource, Token: tokens[i]}
			}
			batches++
			kept, err := list.Page(ctx, candidates)
			if err != nil {
				// Each row of personal data that the page read and could not decide has its failed read row
				// (ST-SUP-RP11-LC16).
				if err := c.auditedFailure(ctx, e, audit.ErrorCodeUndecided, ids...); err != nil {
					return ListResult[T]{}, err
				}
				return ListResult[T]{}, undecided(ctx, e.spec.Name, err)
			}
			// The kept rows are mapped back to their keys by position in candidates, never by parsing an ID.
			byID := make(map[string]string, len(candidates))
			for i, candidate := range candidates {
				byID[candidate.Resource.ID] = ids[i]
			}
			for _, row := range kept {
				allowed[byID[row.Resource.ID]] = true
			}
		}
		var read []readRow
		for i, row := range page {
			if list != nil && !allowed[ids[i]] {
				continue
			}
			loaded, err := r.load(row, tokens[i])
			if err != nil {
				return ListResult[T]{}, err
			}
			read = append(read, readRow{loaded.ID(), row})
			result.Items = append(result.Items, loaded)
			if len(result.Items) == limit {
				result.Next, result.More = Cursor{after: ids[i], started: true, order: ordered, values: positions[i], filter: digest}, true
				break
			}
		}
		if err := c.audited(ctx, e, read...); err != nil {
			return ListResult[T]{}, err
		}
		if len(result.Items) == limit {
			return result, nil
		}
		if len(page) < size {
			if err := pad(); err != nil {
				return ListResult[T]{}, undecided(ctx, e.spec.Name, err)
			}
			return result, nil
		}
		if scanned >= ScanLimit {
			// The scan budget of the call is spent: the next call goes on after the last row read.
			result.Next, result.More = Cursor{after: key, started: true, order: ordered, values: values, filter: digest}, true
			return result, nil
		}
	}
}

// keyStatements gives the statements of a list in the order of the key, with the filter predicate filter, whose
// parameters come before $n: first reads the first rows of the tenant (tenantSQL) up to the limit $n, and next the
// rows after the key $n up to the limit $n+1.
func (e *entity) keyStatements(filter string, n int) (first, next string) {
	first = "SELECT " + e.selectList + " FROM " + e.table + e.tenantSQL() + filter + " ORDER BY " +
		e.spec.Key + " LIMIT $" + strconv.Itoa(n)
	next = "SELECT " + e.selectList + " FROM " + e.table + e.tenantSQL() + filter + " AND " +
		e.spec.Key + " > $" + strconv.Itoa(n) + " ORDER BY " + e.spec.Key + " LIMIT $" + strconv.Itoa(n+1)
	return first, next
}

// undecidedError is the error of a read that the decision port could not decide: it matches ErrUndecided, and
// Transient tells whether a retry may pass. Its text is that of ErrUndecided alone, so a missing and a present row give
// the same error for the same cause (ST-SUP-RP11-LC06). Canceled tells a read whose provider call was cancelled
// (authz.CauseCanceled), and quiet one that wrote no warning, because its caller had gone away (ST-SUP-Q260).
type undecidedError struct{ transient, canceled, quiet bool }

func (e *undecidedError) Error() string        { return ErrUndecided.Error() }
func (e *undecidedError) Is(target error) bool { return target == ErrUndecided }

// Transient reports whether err is a read that a retry may pass: one that the decision port could not decide now
// (authz.Transient), or one that the database could not serve now, such as in an outage (tenant.Unavailable;
// walkthrough 10, B7), or a statement that the database ended with SQLSTATE 57014, such as at StatementTimeout,
// while the caller was still there (timedOutError, which Run gives). A handler answers it 503 with Retry-After, and
// every other ErrUndecided 500 (security review of PR #354, L2; ST-SUP-Q140).
func Transient(err error) bool {
	var undecided *undecidedError
	if errors.As(err, &undecided) {
		return undecided.transient
	}
	return tenant.Unavailable(err)
}

// undecidedNow reports whether err is a read that the decision port could not decide now.
func undecidedNow(err error) bool {
	var undecided *undecidedError
	return errors.As(err, &undecided) && undecided.transient
}

// RetryAfter gives the Retry-After value of a 503 answer: 1 to 3 whole seconds, at random (authz.RetryAfter).
func RetryAfter() string { return authz.RetryAfter() }

// undecidedLog holds back the warning of an undecided read to one line for each cause in each authz.LogEvery.
var undecidedLog = authz.NewCauseLog(nil)

// undecided logs a read that the decision port could not decide, with the entity and the fixed cause of the error
// (authz.Cause), at most one line for each cause in each authz.LogEvery with the count of the lines held back, and
// gives the undecided error, which a handler answers 503 with Retry-After when it is transient and 500 else. The log
// line holds no text of the provider, no subject and no row key (ST-SUP-RP06-LC20), so a failed read is never an error
// that no log explains (walkthrough 3, G4; ST-SUP-Q140). A provider call that was cancelled because the caller went
// away, ctx ended with context.Canceled, is no failure of the provider: it writes the debug line
// query.caller_gone with the entity and no warning, and the read is answered 499 (ST-SUP-Q260). A cancel while
// ctx is still live, and a deadline, keep the warning.
func undecided(ctx context.Context, entity string, err error) error {
	cause, transient := authz.Cause(err), authz.Transient(err)
	canceled := cause == authz.CauseCanceled
	if canceled && errors.Is(ctx.Err(), context.Canceled) {
		slog.DebugContext(ctx, "query: the caller went away before the read was decided", otel.SlogEventKey, CallerGoneEvent,
			"entity", entity)
		return &undecidedError{canceled: true, quiet: true}
	}
	if ok, held := undecidedLog.Allow(cause); ok {
		slog.WarnContext(otel.Security(ctx), "query: the authorization provider could not decide the read", otel.SlogEventKey, "query.authz.undecided", "entity", entity, "cause", cause,
			"transient", transient, "held_back", held)
	}
	return &undecidedError{transient: transient, canceled: canceled}
}

// CallerGoneEvent is the event name of the debug line of a query whose caller went away before it ended (ST-SUP-Q260).
const CallerGoneEvent = "query.caller_gone"
