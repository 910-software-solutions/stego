package query

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/910-software-solutions/stego/registry/runtime/audit"
	"github.com/910-software-solutions/stego/registry/runtime/authz"
	"github.com/910-software-solutions/stego/registry/runtime/tenant"
)

// The page of an activity or of the viewers when the request names no size, and the most entries of one page.
const (
	DefaultFeedPage = 50
	MaxFeedPage     = 100
)

// FeedField is one declared field of an entity whose name an entry of an activity may hold: Column is the name that
// the audit has for it, and Name the one of the API, which differ for a renamed field.
type FeedField struct{ Column, Name string }

// FeedSpec is what the generated code of a collection gives NewFeed: the permissions that the entity declares for
// its operations activity and viewers, and the declared fields.
type FeedSpec struct {
	// Activity and Viewers are the permissions of the entity that decide who may read the activity and the viewers of a
	// row. Empty means that the collection does not serve the operation.
	Activity, Viewers string
	// AfterDelete is the permission that decides who may read the activity of a row that is gone, on the service-level
	// resource ServiceType:ServiceName in the tenant of the caller (ST-SUP-RC29-OC01). Empty means nobody.
	AfterDelete, ServiceType, ServiceName string
	// ViewersAfterErasure is the permission on the same service-level resource that decides who may read the entries of
	// the viewers of a row whose person was erased (ForgetViewer). Empty means nobody.
	ViewersAfterErasure string
	// Fields are the declared fields whose names an entry may show, in the declared order: no secret field and no
	// field that the service fills by itself.
	Fields []FeedField
}

// Feed is the declaration of the activity and of the viewers of the rows of one entity as one collection serves them
// (ST-SUP-RC20-OC70).
type Feed struct {
	e       *entity
	spec    FeedSpec
	columns []string
	names   map[string]string
}

// NewFeed makes the feed of the entity r. It refuses an entity with no resource type, a feed with no permission,
// AfterDelete with no Activity or no service-level resource, ViewersAfterErasure with no Viewers or no such resource,
// and a field that is named twice or that is secret.
func NewFeed(r Readable, spec FeedSpec) (*Feed, error) {
	if r == nil || r.info() == nil {
		return nil, errors.New("query: a feed needs an entity")
	}
	e := r.info()
	switch {
	case e.spec.ResourceType == "":
		return nil, fmt.Errorf("query: the entity %s has no resource type, so its feed cannot be decided", e.spec.Name)
	case spec.Activity == "" && spec.Viewers == "":
		return nil, fmt.Errorf("query: the feed of %s names no permission", e.spec.Name)
	case spec.AfterDelete != "" && (spec.Activity == "" || spec.ServiceType == "" || spec.ServiceName == ""):
		return nil, fmt.Errorf("query: the activity of the deleted rows of %s needs the permission of the activity and the service-level resource", e.spec.Name)
	case spec.ViewersAfterErasure != "" && (spec.Viewers == "" || spec.ServiceType == "" || spec.ServiceName == ""):
		return nil, fmt.Errorf("query: the erased viewers of %s need the permission of the viewers and the service-level resource", e.spec.Name)
	}
	f := &Feed{e: e, spec: spec, names: map[string]string{}}
	for _, field := range spec.Fields {
		if field.Column == "" || field.Name == "" || f.names[field.Column] != "" || e.spec.Fields[field.Column] == audit.Secret {
			return nil, fmt.Errorf("query: the feed of %s names the field %q, which is empty, named twice or secret", e.spec.Name, field.Column)
		}
		f.names[field.Column] = field.Name
		f.columns = append(f.columns, field.Column)
	}
	return f, nil
}

// FeedRequest is one page of the activity or of the viewers of the row ID, after the cursor After, with at most
// Limit entries, 1 to MaxFeedPage.
type FeedRequest struct {
	ID    string
	After Cursor
	Limit int
	// Within are the text values that the row must have, such as the parent that the path names and the implicit fields
	// of the collection. A row that is gone must have had them when it was deleted.
	Within []Equal
	// Ancestors, when it is not nil, checks the other ancestors that the path names. It runs after the decision on the
	// row and before any entry is read (ST-SUP-RC20-OC24).
	Ancestors func(ctx context.Context) error
	// Erased asks ReadViewers for the entries of erased persons in place of the others, on ViewersAfterErasure.
	Erased bool
}

// FeedPage is one page of a feed: its entries, the latest first, the time from which the service keeps entries, and
// when More is true the cursor of the next page.
type FeedPage[T any] struct {
	Since time.Time
	Items []T
	Next  Cursor
	More  bool
}

// FeedActor is the subject of an entry: its type, such as user, and the ID that the authorization provider has for it.
// The ID is personal data, which the application can link to a person.
type FeedActor struct {
	Type string `json:"type"`
	ID   string `json:"id"`
}

// ActivityItem is one change of a row as the API gives it: who did what and when, and for an update the names of the
// changed fields, with no value of a field (ST-SUP-RP05-LC18).
type ActivityItem struct {
	ID         string     `json:"id"`
	Time       time.Time  `json:"time"`
	Action     string     `json:"action"`
	Operation  string     `json:"operation"`
	Actor      FeedActor  `json:"actor"`
	OnBehalfOf *FeedActor `json:"on_behalf_of,omitempty"`
	Fields     []string   `json:"fields,omitzero"`
}

// ViewerItem is one person who viewed a row as the API gives it (ST-SUP-RP11-LC28). LastDownloaded is there only for a
// person who downloaded a file of the row, and Erased only for the entry of an erased person.
type ViewerItem struct {
	Actor          FeedActor  `json:"actor"`
	FirstViewed    time.Time  `json:"first_viewed"`
	LastViewed     time.Time  `json:"last_viewed"`
	LastDownloaded *time.Time `json:"last_downloaded,omitempty"`
	Erased         *time.Time `json:"erased,omitempty"`
}

// ReadActivity gives one page of the activity of a row through the query handle h (ST-SUP-RC20-OC70). It decides
// before it reads an entry, at the floor of ST-SUP-RP06-LC09: the permission Activity on a row that is there, and
// AfterDelete on the service-level resource in the tenant for one that is not, so a missing and a denied row cost one
// decision each, and both are ErrNotFound; so is a row that does not have the values of Within, and a missing row
// with no entry. It writes the one read audit row of the page before it returns, and gives an error when that fails.
func ReadActivity[P any](ctx context.Context, h *Handle[P], f *Feed, request FeedRequest) (FeedPage[ActivityItem], error) {
	var none FeedPage[ActivityItem]
	c, position, err := openFeed(h, f, request)
	if err != nil {
		return none, err
	}
	defer c.life.leave()
	after, err := audit.ParseActivityPosition(position)
	if err != nil {
		return none, ErrBadCursor
	}
	if f.spec.Activity == "" || c.audit == nil || c.audit.rt.activityMonths == 0 {
		return none, fmt.Errorf("query: the service does not serve the activity of %s", f.e.spec.Name)
	}
	found, err := c.decideFeed(ctx, f, f.spec.Activity, f.spec.AfterDelete, request)
	if err != nil {
		return none, err
	}
	if !found {
		if f.spec.AfterDelete == "" {
			return none, ErrNotFound
		}
		for _, w := range request.Within {
			value, _ := w.Value.(string)
			within, err := audit.DeletedWithin(ctx, c.tx, c.tenant, f.e.spec.ResourceType, request.ID, w.Field, value)
			if err != nil {
				return none, err
			}
			if !within {
				return none, ErrNotFound
			}
		}
	}
	if request.Ancestors != nil {
		if err := request.Ancestors(ctx); err != nil {
			return none, err
		}
	}
	entries, next, err := audit.Activity(ctx, c.tx, c.tenant, audit.ActivityOf{ResourceType: f.e.spec.ResourceType, ResourceID: request.ID,
		Declared: f.columns, Sensitive: f.e.spec.Fields}, after, request.Limit)
	if err != nil {
		return none, err
	}
	if !found && len(entries) == 0 {
		return none, ErrNotFound
	}
	page := FeedPage[ActivityItem]{Since: audit.ActivitySince(time.Now(), c.audit.rt.activityMonths), Items: make([]ActivityItem, 0, len(entries))}
	for _, e := range entries {
		item := ActivityItem{ID: e.ID, Time: e.RecordedAt, Action: e.Action, Operation: e.Operation, Actor: FeedActor(e.Actor)}
		if !e.OnBehalfOf.IsZero() {
			on := FeedActor(e.OnBehalfOf)
			item.OnBehalfOf = &on
		}
		if e.Action == audit.ActivityUpdated {
			// An update that changed no field that an entry may name has an empty list.
			item.Fields = make([]string, 0, len(e.Fields))
			for _, column := range e.Fields {
				item.Fields = append(item.Fields, f.names[column])
			}
		}
		page.Items = append(page.Items, item)
	}
	if !next.IsZero() {
		page.Next, page.More = f.cursor(request.ID, next.Text()), true
	}
	return page, c.auditFeed(ctx, f.e, request.ID)
}

// ReadViewers gives one page of the persons who viewed a row through the query handle h (ST-SUP-RC20-OC70). It
// decides the permission Viewers on the row before it reads an entry, as ReadActivity does; a missing row is decided
// too and is ErrNotFound. For a request with Erased it decides ViewersAfterErasure on the service-level resource in the
// tenant instead, also for a row that is there, and gives the entries of the erased persons alone.
func ReadViewers[P any](ctx context.Context, h *Handle[P], f *Feed, request FeedRequest) (FeedPage[ViewerItem], error) {
	var none FeedPage[ViewerItem]
	c, position, err := openFeed(h, f, request)
	if err != nil {
		return none, err
	}
	defer c.life.leave()
	after, err := ParseViewerPosition(position)
	if err != nil {
		return none, ErrBadCursor
	}
	if f.spec.Viewers == "" || request.Erased && f.spec.ViewersAfterErasure == "" || c.audit == nil || c.audit.rt.viewersKept == 0 {
		return none, fmt.Errorf("query: the service does not serve the viewers of %s", f.e.spec.Name)
	}
	onRow, onService, read := f.spec.Viewers, "", Viewers
	if request.Erased {
		onRow, onService, read = "", f.spec.ViewersAfterErasure, ErasedViewers
	}
	found, err := c.decideFeed(ctx, f, onRow, onService, request)
	if err != nil {
		return none, err
	}
	if !found {
		return none, ErrNotFound
	}
	if request.Ancestors != nil {
		if err := request.Ancestors(ctx); err != nil {
			return none, err
		}
	}
	since := ViewersSince(time.Now(), c.audit.rt.viewersKept)
	viewers, next, err := read(ctx, c.tx, c.tenant, f.e.spec.ResourceType, request.ID, since, after, request.Limit)
	if err != nil {
		return none, err
	}
	page := FeedPage[ViewerItem]{Since: since, Items: make([]ViewerItem, 0, len(viewers))}
	for _, v := range viewers {
		item := ViewerItem{Actor: FeedActor(v.Actor), FirstViewed: v.FirstViewed, LastViewed: v.LastViewed}
		if !v.LastDownloaded.IsZero() {
			item.LastDownloaded = &v.LastDownloaded
		}
		if !v.Erased.IsZero() {
			item.Erased = &v.Erased
		}
		page.Items = append(page.Items, item)
	}
	if !next.IsZero() {
		page.Next, page.More = f.cursor(request.ID, next.Text()), true
	}
	return page, c.auditFeed(ctx, f.e, request.ID)
}

// openFeed checks the request of a feed before any statement and any decision, and gives the core of the handle,
// entered, and the text of the position of the cursor. A cursor of the feed of another row is ErrBadCursor.
func openFeed[P any](h *Handle[P], f *Feed, request FeedRequest) (*core, string, error) {
	if h == nil || h.core == nil || f == nil {
		return nil, "", errors.New("query: no handle or no feed")
	}
	if !h.core.reads[f.e] {
		return nil, "", fmt.Errorf("%w: %s", ErrNotRead, f.e.spec.Name)
	}
	if request.ID == "" || request.Limit < 1 || request.Limit > MaxFeedPage {
		return nil, "", fmt.Errorf("query: a page of a feed names a row and holds 1 to %d entries", MaxFeedPage)
	}
	for _, w := range request.Within {
		if value, ok := w.Value.(string); !ok || value == "" || w.Prefix || !slices.Contains(f.e.spec.Columns, w.Field) {
			return nil, "", fmt.Errorf("query: the feed of %s holds its row to the field %q, which is not a column with a text value", f.e.spec.Name, w.Field)
		}
	}
	position := ""
	if key, ok := request.After.Key(); !ok {
		return nil, "", ErrBadCursor
	} else if key != "" {
		if position, ok = strings.CutPrefix(key, f.prefix(request.ID)); !ok || position == "" {
			return nil, "", ErrBadCursor
		}
	}
	if err := h.core.life.enter(); err != nil {
		return nil, "", err
	}
	return h.core, position, nil
}

// prefix binds the position of a cursor to the row whose feed it is of. The cursor that a client gets is sealed, and
// CursorText binds it to the service, the operation, the tenant and the principal too.
func (f *Feed) prefix(id string) string { return f.e.spec.ResourceType + " " + id + " " }

func (f *Feed) cursor(id, position string) Cursor { return KeyCursor(f.prefix(id) + position) }

// decideFeed reads whether the row is there and has the values of Within, and makes the one decision of the request:
// the permission onRow on the row, or on the ID of a row that is not there; or onService on the service-level resource
// in the tenant, when onRow is empty, or when the row is not there and onService is not empty. It gives whether the
// row is there, and ErrNotFound for a deny, for a row that lacks a value of Within and for a row in the trash or below
// one (ST-SUP-RP10-LC72).
func (c *core) decideFeed(ctx context.Context, f *Feed, onRow, onService string, request FeedRequest) (bool, error) {
	e := f.e
	found, within := false, true
	var token authz.Token
	if e.spec.ValidID == nil || e.spec.ValidID(request.ID) {
		// The statement finds the rows that a read of the row finds: not one that a delete above it has taken out of
		// its tree and that the worker has still to remove (ST-SUP-RP10-LC67).
		// A row in the trash is found here and hidden below.
		_, by := e.byID(e.spec.Key, request.ID, Trashed|Archived, false)
		condition, args := "", append([]any{c.tenant.ID()}, by...)
		for _, w := range request.Within {
			args = append(args, w.Value)
			condition += fmt.Sprintf(" AND %s = $%d", w.Field, len(args))
		}
		tokenColumn := e.spec.TokenColumn
		if tokenColumn == "" {
			tokenColumn = DefaultTokenColumn
		}
		statement, _ := e.byID(tokenColumn+", COALESCE(true"+condition+", false)", request.ID, Trashed|Archived, false)
		rows, err := c.tx.QueryContext(ctx, statement, args...)
		if err != nil {
			return false, fmt.Errorf("query: read %s: %w", e.spec.Name, err)
		}
		defer rows.Close()
		for rows.Next() {
			var text *string
			if err := rows.Scan(&text, &within); err != nil {
				return false, fmt.Errorf("query: read %s: %w", e.spec.Name, err)
			}
			found = true
			if text != nil {
				if token, err = authz.ParseToken(*text); err != nil {
					return false, fmt.Errorf("query: the token of a row of %s: %w", e.spec.Name, err)
				}
			}
		}
		if err := errors.Join(rows.Err(), rows.Close()); err != nil {
			return false, fmt.Errorf("query: read %s: %w", e.spec.Name, err)
		}
	}
	hidden := false
	if found && (e.marked() || e.spec.LiveInTrash != "") {
		live, err := c.there(ctx, e, request.ID, 0)
		if err != nil {
			return false, err
		}
		hidden = !live
	}
	permission := onRow
	resource, err := c.resource(e, request.ID)
	if onRow == "" || !found && onService != "" {
		permission = onService
		resource, err = authz.NewResource(c.tenant, f.spec.ServiceType, f.spec.ServiceName)
	}
	if err != nil {
		return false, err
	}
	result, err := c.authz.Evaluate(ctx, permission, resource, token, nil)
	if err != nil {
		return false, undecided(ctx, e.spec.Name, err)
	}
	if !result.Allowed || !within || hidden {
		return false, ErrNotFound
	}
	c.decide(true)
	return found, nil
}

// auditFeed writes the one read audit row of a page of a feed: the action read, the name of the query, activity or
// viewers, as the operation, the row as the resource, and no state. A failed write makes Run give no result, also
// when the fill does not return the error.
func (c *core) auditFeed(ctx context.Context, e *entity, id string) error {
	a := c.audit
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.failed != nil {
		return a.failed
	}
	if _, err := a.rt.audit.RecordRead(ctx, a.rt.auditDB, c.tenant, c.readEvent(e, id)); err != nil {
		a.failed = fmt.Errorf("%w: the feed of %s: %w", errAudit, e.spec.Name, err)
	}
	return a.failed
}

// FeedParameters reads the query string of a request of a feed: the page size, DefaultFeedPage with none and at most
// MaxFeedPage, the text of the cursor, and the detail of a 400, or empty (ST-SUP-RC20-OC70). As for a list, a query
// string that does not parse and each parameter other than pageSize and cursor is refused; the detail names each such
// parameter once, in byte order, at most 10 of them, each cut to 64 bytes, and quotes no value (ST-SUP-RC20-OC51).
func FeedParameters(r *http.Request) (limit int, cursor, detail string) {
	limit, values, detail := feedParameters(r, "pageSize and cursor")
	return limit, values.Get("cursor"), detail
}

// ViewersParameters is FeedParameters for the viewers of an entity with ViewersAfterErasure, whose request can also have
// erased, true or false: whether it asks for the entries of the erased persons.
func ViewersParameters(r *http.Request) (limit int, cursor string, erased bool, detail string) {
	limit, values, detail := feedParameters(r, "pageSize, cursor and erased", "erased")
	if detail != "" {
		return 0, "", false, detail
	}
	switch texts := values["erased"]; {
	case len(texts) == 0 || len(texts) == 1 && texts[0] == "false":
	case len(texts) == 1 && texts[0] == "true":
		erased = true
	default:
		return 0, "", false, "erased must be true or false"
	}
	return limit, values.Get("cursor"), erased, ""
}

// feedParameters reads the query string for FeedParameters: the page size, all values, and the detail of a 400. names
// are the parameters that it takes beside pageSize and cursor, and reads the words that name all of them.
func feedParameters(r *http.Request, reads string, names ...string) (limit int, values url.Values, detail string) {
	values, err := url.ParseQuery(r.URL.RawQuery)
	if err != nil {
		return 0, nil, "the query string is not valid"
	}
	var unread []string
	for name := range values {
		if name == "pageSize" || name == "cursor" || slices.Contains(names, name) {
			continue
		}
		if len(name) > 64 {
			cut := 64
			for cut > 0 && !utf8.RuneStart(name[cut]) {
				cut--
			}
			if cut == 0 {
				cut = 64
			}
			name = name[:cut]
		}
		unread = append(unread, strconv.Quote(name))
	}
	if len(unread) > 0 {
		slices.Sort(unread)
		unread = slices.Compact(unread)
		more := ""
		if n := len(unread) - 10; n > 0 {
			unread, more = unread[:10], " and "+strconv.Itoa(n)+" more"
		}
		return 0, nil, "the request does not read the query parameter " + strings.Join(unread, ", ") + more + "; it reads only " + reads
	}
	limit = DefaultFeedPage
	if text := values.Get("pageSize"); text != "" {
		n, err := strconv.Atoi(text)
		if err != nil || n < 1 {
			return 0, nil, "pageSize must be a whole number of at least 1"
		}
		limit = min(n, MaxFeedPage)
	}
	return limit, values, ""
}

// FeedBody gives the JSON body of a page of a feed of the query q: the cursor envelope of a list with its kind, size
// and items, the time since when entries are kept, and next, the sealed cursor of the next page, when there is one
// (ST-SUP-RC20-OC38, ST-SUP-RC20-OC70).
func FeedBody[T any](rt *Runtime, q *Query, t tenant.Tenant, p authz.Principal, kind string, page FeedPage[T]) (map[string]any, error) {
	body := map[string]any{"kind": kind, "size": len(page.Items), "since": page.Since, "items": page.Items}
	if page.More {
		next, err := rt.CursorText(q, t, p, page.Next)
		if err != nil {
			return nil, err
		}
		body["next"] = next
	}
	return body, nil
}
