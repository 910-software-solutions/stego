package command

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"maps"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/910-software-solutions/stego/registry/runtime/authz"
	"github.com/910-software-solutions/stego/registry/runtime/internal/txhold"
	"github.com/910-software-solutions/stego/registry/runtime/otel"
	"github.com/910-software-solutions/stego/registry/runtime/scim"
	"github.com/910-software-solutions/stego/registry/runtime/tenant"
)

// This file serves the directory of a company by SCIM 2.0 (RFC 7643 and RFC 7644). The secret of a connection names its
// tenant, and opens the people and the groups of that directory and nothing else: it maps no group to a role, sets no
// switch and reads no data of the application.

// DirectoryRefusedEvent is the event name of the line of a request with a secret that opens nothing.
const DirectoryRefusedEvent = "directory.secret.refused"

// errVersion is a change with an If-Match that names another version than the stored one.
var errVersion = errors.New("command: the resource of the directory has another version")

// scimCall is one request of a directory, whose secret was good.
type scimCall struct {
	w    http.ResponseWriter
	r    *http.Request
	key  tenant.DirectoryKey
	id   string // The ID in the path, or empty.
	base string
	body []byte
	req  Request
}

// scim gives the handler of every path under Directory.Path.
func (m *members) scim() http.Handler {
	type route struct {
		serve func(c scimCall) error
		body  bool
	}
	// By the first part of the path, whether an ID follows, and the method.
	routes := map[string]route{
		"GET ServiceProviderConfig": {serve: m.scimConfiguration}, "GET ResourceTypes": {serve: m.scimTypes}, "GET ResourceTypes/": {serve: m.scimTypes},
		"GET Schemas": {serve: m.scimSchemas}, "GET Schemas/": {serve: m.scimSchemas},
		"GET Users": {serve: m.scimUsers}, "GET Users/": {serve: m.scimUser}, "POST Users": {m.scimAddUser, true},
		"PUT Users/": {m.scimSetUser, true}, "PATCH Users/": {m.scimSetUser, true}, "DELETE Users/": {serve: m.scimEndUser},
		"GET Groups": {serve: m.scimGroups}, "GET Groups/": {serve: m.scimGroup}, "POST Groups": {m.scimAddGroup, true},
		"PUT Groups/": {m.scimSetGroup, true}, "PATCH Groups/": {m.scimSetGroup, true}, "DELETE Groups/": {serve: m.scimEndGroup},
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		rest, ok := strings.CutPrefix(r.URL.Path, m.Directory.Path+"/")
		if !ok {
			writeSCIM(w, http.StatusNotFound, &scim.Error{Status: http.StatusNotFound, Detail: "there is no such address"})
			return
		}
		if rest == "token" {
			m.directoryToken(w, r)
			return
		}
		key, err := m.directoryKey(r.Context(), bearer(r), DirectorySecretPrefix, DirectoryTokenPrefix)
		if err != nil {
			m.scimFailed(w, r, err)
			return
		}
		if seconds, over := m.Directory.over(key.Directory); over {
			w.Header().Set("Retry-After", seconds)
			writeSCIM(w, http.StatusTooManyRequests, &scim.Error{Status: http.StatusTooManyRequests, Detail: "the directory sends too many requests"})
			return
		}
		kind, id, one := strings.Cut(rest, "/")
		method := r.Method
		if method == http.MethodHead {
			method = http.MethodGet
		}
		name := kind
		if one {
			name += "/"
		}
		served, ok := routes[method+" "+name]
		if !ok || one && id == "" || strings.Contains(id, "/") {
			status, detail := http.StatusNotFound, "there is no such address"
			if slices.ContainsFunc(slices.Collect(maps.Keys(routes)), func(known string) bool { return strings.HasSuffix(known, " "+name) }) && (id != "") == one && !strings.Contains(id, "/") {
				status, detail = http.StatusMethodNotAllowed, "the address does not serve the method"
			}
			writeSCIM(w, status, &scim.Error{Status: status, Detail: detail})
			return
		}
		c := scimCall{w: w, r: r, key: key, id: id, base: m.Directory.address(),
			req: Request{Tenant: key.Tenant, RequestID: NewID(), ActorIP: remoteIP(r.RemoteAddr), UserAgent: r.UserAgent()}}
		if served.body {
			if c.body, err = io.ReadAll(http.MaxBytesReader(w, r.Body, scim.MaxBody)); err != nil {
				writeSCIM(w, http.StatusRequestEntityTooLarge, &scim.Error{Status: http.StatusRequestEntityTooLarge, ScimType: scim.TooMany, Detail: "the body is larger than 1 MiB"})
				return
			}
		}
		if err := served.serve(c); err != nil {
			m.scimFailed(w, r, err)
		}
	})
}

// writeSCIM writes an answer of the protocol.
func writeSCIM(w http.ResponseWriter, status int, answer json.Marshaler) {
	body, err := json.Marshal(answer)
	if err != nil {
		status, body = http.StatusInternalServerError, nil
	}
	w.Header().Set("Content-Type", scim.ContentType)
	w.WriteHeader(status)
	_, _ = w.Write(body)
}

// scimFailed answers err as RFC 7644 says, with a fixed text and no value of the request.
func (m *members) scimFailed(w http.ResponseWriter, r *http.Request, err error) {
	var refused *scim.Error
	switch {
	case errors.As(err, &refused):
	case errors.Is(err, errVersion):
		refused = &scim.Error{Status: http.StatusPreconditionFailed, Detail: "the resource changed since the version of If-Match"}
	case errors.Is(err, tenant.ErrNoDirectory):
		refused = &scim.Error{Status: http.StatusNotFound, Detail: "there is no such resource"}
	case errors.Is(err, tenant.ErrDirectoryExists):
		refused = &scim.Error{Status: http.StatusConflict, ScimType: scim.Uniqueness, Detail: "another person has the userName or the externalId"}
	case errors.Is(err, tenant.ErrDirectoryUser):
		refused = &scim.Error{Status: http.StatusBadRequest, ScimType: scim.InvalidValue, Detail: "a member is not a person whom this directory sent"}
	case errors.Is(err, tenant.ErrDirectoryLimit):
		refused = &scim.Error{Status: http.StatusConflict, ScimType: scim.TooMany, Detail: "the directory holds as many as it may"}
	case errors.Is(err, tenant.ErrNotProvisioned):
		refused = &scim.Error{Status: http.StatusUnauthorized, Detail: "the secret opens nothing"}
	default:
		o := memberOutcome(err)
		refused = &scim.Error{Status: o.Status, Detail: "the service could not serve the request"}
		if o.Status < http.StatusInternalServerError {
			refused.Status = http.StatusInternalServerError
		}
		if refused.Status == http.StatusServiceUnavailable {
			w.Header().Set("Retry-After", authz.RetryAfter())
		}
		otel.SetErrorCode(r.Context(), o.AnswerCode())
	}
	if refused.Status == http.StatusUnauthorized {
		w.Header().Set("WWW-Authenticate", "Bearer")
	}
	writeSCIM(w, refused.Status, refused)
}

// bearer gives the token of the Authorization header, or empty.
func bearer(r *http.Request) string {
	scheme, token, ok := strings.Cut(r.Header.Get("Authorization"), " ")
	if !ok || !strings.EqualFold(scheme, "Bearer") {
		return ""
	}
	return strings.TrimSpace(token)
}

// directoryKey finds the connection of a secret that starts with one of prefixes. Each one that opens nothing gets one
// answer, and a line with no part of it.
func (m *members) directoryKey(ctx context.Context, text string, prefixes ...string) (tenant.DirectoryKey, error) {
	refused := &scim.Error{Status: http.StatusUnauthorized, Detail: "the secret opens nothing"}
	for _, prefix := range prefixes {
		random, ok := strings.CutPrefix(text, prefix)
		if !ok {
			continue
		}
		if decoded, err := base64.RawURLEncoding.Strict().DecodeString(random); err != nil || len(decoded) != invitationSecretSize {
			break
		}
		digest := sha256.Sum256([]byte(text))
		known, err := m.Directory.secrets.known(ctx, m.rt.cfg.DB, m.Schema, digest)
		if err != nil {
			return tenant.DirectoryKey{}, memberFailed(err, "the directory of a secret was not read")
		}
		if !known {
			break
		}
		key, err := tenant.DirectoryBySecret(ctx, m.rt.cfg.DB, m.Schema, digest)
		if errors.Is(err, tenant.ErrNoDirectory) {
			break
		}
		if err != nil {
			return tenant.DirectoryKey{}, memberFailed(err, "the directory of a secret was not read")
		}
		return key, nil
	}
	otel.SetErrorCode(ctx, ErrorCodeDenied)
	if held, ok := m.Directory.refused.allow(time.Now()); ok {
		slog.WarnContext(ctx, "command: a request to the address of the directories had a secret that opens nothing", otel.SlogEventKey, DirectoryRefusedEvent, "held_back", held)
	}
	return tenant.DirectoryKey{}, refused
}

// directoryToken gives a token for one hour for a secret, by the client credentials grant (RFC 6749, section 4.4). The
// client is the connection. A token gives no other token.
func (m *members) directoryToken(w http.ResponseWriter, r *http.Request) {
	answer := func(status int, body any) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		_ = json.NewEncoder(w).Encode(body)
	}
	refuse := func(status int, code string) { answer(status, map[string]string{"error": code}) }
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		refuse(http.StatusMethodNotAllowed, "invalid_request")
		return
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxMemberBody))
	form, formErr := url.ParseQuery(string(body))
	if err != nil || formErr != nil {
		refuse(http.StatusBadRequest, "invalid_request")
		return
	}
	client, secret := form.Get("client_id"), form.Get("client_secret")
	if user, password, ok := r.BasicAuth(); ok {
		// RFC 6749, section 2.3.1: both are form-encoded in the header. A secret here has no character that changes by it.
		client, secret = user, password
	}
	if form.Get("grant_type") != "client_credentials" {
		refuse(http.StatusBadRequest, "unsupported_grant_type")
		return
	}
	key, err := m.directoryKey(r.Context(), secret, DirectorySecretPrefix)
	var refused *scim.Error
	switch {
	case errors.As(err, &refused) || err == nil && client != key.Directory:
		w.Header().Set("WWW-Authenticate", "Basic")
		refuse(http.StatusUnauthorized, "invalid_client")
		return
	case err != nil:
		w.Header().Set("Retry-After", authz.RetryAfter())
		refuse(http.StatusServiceUnavailable, "temporarily_unavailable")
		return
	}
	if seconds, over := m.Directory.over(key.Directory); over {
		w.Header().Set("Retry-After", seconds)
		refuse(http.StatusTooManyRequests, "temporarily_unavailable")
		return
	}
	token, digest, err := opaqueSecret(DirectoryTokenPrefix)
	if err == nil {
		err = tenant.ChangeMembers(r.Context(), m.rt.cfg.DB, m.Schema, key.Tenant, DefaultLockTimeout, []tenant.Hook{func(ctx context.Context, q tenant.Querier, _ tenant.Tenant) error {
			return tenant.AddDirectoryToken(ctx, q, m.Schema, key, NewID(), digest, tenant.MaxDirectoryTokenLife)
		}})
	}
	if err != nil {
		w.Header().Set("Retry-After", authz.RetryAfter())
		refuse(http.StatusServiceUnavailable, "temporarily_unavailable")
		return
	}
	answer(http.StatusOK, map[string]any{"access_token": token, "token_type": "Bearer", "expires_in": int(tenant.MaxDirectoryTokenLife / time.Second)})
}

func (m *members) scimConfiguration(c scimCall) error {
	writeSCIM(c.w, http.StatusOK, scim.Configuration(c.base))
	return nil
}

// scimNamed answers one of all, or the list of them in the order of their names.
func scimNamed(c scimCall, all map[string]json.Marshaler) error {
	if c.id != "" {
		one, ok := all[c.id]
		if !ok {
			return tenant.ErrNoDirectory
		}
		writeSCIM(c.w, http.StatusOK, one)
		return nil
	}
	var resources []json.Marshaler
	for _, name := range slices.Sorted(maps.Keys(all)) {
		resources = append(resources, all[name])
	}
	writeSCIM(c.w, http.StatusOK, scim.List(len(resources), 1, resources))
	return nil
}

func (m *members) scimTypes(c scimCall) error   { return scimNamed(c, scim.ResourceTypes(c.base)) }
func (m *members) scimSchemas(c scimCall) error { return scimNamed(c, scim.Schemas(c.base)) }

// scimRead runs read in a read-only transaction of the tenant of the call.
func (m *members) scimRead(c scimCall, read func(ctx context.Context, q tenant.Querier) error) error {
	return m.inRead(c.r.Context(), c.req, func(ctx context.Context, tx *sql.Tx) error { return read(ctx, sqlQuerier{tx}) })
}

// scimWrite runs write in the transaction of a change of the members, writes the one audit row that it gives, and sets
// each member right that the change moved. write gives an empty command for a change of nothing.
func (m *members) scimWrite(c scimCall, write func(ctx context.Context, tx *sql.Tx, q tenant.Querier, t tenant.Tenant, by actor) (directoryChange, error)) error {
	by, err := directoryActor(c.key.Directory)
	if err != nil {
		return err
	}
	c.req.Principal = by.principal
	var done settled
	var ended []string
	hooked := false
	err = tenant.ChangeMembers(c.r.Context(), m.rt.cfg.DB, m.Schema, c.key.Tenant, DefaultLockTimeout, []tenant.Hook{func(ctx context.Context, q tenant.Querier, t tenant.Tenant) error {
		tx, ok := txhold.Of(q)
		if !ok {
			return errors.New("command: the change of a directory has no transaction of the tenant runtime")
		}
		before, err := m.administrators(ctx, q, t)
		if err != nil {
			return err
		}
		change, err := write(ctx, tx, q, t, by)
		if err != nil {
			return err
		}
		if ended = change.ended; change.command == "" {
			return nil
		}
		if err := m.recordBy(ctx, tx, c.req, by, t, change.command, change.resourceType, change.resource, change.before, change.after); err != nil {
			return err
		}
		if done, err = m.settle(ctx, tx, q, c.req, by, t); err != nil {
			return err
		}
		if err := m.fewer(ctx, tx, q, t, before); err != nil {
			return err
		}
		hooked = true
		return nil
	}})
	for _, person := range append(ended, done.persons...) {
		m.Members.Forget(person)
	}
	if err != nil {
		var refused *scim.Error
		if errors.As(err, &refused) {
			return refused
		}
		return memberChangeError(err, hooked)
	}
	if done.more {
		return m.settleRest(c.r.Context(), by, c.key.Tenant)
	}
	return nil
}

// directoryChange is what a write of the directory did: its audit row, and the members whom it took out itself.
type directoryChange struct {
	command, resourceType, resource string
	before, after                   map[string]any
	ended                           []string
}

// kept are the attributes of a person that are stored as one JSON text, beside those with a column of their own.
type kept struct {
	DisplayName string       `json:"display_name,omitempty"`
	Name        scim.Name    `json:"name"`
	Emails      []scim.Email `json:"emails,omitempty"`
}

func keptOf(u tenant.DirectoryUser) (kept, error) {
	var k kept
	if err := json.Unmarshal(u.Attributes, &k); err != nil {
		return kept{}, errors.New("command: the attributes of a person of the directory are no JSON")
	}
	return k, nil
}

// userOf gives a stored person as the protocol has them.
func userOf(row tenant.DirectoryUser) (scim.User, error) {
	k, err := keptOf(row)
	return scim.User{ID: row.ID, ExternalID: row.ExternalID, UserName: row.UserName, DisplayName: k.DisplayName, Name: k.Name, Emails: k.Emails, Active: row.Active}, err
}

// rowOf gives the person u of the connection of key as they are stored.
func rowOf(u scim.User, key tenant.DirectoryKey) (tenant.DirectoryUser, error) {
	attributes, err := json.Marshal(kept{DisplayName: u.DisplayName, Name: u.Name, Emails: u.Emails})
	row := tenant.DirectoryUser{ID: u.ID, ExternalID: u.ExternalID, UserName: u.UserName, NameKey: strings.ToLower(u.UserName), Active: u.Active, Attributes: attributes}
	if u.ExternalID != "" {
		// As signInDigest: the subject of the sign-in is the external ID, at the issuer of the connection.
		row.SignIn = sha256.Sum256([]byte(key.Issuer + "\x00" + u.ExternalID))
	}
	// The address of work is the one that a directory asks for; it answers that question only.
	for _, email := range u.Emails {
		if strings.EqualFold(email.Type, "work") {
			row.EmailKey = strings.ToLower(email.Value)
			break
		}
	}
	return row, err
}

func (c scimCall) userMeta(row tenant.DirectoryUser) scim.Meta {
	return scim.Meta{Created: row.MadeAt, Changed: row.ChangedAt, Version: row.Version, Location: c.base + "/Users/" + row.ID}
}

func (c scimCall) groupMeta(row tenant.DirectoryGroup) scim.Meta {
	return scim.Meta{Created: row.MadeAt, Changed: row.ChangedAt, Version: row.Version, Location: c.base + "/Groups/" + row.ID}
}

// pathID gives the ID of the path, or tenant.ErrNoDirectory: no resource has another form of ID.
func (c scimCall) pathID() (string, error) {
	id, err := uuid.Parse(c.id)
	if err != nil || len(c.id) != 36 {
		return "", tenant.ErrNoDirectory
	}
	return id.String(), nil
}

// filterOf gives what the filter of a list picks. none tells that nothing can fit, such as for an ID of another form. An
// attribute that is not one of known is refused, so a directory never takes the answer to another question for its own.
func filterOf(terms scim.Filter, known ...string) (f tenant.DirectoryFilter, none bool, err error) {
	refused := &scim.Error{Status: http.StatusBadRequest, ScimType: scim.InvalidFilter, Detail: "the filter names an attribute that this service does not look for"}
	seen := map[string]bool{}
	for _, term := range terms {
		if seen[term.Attribute] || !slices.Contains(known, term.Attribute) || term.Bool != (term.Attribute == "active") {
			return f, false, refused
		}
		seen[term.Attribute] = true
		if term.Value == "" && term.Attribute != "externalid" {
			none = true
		}
		switch term.Attribute {
		case "id", "members", "members.value":
			id, err := uuid.Parse(term.Value)
			if err != nil {
				none = true
			}
			if term.Attribute == "id" {
				f.ID = id.String()
			} else {
				f.Member = id.String()
			}
		case "username":
			f.Name = strings.ToLower(term.Value)
		case "displayname":
			f.Name = term.Value
		case "externalid":
			f.ExternalID, none = term.Value, none || term.Value == ""
		case "emails", "emails.value":
			f.Email = strings.ToLower(term.Value)
		case "emails.type":
			if !strings.EqualFold(term.Value, "work") {
				return f, false, refused
			}
		case "active":
			active := term.Value == "true"
			f.Active = &active
		}
	}
	if seen["emails.type"] && f.Email == "" && !none {
		return f, false, refused
	}
	return f, none, nil
}

// scimList reads the query of a list, and answers with what read gives.
func (m *members) scimList(c scimCall, known []string, read func(ctx context.Context, q tenant.Querier, f tenant.DirectoryFilter, s scim.Selection) ([]json.Marshaler, int, error)) error {
	asked, err := scim.ParseQuery(c.r.URL.Query())
	if err != nil {
		return err
	}
	f, none, err := filterOf(asked.Filter, known...)
	if err != nil {
		return err
	}
	var resources []json.Marshaler
	total := 0
	if !none {
		f.Offset, f.Limit = asked.StartIndex-1, asked.Count
		if err := m.scimRead(c, func(ctx context.Context, q tenant.Querier) (err error) {
			resources, total, err = read(ctx, q, f, asked.Selection)
			return err
		}); err != nil {
			return err
		}
	}
	writeSCIM(c.w, http.StatusOK, scim.List(total, asked.StartIndex, resources))
	return nil
}

func (m *members) scimUsers(c scimCall) error {
	return m.scimList(c, []string{"id", "username", "externalid", "emails", "emails.value", "emails.type", "active"},
		func(ctx context.Context, q tenant.Querier, f tenant.DirectoryFilter, s scim.Selection) ([]json.Marshaler, int, error) {
			rows, total, err := tenant.DirectoryUsers(ctx, q, m.Schema, c.key.Tenant, c.key.Directory, f)
			var resources []json.Marshaler
			for _, row := range rows {
				u, err := userOf(row)
				if err != nil {
					return nil, 0, err
				}
				resources = append(resources, u.Resource(c.userMeta(row), s))
			}
			return resources, total, err
		})
}

// storedUser gives the record id of the connection of c.
func (m *members) storedUser(ctx context.Context, q tenant.Querier, c scimCall, id string) (tenant.DirectoryUser, error) {
	rows, _, err := tenant.DirectoryUsers(ctx, q, m.Schema, c.key.Tenant, c.key.Directory, tenant.DirectoryFilter{ID: id, Limit: 1})
	if err != nil {
		return tenant.DirectoryUser{}, err
	}
	if len(rows) == 0 {
		return tenant.DirectoryUser{}, tenant.ErrNoDirectory
	}
	return rows[0], nil
}

// endingUser is storedUser for a change that may end the person: it binds the record first to a member who came in by
// another way since the directory sent them.
func (m *members) endingUser(ctx context.Context, q tenant.Querier, t tenant.Tenant, c scimCall, id string) (tenant.DirectoryUser, error) {
	if err := tenant.BindDirectoryUser(ctx, q, m.Schema, t, c.key.Directory, id, m.SubjectType); err != nil {
		return tenant.DirectoryUser{}, err
	}
	return m.storedUser(ctx, q, c, id)
}

// answerUser answers with the record row.
func (c scimCall) answerUser(status int, row tenant.DirectoryUser) error {
	asked, err := scim.ParseQuery(url.Values{"attributes": c.r.URL.Query()["attributes"], "excludedAttributes": c.r.URL.Query()["excludedAttributes"]})
	if err != nil {
		return err
	}
	u, err := userOf(row)
	if err != nil {
		return err
	}
	meta := c.userMeta(row)
	c.w.Header().Set("ETag", meta.ETag())
	if status == http.StatusCreated {
		c.w.Header().Set("Location", meta.Location)
	}
	writeSCIM(c.w, status, u.Resource(meta, asked.Selection))
	return nil
}

func (m *members) scimUser(c scimCall) error {
	id, err := c.pathID()
	if err != nil {
		return err
	}
	var row tenant.DirectoryUser
	if err := m.scimRead(c, func(ctx context.Context, q tenant.Querier) (err error) {
		row, err = m.storedUser(ctx, q, c, id)
		return err
	}); err != nil {
		return err
	}
	return c.answerUser(http.StatusOK, row)
}

func (m *members) scimAddUser(c scimCall) error {
	u, err := scim.ParseUser(c.body, scim.User{})
	if err != nil {
		return err
	}
	u.ID = NewID()
	row, err := rowOf(u, c.key)
	if err != nil {
		return err
	}
	var stored tenant.DirectoryUser
	if err := m.scimWrite(c, func(ctx context.Context, _ *sql.Tx, q tenant.Querier, t tenant.Tenant, _ actor) (directoryChange, error) {
		if err := tenant.PutDirectoryUser(ctx, q, m.Schema, t, c.key.Directory, m.SubjectType, row, true); err != nil {
			return directoryChange{}, err
		}
		var err error
		stored, err = m.storedUser(ctx, q, c, u.ID)
		return directoryChange{command: DirectoryAddCommand, resourceType: DirectoryUserResourceType, resource: u.ID, after: map[string]any{"active": u.Active}}, err
	}); err != nil {
		return err
	}
	return c.answerUser(http.StatusCreated, stored)
}

// scimSetUser serves PUT and PATCH. The change is read against the stored person under the locks, so two of them do not
// undo each other. One that changes nothing writes nothing: a directory that says again what it said before does not take
// out whom an administrator invited since.
func (m *members) scimSetUser(c scimCall) error {
	id, err := c.pathID()
	if err != nil {
		return err
	}
	parse := scim.PatchUser
	if c.r.Method == http.MethodPut {
		parse = scim.ParseUser
	}
	var stored tenant.DirectoryUser
	if err := m.scimWrite(c, func(ctx context.Context, tx *sql.Tx, q tenant.Querier, t tenant.Tenant, by actor) (directoryChange, error) {
		var err error
		if stored, err = m.endingUser(ctx, q, t, c, id); err != nil {
			return directoryChange{}, err
		}
		if !c.userMeta(stored).Matches(c.r.Header.Get("If-Match")) {
			return directoryChange{}, errVersion
		}
		before, err := userOf(stored)
		if err != nil {
			return directoryChange{}, err
		}
		after, err := parse(c.body, before)
		if err != nil {
			return directoryChange{}, err
		}
		if after.Active == before.Active && after.UserName == before.UserName && after.ExternalID == before.ExternalID && after.DisplayName == before.DisplayName &&
			after.Name == before.Name && slices.Equal(after.Emails, before.Emails) {
			return directoryChange{}, nil
		}
		change := directoryChange{command: DirectoryChangeCommand, resourceType: DirectoryUserResourceType, resource: id,
			before: map[string]any{"active": before.Active}, after: map[string]any{"active": after.Active}}
		switch {
		case before.Active && !after.Active:
			change.command = DirectoryDisableCommand
		case !before.Active && after.Active:
			change.command = DirectoryEnableCommand
		}
		if after.ExternalID != before.ExternalID && stored.Person != "" {
			// Another external ID is another person, so the one before is out.
			if change.ended, err = m.outOfDirectory(ctx, tx, q, c.req, by, t, stored.Person); err != nil {
				return directoryChange{}, err
			}
		}
		row, err := rowOf(after, c.key)
		if err != nil {
			return directoryChange{}, err
		}
		if err := tenant.PutDirectoryUser(ctx, q, m.Schema, t, c.key.Directory, m.SubjectType, row, false); err != nil {
			return directoryChange{}, err
		}
		stored, err = m.storedUser(ctx, q, c, id)
		return change, err
	}); err != nil {
		return err
	}
	return c.answerUser(http.StatusOK, stored)
}

// outOfDirectory takes person out when they are a member, and gives them.
func (m *members) outOfDirectory(ctx context.Context, tx *sql.Tx, q tenant.Querier, req Request, by actor, t tenant.Tenant, person string) ([]string, error) {
	held, err := tenant.RolesOf(ctx, q, m.Schema, t, person)
	if err != nil || len(held) == 0 {
		return nil, err
	}
	return []string{person}, m.endByDirectory(ctx, tx, q, req, by, t, person, held)
}

func (m *members) scimEndUser(c scimCall) error {
	id, err := c.pathID()
	if err != nil {
		return err
	}
	if err := m.scimWrite(c, func(ctx context.Context, tx *sql.Tx, q tenant.Querier, t tenant.Tenant, by actor) (directoryChange, error) {
		stored, err := m.endingUser(ctx, q, t, c, id)
		if err != nil {
			return directoryChange{}, err
		}
		if !c.userMeta(stored).Matches(c.r.Header.Get("If-Match")) {
			return directoryChange{}, errVersion
		}
		change := directoryChange{command: DirectoryDeleteCommand, resourceType: DirectoryUserResourceType, resource: id, before: map[string]any{"active": stored.Active}}
		// One who was off already is out, but for whom an administrator invited since: the directory did not end that place.
		if stored.Person != "" && stored.Active {
			if change.ended, err = m.outOfDirectory(ctx, tx, q, c.req, by, t, stored.Person); err != nil {
				return directoryChange{}, err
			}
		}
		return change, tenant.DropDirectoryUser(ctx, q, m.Schema, t, c.key.Directory, id)
	}); err != nil {
		return err
	}
	c.w.WriteHeader(http.StatusNoContent)
	return nil
}

func (m *members) scimGroups(c scimCall) error {
	return m.scimList(c, []string{"id", "displayname", "externalid", "members", "members.value"},
		func(ctx context.Context, q tenant.Querier, f tenant.DirectoryFilter, s scim.Selection) ([]json.Marshaler, int, error) {
			rows, total, err := tenant.DirectoryGroups(ctx, q, m.Schema, c.key.Tenant, c.key.Directory, f)
			if err != nil {
				return nil, 0, err
			}
			resources, err := m.groupResources(ctx, q, c, rows, s)
			return resources, total, err
		})
}

// groupResources gives rows as the protocol has them. It reads the members only for an answer that has them.
func (m *members) groupResources(ctx context.Context, q tenant.Querier, c scimCall, rows []tenant.DirectoryGroup, s scim.Selection) ([]json.Marshaler, error) {
	var in map[string][]string
	if s.Has("members") && len(rows) > 0 {
		ids := make([]string, len(rows))
		for i, row := range rows {
			ids[i] = row.ID
		}
		var err error
		if in, err = tenant.DirectoryGroupMembers(ctx, q, m.Schema, c.key.Tenant, c.key.Directory, ids); err != nil {
			return nil, err
		}
	}
	var resources []json.Marshaler
	for _, row := range rows {
		g := scim.Group{ID: row.ID, ExternalID: row.ExternalID, DisplayName: row.Name, Members: in[row.ID]}
		resources = append(resources, g.Resource(c.groupMeta(row), s, c.base+"/Users"))
	}
	return resources, nil
}

func (m *members) storedGroup(ctx context.Context, q tenant.Querier, c scimCall, id string) (tenant.DirectoryGroup, error) {
	rows, _, err := tenant.DirectoryGroups(ctx, q, m.Schema, c.key.Tenant, c.key.Directory, tenant.DirectoryFilter{ID: id, Limit: 1})
	if err != nil {
		return tenant.DirectoryGroup{}, err
	}
	if len(rows) == 0 {
		return tenant.DirectoryGroup{}, tenant.ErrNoDirectory
	}
	return rows[0], nil
}

// answerGroup reads the group id and answers with it.
func (m *members) answerGroup(c scimCall, status int, id string) error {
	asked, err := scim.ParseQuery(url.Values{"attributes": c.r.URL.Query()["attributes"], "excludedAttributes": c.r.URL.Query()["excludedAttributes"]})
	if err != nil {
		return err
	}
	var row tenant.DirectoryGroup
	var resources []json.Marshaler
	if err := m.scimRead(c, func(ctx context.Context, q tenant.Querier) (err error) {
		if row, err = m.storedGroup(ctx, q, c, id); err != nil {
			return err
		}
		resources, err = m.groupResources(ctx, q, c, []tenant.DirectoryGroup{row}, asked.Selection)
		return err
	}); err != nil {
		return err
	}
	c.w.Header().Set("ETag", c.groupMeta(row).ETag())
	if status == http.StatusCreated {
		c.w.Header().Set("Location", c.groupMeta(row).Location)
	}
	writeSCIM(c.w, status, resources[0])
	return nil
}

func (m *members) scimGroup(c scimCall) error {
	id, err := c.pathID()
	if err != nil {
		return err
	}
	return m.answerGroup(c, http.StatusOK, id)
}

func (m *members) scimAddGroup(c scimCall) error {
	g, err := scim.ParseGroup(c.body, NewID())
	if err != nil {
		return err
	}
	change := tenant.GroupChange{ExternalID: &g.ExternalID, Name: &g.DisplayName, Add: g.Members}
	if err := m.putGroup(c, g.ID, DirectoryGroupAddCommand, change); err != nil {
		return err
	}
	return m.answerGroup(c, http.StatusCreated, g.ID)
}

// putGroup writes a change of a group. Its audit row has the numbers of the members, and no name.
func (m *members) putGroup(c scimCall, id, command string, change tenant.GroupChange) error {
	for _, member := range slices.Concat(change.Add, change.Remove) {
		if parsed, err := uuid.Parse(member); err != nil || parsed.String() != strings.ToLower(member) {
			return tenant.ErrDirectoryUser
		}
	}
	return m.scimWrite(c, func(ctx context.Context, _ *sql.Tx, q tenant.Querier, t tenant.Tenant, _ actor) (directoryChange, error) {
		if command != DirectoryGroupAddCommand {
			stored, err := m.storedGroup(ctx, q, c, id)
			if err != nil {
				return directoryChange{}, err
			}
			if !c.groupMeta(stored).Matches(c.r.Header.Get("If-Match")) {
				return directoryChange{}, errVersion
			}
		}
		return directoryChange{command: command, resourceType: DirectoryGroupResourceType, resource: id, after: map[string]any{"added": len(change.Add), "removed": len(change.Remove)}},
			tenant.PutDirectoryGroup(ctx, q, m.Schema, t, c.key.Directory, id, change, command == DirectoryGroupAddCommand)
	})
}

// scimSetGroup serves PUT, whose answer is the group, and PATCH, whose answer has no body unless the request asks for
// attributes: a group can have thousands of members.
func (m *members) scimSetGroup(c scimCall) error {
	id, err := c.pathID()
	if err != nil {
		return err
	}
	if c.r.Method == http.MethodPut {
		g, err := scim.ParseGroup(c.body, id)
		if err != nil {
			return err
		}
		if err := m.putGroup(c, id, DirectoryGroupSetCommand, tenant.GroupChange{ExternalID: &g.ExternalID, Name: &g.DisplayName, Reset: true, Add: g.Members}); err != nil {
			return err
		}
		return m.answerGroup(c, http.StatusOK, id)
	}
	change, err := scim.PatchGroup(c.body)
	if err != nil {
		return err
	}
	if err := m.putGroup(c, id, DirectoryGroupSetCommand, tenant.GroupChange{ExternalID: change.ExternalID, Name: change.DisplayName, Reset: change.Reset, Add: change.Add, Remove: change.Remove}); err != nil {
		return err
	}
	if c.r.URL.Query().Has("attributes") {
		return m.answerGroup(c, http.StatusOK, id)
	}
	c.w.WriteHeader(http.StatusNoContent)
	return nil
}

func (m *members) scimEndGroup(c scimCall) error {
	id, err := c.pathID()
	if err != nil {
		return err
	}
	if err := m.scimWrite(c, func(ctx context.Context, _ *sql.Tx, q tenant.Querier, t tenant.Tenant, _ actor) (directoryChange, error) {
		stored, err := m.storedGroup(ctx, q, c, id)
		if err != nil {
			return directoryChange{}, err
		}
		if !c.groupMeta(stored).Matches(c.r.Header.Get("If-Match")) {
			return directoryChange{}, errVersion
		}
		return directoryChange{command: DirectoryGroupEndCommand, resourceType: DirectoryGroupResourceType, resource: id}, tenant.DropDirectoryGroup(ctx, q, m.Schema, t, c.key.Directory, id)
	}); err != nil {
		return err
	}
	c.w.WriteHeader(http.StatusNoContent)
	return nil
}
