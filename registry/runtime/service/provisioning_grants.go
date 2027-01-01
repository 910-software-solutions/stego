package service

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	v1 "github.com/authzed/authzed-go/proto/authzed/api/v1"
	"google.golang.org/grpc"
	"google.golang.org/grpc/status"

	"github.com/910-software-solutions/stego/registry/runtime/account"
	"github.com/910-software-solutions/stego/registry/runtime/authz"
	"github.com/910-software-solutions/stego/registry/runtime/otel"
)

// The settings of the migration job that name who may manage the tenants of the service and who may open one
// (ST-SUP-RP14-LC15). Each is the list itself or the absolute path of a file that holds it, and each is optional.
const (
	// OperatorsSetting is a JSON list of 1 to MaxGrantPersons persons, such as [{"subject": "ann"}]: subject is the sub
	// claim of the person, and issuer the issuer of their tokens, which is the issuer of the service when it is left out.
	OperatorsSetting     = "STEGO_PROVISIONING_OPERATORS"
	OperatorsFileSetting = "STEGO_PROVISIONING_OPERATORS_FILE"
	// OpenersSetting is OpenersNone, OpenersEveryone or a list of the form of OperatorsSetting.
	OpenersSetting     = "STEGO_PROVISIONING_OPENERS"
	OpenersFileSetting = "STEGO_PROVISIONING_OPENERS_FILE"
)

// The two words that OpenersSetting takes in place of a list: nobody, and each person that the identity provider signs
// in for the service.
const (
	OpenersNone     = "none"
	OpenersEveryone = "everyone"
)

// MaxGrantPersons is the most persons of one list.
const MaxGrantPersons = 1000

// maxGrantPart is the longest subject or issuer of a person of a list, in bytes.
const maxGrantPart = 1024

// GrantsEvent is the event name of the line that the migration job writes for each relation whose list it set.
const GrantsEvent = "migrate.provisioning.grants_set"

// ProvisioningGrants are the operators and the openers that the deployment names, checked against the declaration. The
// zero value names none, and the migration job then reads and writes no such grant (ST-SUP-RP14-LC15).
type ProvisioningGrants struct {
	resource    authz.Resource
	subjectType string
	lists       []grantList
}

// grantList is the exact list of the persons of one relation of the service-level resource.
type grantList struct {
	relation string
	// persons are the sign-ins that name the persons; the job makes the account of each that has none.
	persons []account.SignIn
	// everyone is the subject type whose wildcard holds the relation, such as user for user:*, or empty; persons is
	// then empty.
	everyone string
}

// OpenToEveryoneEvent is the event name of the line of a migration job whose deployment lets everyone open a tenant.
// docs/operations.md describes it.
const OpenToEveryoneEvent = "migrate.provisioning.open_to_everyone"

// ReadProvisioningGrants reads the operators and the openers that the deployment names, for the relations that the
// tenant provisioning of parts declares (ST-SUP-RP14-LC15). The generated migration job of a service that declares one
// calls it before it opens the database, so a refused list changes nothing. It refuses a list that does not parse, one
// with no person, more than MaxGrantPersons persons or the same person twice, a list for a relation that the
// declaration does not name, a list of operators that is not a list of persons, and everyone when the schema admits no
// wildcard on the relation. A person with no issuer gets the issuer of the service: the one that the declaration
// states, IssuerSetting, or the one of a list with one provider (soleIssuer). Each refusal is a *SettingError that names the setting and no person.
func ReadProvisioningGrants(stated Auth, parts Parts) (*ProvisioningGrants, error) {
	p := parts.Provisioning
	if p == nil {
		return nil, errors.New("service: the grants of the tenant provisioning need the declared provisioning")
	}
	if err := p.check(); err != nil {
		return nil, err
	}
	resource, err := authz.ServiceResource(p.ResourceType, parts.Service)
	if err != nil {
		return nil, err
	}
	operators, err := listSetting(OperatorsSetting, OperatorsFileSetting)
	if err != nil {
		return nil, err
	}
	openers, err := listSetting(OpenersSetting, OpenersFileSetting)
	if err != nil {
		return nil, err
	}
	grants := &ProvisioningGrants{resource: resource, subjectType: parts.SubjectType}
	if operators.given {
		if p.OperatorRelation == "" {
			return nil, noRelation(operators.setting, "tenancy.provisioning.operator")
		}
		wanted := grantList{relation: p.OperatorRelation}
		if wanted.persons, err = grantPersons(operators, stated, false); err != nil {
			return nil, err
		}
		grants.lists = append(grants.lists, wanted)
	}
	if openers.given {
		if p.OpenerRelation == "" {
			return nil, noRelation(openers.setting, "tenancy.provisioning.opener")
		}
		wanted := grantList{relation: p.OpenerRelation}
		switch {
		case openers.text == OpenersNone:
		case openers.text == OpenersEveryone && !p.OpenersMayBeEveryone:
			return nil, settingError(openers.setting, "is "+OpenersEveryone+", and the authorization schema admits no wildcard on the relation "+p.OpenerRelation+"; declare it as relation "+p.OpenerRelation+": "+parts.SubjectType+" | "+parts.SubjectType+":*, or name the persons")
		case openers.text == OpenersEveryone:
			wanted.everyone = parts.SubjectType
			// A provider that anybody can join makes everyone a stranger too. An app may want that, so it is no refusal.
			slog.Warn("service: each person of each sign-in provider may open a tenant; name the persons when a provider lets anybody make an account",
				otel.SlogEventKey, OpenToEveryoneEvent, "setting", openers.setting)
		default:
			if wanted.persons, err = grantPersons(openers, stated, true); err != nil {
				return nil, err
			}
		}
		grants.lists = append(grants.lists, wanted)
	}
	return grants, nil
}

// noRelation is the refusal of a list for which the declaration names no relation.
func noRelation(setting, field string) error {
	return settingError(setting, "has a value, and the declaration names no relation for it; add "+field+", or remove the setting")
}

// listText is the text of a list that the deployment gives: the setting that has it, the setting itself or the one of
// its file, and whether one has.
type listText struct {
	setting, text string
	given         bool
}

// listSetting gives the text of the setting name, or of the file that the setting fileName names, without the space
// around it. The file passes the checks of settingFile.
func listSetting(name, fileName string) (listText, error) {
	value, file := os.Getenv(name), os.Getenv(fileName)
	switch {
	case value == "" && file == "":
		return listText{}, nil
	case value != "" && file != "":
		return listText{}, settingError(name+" or "+fileName, "must be set, at most one of the two")
	case file == "":
		return listText{setting: name, text: strings.TrimSpace(value), given: true}, nil
	}
	data, err := settingFile(fileName, file)
	if err != nil {
		return listText{}, err
	}
	return listText{setting: fileName, text: strings.TrimSpace(string(data)), given: true}, nil
}

// grantPersons parses the list to the subjects of its persons.
func grantPersons(list listText, stated Auth, openers bool) ([]account.SignIn, error) {
	name, text := list.setting, list.text
	form := `is no list of persons, such as [{"subject": "ann"}]`
	none := "names no person; name at least one, or remove the setting to leave the grants as they are"
	if openers {
		form += ", and not " + OpenersNone + " or " + OpenersEveryone
		none = "names no person; to let nobody open a tenant, write " + OpenersNone
	}
	var persons []struct {
		Subject string `json:"subject"`
		Issuer  string `json:"issuer"`
	}
	decoder := json.NewDecoder(strings.NewReader(text))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&persons); err != nil || !bytes.HasPrefix([]byte(text), []byte("[")) {
		return nil, settingError(name, form)
	}
	if _, err := decoder.Token(); !errors.Is(err, io.EOF) {
		return nil, settingError(name, form)
	}
	if len(persons) == 0 {
		return nil, settingError(name, none)
	}
	if len(persons) > MaxGrantPersons {
		return nil, settingError(name, fmt.Sprintf("names more than %d persons", MaxGrantPersons))
	}
	signIns := make([]account.SignIn, 0, len(persons))
	seen := make(map[account.SignIn]bool, len(persons))
	for i, person := range persons {
		at := fmt.Sprintf("the person %d of the list", i+1)
		if person.Issuer == "" {
			issuer, err := soleIssuer(stated)
			if errors.Is(err, errManyIssuers) {
				return nil, settingError(name, "has no issuer at "+at+": the service has more than one sign-in provider, so name the issuer of each person")
			}
			if err != nil {
				return nil, err
			}
			person.Issuer = issuer
		}
		switch {
		case person.Subject == "*":
			return nil, settingError(name, "has a wildcard at "+at+"; name each person")
		case !grantPart(person.Subject) || !grantPart(person.Issuer):
			return nil, settingError(name, fmt.Sprintf("has no valid subject or issuer at %s: each is text of 1 to %d bytes with no control character", at, maxGrantPart))
		case seen[account.SignIn{Issuer: person.Issuer, Subject: person.Subject}]:
			return nil, settingError(name, "names the same person twice, the second time at "+at)
		}
		in := account.SignIn{Issuer: person.Issuer, Subject: person.Subject}
		seen[in] = true
		signIns = append(signIns, in)
	}
	return signIns, nil
}

// grantPart tells whether a subject or an issuer is not empty, is at most maxGrantPart bytes, is valid UTF-8 and holds
// no control character, as an administrator of Provision (ST-SUP-RC27-OC13).
func grantPart(value string) bool {
	return value != "" && len(value) <= maxGrantPart && utf8.ValidString(value) && !strings.ContainsFunc(value, unicode.IsControl)
}

// subjects gives the subject of each person of list, each once, and makes the account of each who has none, in one
// transaction of db as the role owner, which commits before a grant names the account.
func (g *ProvisioningGrants) subjects(ctx context.Context, db *sql.Conn, owner, schema string, list grantList) (_ []authz.Subject, err error) {
	if len(list.persons) == 0 {
		return nil, nil
	}
	issuers := make([]string, len(list.persons))
	for i, in := range list.persons {
		issuers[i] = in.Issuer
	}
	accounts, err := account.ForJob(schema, issuers)
	if err != nil {
		return nil, err
	}
	tx, err := db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelReadCommitted})
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback() }()
	if _, err := tx.ExecContext(ctx, "SET LOCAL ROLE "+quote(owner)); err != nil {
		return nil, err
	}
	if err := tellTakenOff(ctx, tx, schema, list); err != nil {
		return nil, err
	}
	ids, err := accounts.EnsureAll(ctx, tx, list.persons)
	if err != nil {
		return nil, err
	}
	subjects := make([]authz.Subject, 0, len(ids))
	for _, id := range ids {
		subject, err := authz.AccountSubject(g.subjectType, id)
		if err != nil {
			return nil, err
		}
		if !slices.Contains(subjects, subject) {
			subjects = append(subjects, subject)
		}
	}
	return subjects, tx.Commit()
}

// SignInTakenOffEvent is the event name of the line of a listed person whose sign-in was taken off an account. docs/operations.md
// describes it.
const SignInTakenOffEvent = "migrate.provisioning.sign_in_taken_off"

// tellTakenOff writes a line for each person of list whose sign-in opens no account and was taken off one,
// by the person or by a recovery of the account. The job makes a
// new account for it and gives that one the relation, as the list says. This is wrong when the person took the sign-in off
// because somebody else has it, and only the operator can know.
func tellTakenOff(ctx context.Context, tx *sql.Tx, schema string, list grantList) error {
	for i, in := range list.persons {
		digest := sha256.Sum256([]byte(in.Issuer + "\x00" + in.Subject))
		var off bool
		if err := tx.QueryRowContext(ctx, "SELECT EXISTS (SELECT 1 FROM "+quote(schema)+".stego_sign_in_changes WHERE sign_in = $1 AND change IN ('detached', 'ended')) AND NOT EXISTS (SELECT 1 FROM "+
			quote(schema)+".stego_sign_ins WHERE issuer = $2 AND subject = $3)", digest[:], in.Issuer, in.Subject).Scan(&off); err != nil {
			return err
		}
		if off {
			slog.WarnContext(ctx, "the migration job gives a relation to a sign-in that was taken off its account", otel.SlogEventKey, SignInTakenOffEvent,
				"relation", list.relation, "place", i+1, "stego.remedy",
				"put the sign-in that the person uses now in the list, and run the job again")
		}
	}
	return nil
}

// apply makes each relation hold exactly its list, and writes one line for each with the relation and the counts and
// no person.
func (g *ProvisioningGrants) apply(ctx context.Context, conn grpc.ClientConnInterface, db *sql.Conn, owner, schema string) error {
	for _, list := range g.lists {
		persons, err := g.subjects(ctx, db, owner, schema, list)
		if err != nil {
			return fmt.Errorf("the accounts of the relation %s: %w", list.relation, err)
		}
		added, removed := 0, 0
		// A person can move their sign-in to another account between the read of the accounts and the write of the grants:
		// the accounts are read again after the write, and the grants follow them.
		for range 3 {
			more, less, err := list.set(ctx, v1.NewPermissionsServiceClient(conn), g.resource, persons)
			if err != nil {
				return fmt.Errorf("the relation %s: %w", list.relation, err)
			}
			added, removed = added+more, removed+less
			now, err := g.subjects(ctx, db, owner, schema, list)
			if err != nil {
				return fmt.Errorf("the accounts of the relation %s: %w", list.relation, err)
			}
			if slices.Equal(now, persons) {
				break
			}
			persons = now
		}
		slog.InfoContext(ctx, "the migration job set the persons of a relation of the tenant provisioning", otel.SlogEventKey, GrantsEvent,
			"relation", list.relation, "added", added, "removed", removed, "everyone", list.everyone != "")
	}
	return nil
}

// maxGrantUpdates is the most updates of one WriteRelationships request: SpiceDB refuses a request of more than 1,000
// by default.
const maxGrantUpdates = 500

// set makes the tuples of the relation on the service-level resource exactly those of the list, and gives the count
// that it added and the count that it removed. It reads the tuples of this one resource and relation at full
// consistency and writes only the difference, so it touches no other resource and no other relation. A tuple of another
// form, such as a group, a caveat or an expiration, is not one of the list, so it goes. The deletes come first, so when
// a large difference takes more than one request and the job stops between two, a removed person is gone; the next run
// of the job completes the list.
//
// The write is here, unexported, and not in the authorization runtime: that package has no wildcard subject and no
// write to a resource with no tenant (ST-SUP-RP06-LC07, ST-SUP-RP06-LC22), so no handle, relay, fill or generated
// request path can write these tuples.
func (l grantList) set(ctx context.Context, permissions v1.PermissionsServiceClient, resource authz.Resource, subjects []authz.Subject) (added, removed int, err error) {
	if l.relation == "" || resource.Type == "" || resource.ID == "" {
		return 0, 0, errors.New("the grants name no relation of one resource")
	}
	if l.everyone != "" {
		subjects = []authz.Subject{{Type: l.everyone, ID: "*"}}
	}
	missing := make(map[authz.Subject]bool, len(subjects))
	for _, subject := range subjects {
		missing[subject] = true
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	stream, err := permissions.ReadRelationships(ctx, &v1.ReadRelationshipsRequest{
		Consistency:        &v1.Consistency{Requirement: &v1.Consistency_FullyConsistent{FullyConsistent: true}},
		RelationshipFilter: &v1.RelationshipFilter{ResourceType: resource.Type, OptionalResourceId: resource.ID, OptionalRelation: l.relation},
	})
	if err != nil {
		return 0, 0, &grantError{step: "read the grants", err: err}
	}
	var updates []*v1.RelationshipUpdate
	for {
		response, err := stream.Recv()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return 0, 0, &grantError{step: "read the grants", err: err}
		}
		held := response.GetRelationship()
		subject := authz.Subject{Type: held.GetSubject().GetObject().GetObjectType(), ID: held.GetSubject().GetObject().GetObjectId()}
		if held.GetSubject().GetOptionalRelation() == "" && missing[subject] {
			if held.GetOptionalCaveat() == nil && held.GetOptionalExpiresAt() == nil {
				delete(missing, subject)
			}
			// A person with a caveat or an expiration stays missing: the touch below replaces that tuple.
			continue
		}
		updates = append(updates, &v1.RelationshipUpdate{Operation: v1.RelationshipUpdate_OPERATION_DELETE,
			Relationship: &v1.Relationship{Resource: held.GetResource(), Relation: held.GetRelation(), Subject: held.GetSubject()}})
	}
	removed = len(updates)
	for _, subject := range subjects {
		if !missing[subject] {
			continue
		}
		added++
		updates = append(updates, &v1.RelationshipUpdate{Operation: v1.RelationshipUpdate_OPERATION_TOUCH,
			Relationship: &v1.Relationship{Resource: &v1.ObjectReference{ObjectType: resource.Type, ObjectId: resource.ID}, Relation: l.relation,
				Subject: &v1.SubjectReference{Object: &v1.ObjectReference{ObjectType: subject.Type, ObjectId: subject.ID}}}})
	}
	for len(updates) > 0 {
		part := updates[:min(len(updates), maxGrantUpdates)]
		updates = updates[len(part):]
		if _, err := permissions.WriteRelationships(ctx, &v1.WriteRelationshipsRequest{Updates: part}); err != nil {
			return 0, 0, &grantError{step: "write the grants", err: err}
		}
	}
	return added, removed, nil
}

// grantError is a call to SpiceDB that failed while the job set the grants. Its text holds the step and the code of the
// call, and never the text of the provider, which can name a person.
type grantError struct {
	step string
	err  error
}

func (e *grantError) Error() string {
	return "SpiceDB did not " + e.step + " of the tenant provisioning: " + status.Code(e.err).String()
}

// CauseClass gives the fixed class of the failure for the failure record of the job (StepError.CauseClass).
func (e *grantError) CauseClass() string { return authz.StatusClass(e.err) }
