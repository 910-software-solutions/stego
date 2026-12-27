package service

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	v1 "github.com/authzed/authzed-go/proto/authzed/api/v1"
	"google.golang.org/grpc"
	"google.golang.org/grpc/status"

	"github.com/910-software-solutions/stego/registry/runtime/authn"
	"github.com/910-software-solutions/stego/registry/runtime/authz"
	"github.com/910-software-solutions/stego/registry/runtime/otel"
	"github.com/910-software-solutions/stego/registry/runtime/tenant"
)

// The settings of the migration job that name who may manage the tenants of the service and who may open one
// (ST-SUP-RP14-LC15). Each is the list itself or the absolute path of a file that holds it, and each is optional.
const (
	// OperatorsSetting is a JSON list of 1 to MaxGrantPersons persons, such as [{"subject": "ann"}]: subject is the sub
	// claim of the person, and issuer the issuer of their tokens, which is the issuer of the service when it is left
	// out. The grant holds the person issuer, so the present issuer, the known-as issuer and the former issuer name the
	// same person, and any other issuer is refused (ST-SUP-RP13-LC25, LC26, ST-SUP-RP14-LC15).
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
	resource authz.Resource
	lists    []grantList
	// issuer is empty when the deployment gives no issuer: then no list names a person, and there is nothing to compare.
	issuer PersonIssuer
}

// PersonIssuer is the person issuer of the settings of the migration job, whose persons the job writes, and the value of
// ReplacesSetting. The job compares both with the person issuer row before it writes (ST-SUP-RP14-LC18).
type PersonIssuer struct {
	person, replaces string
	// component is the auth provider, which a refusal names.
	component string
}

// readPersonIssuer reads the person issuer of the service from the declaration and the environment.
func readPersonIssuer(stated Auth) (PersonIssuer, error) {
	issuer, err := declared(IssuerSetting, stated.Issuer)
	if err != nil {
		return PersonIssuer{}, ofComponent(err, stated)
	}
	known, err := readKnownAs(stated, issuer)
	if err != nil {
		return PersonIssuer{}, ofComponent(err, stated)
	}
	person, err := authn.PersonIssuer(issuer, known)
	if err != nil {
		return PersonIssuer{}, err
	}
	return PersonIssuer{person: person, replaces: os.Getenv(ReplacesSetting), component: stated.Component}, nil
}

// grantList is the exact list of the persons of one relation of the service-level resource.
type grantList struct {
	relation string
	persons  []authz.Subject
	// everyone is the subject type whose wildcard holds the relation, such as user for user:*, or empty; persons is
	// then empty.
	everyone string
}

// ReadProvisioningGrants reads the operators and the openers that the deployment names, for the relations that the
// tenant provisioning of parts declares (ST-SUP-RP14-LC15). The generated migration job of a service that declares one
// calls it before it opens the database, so a refused list changes nothing. It refuses a list that does not parse, one
// with no person, more than MaxGrantPersons persons or the same person twice, a list for a relation that the
// declaration does not name, a list of operators that is not a list of persons, and everyone when the schema admits no
// wildcard on the relation. A person with no issuer gets the issuer of the service: the one that the declaration
// states, or IssuerSetting. A person of that issuer gets the person issuer, as the verifier gives it to the caller, so
// it also refuses a known-as issuer that ReadSettings refuses (ST-SUP-RP13-LC25), and an issuer that differs from the
// declared one. Each refusal is a *SettingError that names the setting and no person.
func ReadProvisioningGrants(stated Auth, parts Parts) (*ProvisioningGrants, error) {
	p := parts.Provisioning
	if p == nil {
		return nil, errors.New("service: the grants of the tenant provisioning need the declared provisioning")
	}
	if err := p.check(parts.Membership != nil); err != nil {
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
	grants := &ProvisioningGrants{resource: resource}
	if operators.given {
		if p.OperatorRelation == "" {
			return nil, noRelation(operators.setting, "tenancy.provisioning.operator")
		}
		wanted := grantList{relation: p.OperatorRelation}
		if wanted.persons, err = grantPersons(operators, parts.SubjectType, stated, false); err != nil {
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
		default:
			if wanted.persons, err = grantPersons(openers, parts.SubjectType, stated, true); err != nil {
				return nil, err
			}
		}
		grants.lists = append(grants.lists, wanted)
	}
	if len(grants.lists) > 0 && (stated.Issuer != "" || os.Getenv(IssuerSetting) != "") {
		if grants.issuer, err = readPersonIssuer(stated); err != nil {
			return nil, err
		}
	}
	return grants, nil
}

// check refuses the job when the database holds the persons of another person issuer than the one of the settings
// and ReplacesSetting does not name it, as the start of a pod does (ST-SUP-RP14-LC18). It reads the row and writes
// nothing.
func (p PersonIssuer) check(ctx context.Context, conn *sql.Conn, schema string) error {
	err := tenant.CheckPersonIssuer(ctx, conn, schema, p.person, p.replaces)
	switch {
	case errors.Is(err, tenant.ErrPersonIssuer):
		return changedIssuer(p.component)
	case errors.Is(err, tenant.ErrNoPersonIssuer):
		// A first install, or the first job of the release that brings the table: no start has recorded an issuer.
		return nil
	}
	return err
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
func grantPersons(list listText, subjectType string, stated Auth, openers bool) ([]authz.Subject, error) {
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
	issuer, err := declared(IssuerSetting, stated.Issuer)
	if err != nil {
		return nil, ofComponent(err, stated)
	}
	known, err := readKnownAs(stated, issuer)
	if err != nil {
		return nil, ofComponent(err, stated)
	}
	personIssuer, err := authn.PersonIssuer(issuer, known)
	if err != nil {
		return nil, err
	}
	former, _, err := readFormer(stated, issuer, stated.Audience, known, time.Now())
	if err != nil {
		return nil, ofComponent(err, stated)
	}
	subjects := make([]authz.Subject, 0, len(persons))
	seen := make(map[authz.Subject]bool, len(persons))
	for i, person := range persons {
		at := fmt.Sprintf("the person %d of the list", i+1)
		if person.Issuer == "" {
			person.Issuer = issuer
		}
		switch {
		case person.Subject == "*":
			return nil, settingError(name, "has a wildcard at "+at+"; name each person")
		case !grantPart(person.Subject) || !grantPart(person.Issuer):
			return nil, settingError(name, fmt.Sprintf("has no valid subject or issuer at %s: each is text of 1 to %d bytes with no control character", at, maxGrantPart))
		}
		// The service accepts no token of another issuer, so a grant to a person of one would wait for nobody, and an entry
		// that names an address from between two moves would take the grant from its person (ST-SUP-RP14-LC15).
		switch person.Issuer {
		case issuer, former.Issuer:
			person.Issuer = personIssuer
		case personIssuer:
		default:
			return nil, settingError(name, "names an issuer at "+at+" that is not the present, the known-as or the former issuer of the service; leave the issuer out")
		}
		subject, err := authz.PersonSubject(subjectType, person.Issuer, person.Subject)
		switch {
		case errors.Is(err, authz.ErrSubjectTooLong):
			return nil, settingError(name, "has a subject and an issuer that are too long together at "+at)
		case err != nil:
			return nil, settingError(name, "has no valid person at "+at)
		case seen[subject]:
			return nil, settingError(name, "names the same person twice, the second time at "+at)
		}
		seen[subject] = true
		subjects = append(subjects, subject)
	}
	return subjects, nil
}

// grantPart tells whether a subject or an issuer is not empty, is at most maxGrantPart bytes, is valid UTF-8 and holds
// no control character, as an administrator of Provision (ST-SUP-RC27-OC13).
func grantPart(value string) bool {
	return value != "" && len(value) <= maxGrantPart && utf8.ValidString(value) && !strings.ContainsFunc(value, unicode.IsControl)
}

// apply makes each relation hold exactly its list, and writes one line for each with the relation and the counts and
// no person.
func (g *ProvisioningGrants) apply(ctx context.Context, conn grpc.ClientConnInterface) error {
	for _, list := range g.lists {
		added, removed, err := list.set(ctx, v1.NewPermissionsServiceClient(conn), g.resource)
		if err != nil {
			return fmt.Errorf("the relation %s: %w", list.relation, err)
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
func (l grantList) set(ctx context.Context, permissions v1.PermissionsServiceClient, resource authz.Resource) (added, removed int, err error) {
	if l.relation == "" || resource.Type == "" || resource.ID == "" {
		return 0, 0, errors.New("the grants name no relation of one resource")
	}
	subjects := l.persons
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
