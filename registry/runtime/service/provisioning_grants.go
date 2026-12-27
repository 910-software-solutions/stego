package service

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"strings"
	"unicode"
	"unicode/utf8"

	"google.golang.org/grpc"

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
	resource authz.Resource
	lists    []authz.ServiceGrants
}

// ReadProvisioningGrants reads the operators and the openers that the deployment names, for the relations that the
// tenant provisioning of parts declares (ST-SUP-RP14-LC15). The generated migration job of a service that declares one
// calls it before it opens the database, so a refused list changes nothing. It refuses a list that does not parse, one
// with no person, more than MaxGrantPersons persons or the same person twice, a list for a relation that the
// declaration does not name, a list of operators that is not a list of persons, and everyone when the schema admits no
// wildcard on the relation. A person with no issuer gets the issuer of the service: the one that the declaration
// states, or IssuerSetting. Each refusal is a *SettingError that names the setting and no person.
func ReadProvisioningGrants(stated Auth, parts Parts) (ProvisioningGrants, error) {
	p := parts.Provisioning
	if p == nil {
		return ProvisioningGrants{}, errors.New("service: the grants of the tenant provisioning need the declared provisioning")
	}
	if err := p.check(); err != nil {
		return ProvisioningGrants{}, err
	}
	resource, err := authz.ServiceResource(p.ResourceType, parts.Service)
	if err != nil {
		return ProvisioningGrants{}, err
	}
	grants := ProvisioningGrants{resource: resource}
	for _, list := range []struct {
		name, file, relation, declaration string
		openers                           bool
	}{
		{OperatorsSetting, OperatorsFileSetting, p.OperatorRelation, "tenancy.provisioning.operator", false},
		{OpenersSetting, OpenersFileSetting, p.OpenerRelation, "tenancy.provisioning.opener", true},
	} {
		name, text, given, err := listSetting(list.name, list.file)
		if err != nil {
			return ProvisioningGrants{}, err
		}
		if !given {
			continue
		}
		if list.relation == "" {
			return ProvisioningGrants{}, settingError(name, "has a value, and the declaration names no relation for it; add "+list.declaration+", or remove the setting")
		}
		wanted := authz.ServiceGrants{Relation: list.relation}
		switch {
		case list.openers && text == OpenersNone:
		case list.openers && text == OpenersEveryone:
			if !p.OpenersMayBeEveryone {
				return ProvisioningGrants{}, settingError(name, "is "+OpenersEveryone+", and the authorization schema admits no wildcard on the relation "+list.relation+"; declare it as relation "+list.relation+": "+parts.SubjectType+" | "+parts.SubjectType+":*, or name the persons")
			}
			wanted.Everyone = parts.SubjectType
		default:
			if wanted.Persons, err = grantPersons(name, text, parts.SubjectType, stated, list.openers); err != nil {
				return ProvisioningGrants{}, err
			}
		}
		grants.lists = append(grants.lists, wanted)
	}
	return grants, nil
}

// listSetting gives the text of the setting name, or of the file that the setting fileName names, without the space
// around it, the name of the one that has the value, and whether one has. The file passes the checks of settingFile.
func listSetting(name, fileName string) (string, string, bool, error) {
	value, file := os.Getenv(name), os.Getenv(fileName)
	switch {
	case value == "" && file == "":
		return name, "", false, nil
	case value != "" && file != "":
		return "", "", false, settingError(name+" or "+fileName, "must be set, at most one of the two")
	case file == "":
		return name, strings.TrimSpace(value), true, nil
	}
	data, err := settingFile(fileName, file)
	if err != nil {
		return "", "", false, err
	}
	return fileName, strings.TrimSpace(string(data)), true, nil
}

// grantPersons parses the list text of the setting name to the subjects of its persons.
func grantPersons(name, text, subjectType string, stated Auth, openers bool) ([]authz.Subject, error) {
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
	subjects := make([]authz.Subject, 0, len(persons))
	seen := make(map[authz.Subject]bool, len(persons))
	for i, person := range persons {
		at := fmt.Sprintf("the person %d of the list", i+1)
		if person.Issuer == "" {
			issuer, err := declared(IssuerSetting, stated.Issuer)
			if err != nil {
				return nil, ofComponent(err, stated)
			}
			person.Issuer = issuer
		}
		switch {
		case person.Subject == "*":
			return nil, settingError(name, "has a wildcard at "+at+"; name each person")
		case !grantPart(person.Subject) || !grantPart(person.Issuer):
			return nil, settingError(name, fmt.Sprintf("has no valid subject or issuer at %s: each is text of 1 to %d bytes with no control character", at, maxGrantPart))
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
func (g ProvisioningGrants) apply(ctx context.Context, conn grpc.ClientConnInterface) error {
	for _, list := range g.lists {
		added, removed, err := authz.SetServiceGrants(ctx, conn, g.resource, list)
		if err != nil {
			return fmt.Errorf("the relation %s: %w", list.Relation, err)
		}
		slog.InfoContext(ctx, "the migration job set the persons of a relation of the tenant provisioning", otel.SlogEventKey, GrantsEvent,
			"relation", list.Relation, "added", added, "removed", removed, "everyone", list.Everyone != "")
	}
	return nil
}
