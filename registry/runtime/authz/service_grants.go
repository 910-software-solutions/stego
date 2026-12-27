package authz

import (
	"context"
	"errors"
	"io"

	v1 "github.com/authzed/authzed-go/proto/authzed/api/v1"
	"google.golang.org/grpc"
)

// maxServiceGrantUpdates is the most updates of one WriteRelationships request of SetServiceGrants: SpiceDB refuses a
// request of more than 1,000 by default.
const maxServiceGrantUpdates = 500

// ServiceGrants is the exact list of the persons of one relation of the service-level resource of the tenant
// provisioning (ServiceResource), which the deployment names (ST-SUP-RP14-LC15).
type ServiceGrants struct {
	// Relation is the relation of the resource type, such as operator.
	Relation string
	// Persons are the persons that hold it, each from PersonSubject.
	Persons []Subject
	// Everyone is the subject type whose wildcard holds the relation, such as user for user:*, or empty. With it,
	// Persons is empty.
	Everyone string
}

// subjects gives the wanted subjects, and refuses a list of persons and everyone at once, and a person that is no
// person: a wildcard, or a subject of the type service_account.
func (g ServiceGrants) subjects() ([]Subject, error) {
	if g.Everyone != "" {
		if len(g.Persons) > 0 {
			return nil, errors.New("authz: the grants of a service-level resource name persons or everyone, not the two")
		}
		if err := validType("subject", g.Everyone); err != nil {
			return nil, err
		}
		if g.Everyone == ServiceAccountType {
			return nil, errors.New("authz: everyone is a type of persons, not service_account")
		}
		// The one wildcard that the runtime writes. No request path reaches it: Tuple and Filter refuse the ID *.
		return []Subject{{Type: g.Everyone, ID: "*"}}, nil
	}
	for _, person := range g.Persons {
		if err := person.valid(); err != nil {
			return nil, err
		}
		if person.Type == ServiceAccountType {
			return nil, errors.New("authz: a person cannot have the subject type service_account")
		}
	}
	return g.Persons, nil
}

// SetServiceGrants makes the tuples of the relation of g on the service-level resource exactly those of g, and gives
// the count that it added and the count that it removed (ST-SUP-RP14-LC15). It is for the migration job alone, which
// holds the preshared key to write the schema: no handle, relay, fill or generated request path calls it
// (ST-SUP-RP06-LC22). It refuses a tenant-qualified resource ID, reads the tuples of this one resource and relation at
// full consistency, and writes only the difference, so it touches no other resource and no other relation. A tuple of
// another form, such as a group, a caveat or an expiration, is not one of g, so it goes. The deletes come first, so
// when a large difference takes more than one request and the job stops between two, a removed person is gone; the next
// run of the job completes the list.
func SetServiceGrants(ctx context.Context, conn grpc.ClientConnInterface, resource Resource, g ServiceGrants) (added, removed int, err error) {
	if conn == nil {
		return 0, 0, errors.New("authz: SetServiceGrants needs the SpiceDB connection")
	}
	if err := resource.service(); err != nil {
		return 0, 0, err
	}
	if err := validType("relation", g.Relation); err != nil {
		return 0, 0, err
	}
	subjects, err := g.subjects()
	if err != nil {
		return 0, 0, err
	}
	missing := make(map[Subject]bool, len(subjects))
	for _, subject := range subjects {
		missing[subject] = true
	}
	permissions := v1.NewPermissionsServiceClient(conn)
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	stream, err := permissions.ReadRelationships(ctx, &v1.ReadRelationshipsRequest{
		Consistency:        &v1.Consistency{Requirement: &v1.Consistency_FullyConsistent{FullyConsistent: true}},
		RelationshipFilter: &v1.RelationshipFilter{ResourceType: resource.Type, OptionalResourceId: resource.ID, OptionalRelation: g.Relation},
	})
	if err != nil {
		return 0, 0, spiceError("read the grants of the service-level resource", err)
	}
	var updates []*v1.RelationshipUpdate
	for {
		response, err := stream.Recv()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return 0, 0, spiceError("read the grants of the service-level resource", err)
		}
		held := response.GetRelationship()
		subject := Subject{Type: held.GetSubject().GetObject().GetObjectType(), ID: held.GetSubject().GetObject().GetObjectId()}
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
		delete(missing, subject)
		added++
		updates = append(updates, &v1.RelationshipUpdate{Operation: v1.RelationshipUpdate_OPERATION_TOUCH,
			Relationship: &v1.Relationship{Resource: spiceObject(resource.Type, resource.ID), Relation: g.Relation, Subject: spiceSubject(subject, "")}})
	}
	for len(updates) > 0 {
		part := updates[:min(len(updates), maxServiceGrantUpdates)]
		updates = updates[len(part):]
		if _, err := permissions.WriteRelationships(ctx, &v1.WriteRelationshipsRequest{Updates: part}); err != nil {
			return 0, 0, spiceError("write the grants of the service-level resource", err)
		}
	}
	return added, removed, nil
}
