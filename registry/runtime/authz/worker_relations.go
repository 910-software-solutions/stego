package authz

import (
	"context"
	"errors"
	"slices"
	"strings"

	v1 "github.com/authzed/authzed-go/proto/authzed/api/v1"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"

	"go.opentelemetry.io/otel/attribute"
	otellog "go.opentelemetry.io/otel/log"
)

// WorkerRelationPrefix starts the name of each relation of the type tenant that is reserved for the declared
// workers: worker_<name in snake case> (ST-SUP-RC35-OC13).
const WorkerRelationPrefix = "worker_"

// workerRelationPart is the most relationships that one call of RemoveWorkerRelations deletes.
const workerRelationPart = 1000

// RemoveWorkerRelations deletes the relationships of each worker relation of the type tenant that SpiceDB serves and
// that keep does not name, so the schema of a release that takes a worker out can take its relation out too. SpiceDB
// refuses a schema that removes a relation with relationships. The migration job calls it before it writes the
// schema. It touches no relation without the prefix WorkerRelationPrefix, and gives the relations that it emptied.
func RemoveWorkerRelations(ctx context.Context, conn grpc.ClientConnInterface, keep []string) ([]string, error) {
	s, err := NewSpiceDB(conn)
	if err != nil {
		return nil, err
	}
	served, err := s.RelationsOf(ctx, TenantType)
	var provider *providerError
	if errors.Is(err, ErrNoDefinition) || errors.As(err, &provider) && provider.code == codes.NotFound {
		// A new SpiceDB, or a schema with no worker relation.
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var emptied []string
	for _, relation := range served {
		if !strings.HasPrefix(relation, WorkerRelationPrefix) || slices.Contains(keep, relation) {
			continue
		}
		for more := true; more; {
			response, err := s.permissions.DeleteRelationships(ctx, &v1.DeleteRelationshipsRequest{
				RelationshipFilter:            &v1.RelationshipFilter{ResourceType: TenantType, OptionalRelation: relation},
				OptionalLimit:                 workerRelationPart,
				OptionalAllowPartialDeletions: true,
			})
			if err != nil {
				return nil, spiceError("delete the relationships of a removed worker", err)
			}
			more = response.GetDeletionProgress() == v1.DeleteRelationshipsResponse_DELETION_PROGRESS_PARTIAL
		}
		emptied = append(emptied, relation)
	}
	return emptied, nil
}

// RelationReader reads the relations of a definition of the schema that the provider serves. authz.SpiceDB is one.
type RelationReader interface {
	RelationsOf(ctx context.Context, definition string) ([]string, error)
}

// RemovedWorkerEvent is the event name of the line of a relationship of a removed worker that the relay leaves out.
const RemovedWorkerEvent = "authz.worker_tuple.removed"

// removedWorker tells whether the tuple is of a worker relation that the served schema does not have. The migration
// job of a newer release writes its schema before the release starts, so a worker relation that SpiceDB does not
// serve is of a worker that a release took out, and a write or a delete of its tuple has nothing left to do. The
// controller of the release before can stage such a tuple until it stops.
func (r *Relay) removedWorker(ctx context.Context, tuple Tuple) (bool, error) {
	if tuple.Resource.Type != TenantType || !strings.HasPrefix(tuple.Relation, WorkerRelationPrefix) {
		return false, nil
	}
	reader, ok := r.relationships.(RelationReader)
	if !ok {
		return false, nil
	}
	served, err := reader.RelationsOf(ctx, TenantType)
	if err != nil && !errors.Is(err, ErrNoDefinition) {
		return false, err
	}
	if slices.Contains(served, tuple.Relation) {
		return false, nil
	}
	if r.logger != nil {
		var record otellog.Record
		record.SetEventName(RemovedWorkerEvent)
		record.SetSeverity(otellog.SeverityInfo)
		record.SetSeverityText("INFO")
		record.SetBody(attribute.StringValue("the relay left out a tuple of a worker that a release removed"))
		record.AddAttributes(attribute.String("stego.relation", tuple.Relation))
		r.logger.Emit(context.WithoutCancel(ctx), record)
	}
	return true, nil
}
