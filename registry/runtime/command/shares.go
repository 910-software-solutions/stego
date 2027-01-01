package command

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/910-software-solutions/stego/registry/runtime/authz"
	"github.com/910-software-solutions/stego/registry/runtime/internal/staging"
	"github.com/910-software-solutions/stego/registry/runtime/tenant"
)

// This file holds what the runtime does with the shares of a service with guests (ST-SUP-RP04-LC23): it ends the shares of a
// row with the row, and it keeps the shares of a person in line with their membership.

// SharedEntity is an entity whose rows a person can get a share of.
type SharedEntity struct {
	// ResourceType is the resource type of the entity, and Relations those of its relations that a share gives, with each
	// one that the schema still has and that an earlier release gave.
	ResourceType string
	Relations    []string
	// GivenBy is the permission on a row that gives each relation, by the relation. A relation of Relations that is not
	// in it can be ended, and nobody can give it.
	GivenBy map[string]string
	// LockRow locks the row $2 of the tenant $1 against its delete, and gives no row when it is not there.
	LockRow string
	// Marks is the statement Marks.Of of the entity when its rows can go to the trash or the archive, and else empty.
	Marks string
}

// SharesSpec is what the runtime needs to know of the shares of a service.
type SharesSpec struct {
	// Schema is the schema of the tenant list, which holds the shares.
	Schema string
	// Entities are the entities by their permanent ID.
	Entities map[string]SharedEntity
}

func (s *SharesSpec) check() error {
	if s == nil {
		return nil
	}
	if s.Schema == "" || len(s.Entities) == 0 {
		return errors.New("command: the shares need the schema of the tenant list and one entity or more")
	}
	for id, entity := range s.Entities {
		if id == "" || len(entity.Relations) == 0 {
			return errors.New("command: a shared entity needs its permanent ID and one relation or more")
		}
		for _, name := range entity.Relations {
			if _, err := authz.ParseRelation(entity.ResourceType + "#" + name); err != nil {
				return fmt.Errorf("command: the shared entity %s: %w", id, err)
			}
		}
	}
	return nil
}

// relations gives each relation that a share gives.
func (s *SharesSpec) relations() []authz.Relation {
	var relations []authz.Relation
	for _, entity := range s.Entities {
		for _, name := range entity.Relations {
			relations = append(relations, authz.Relation{ResourceType: entity.ResourceType, Name: name})
		}
	}
	return relations
}

// tuple gives the tuple of the share of person, the subject <person type>:<account>, on row in t: with the subject type
// guest for a guest. It gives false for a relation that the schema has no more, so there is no tuple of it.
func (s *SharesSpec) tuple(t tenant.Tenant, row tenant.SharedRow, person string, guest bool) (authz.Tuple, bool, error) {
	entity, ok := s.Entities[row.Entity]
	if !ok || !slices.Contains(entity.Relations, row.Relation) {
		return authz.Tuple{}, false, nil
	}
	resource, err := authz.NewResource(t, entity.ResourceType, row.Row)
	if err != nil {
		return authz.Tuple{}, false, err
	}
	subjectType, account, _ := strings.Cut(person, ":")
	if guest {
		subjectType = authz.GuestType
	}
	return authz.Tuple{Resource: resource, Relation: row.Relation, Subject: authz.Subject{Type: subjectType, ID: account}}, true, nil
}

// settle ends the shares of each of persons whose membership in t ended, and gives the tuples of a new member the person
// type in place of guest, in tx, the transaction of the change of the members, whatever changed them
// (ST-SUP-RP04-LC15). No persons is each person of t. It comes after the change of the list and before the audit row, whose
// chain lock is the last lock of a transaction (ST-SUP-RP10-LC06): the delete of a row holds the locks of its shares and of
// its tuples when it takes that one. It is nothing for a service with no guests.
func (s *SharesSpec) settle(ctx context.Context, rt *Runtime, tx *sql.Tx, q tenant.Querier, by authz.Principal, t tenant.Tenant, persons ...string) (authz.Revocation, bool, error) {
	if s == nil {
		return authz.Revocation{}, false, nil
	}
	changes, err := tenant.SettleShares(ctx, q, s.Schema, t, persons...)
	if err != nil {
		return authz.Revocation{}, false, err
	}
	var writes []authz.TupleWrite
	for _, change := range changes {
		member, ok, err := s.tuple(t, change.SharedRow, change.Person, false)
		if err != nil {
			return authz.Revocation{}, false, fmt.Errorf("command: the tuple of a share was not made: %w", err)
		}
		if !ok {
			continue
		}
		if change.Ended {
			writes = append(writes, authz.TupleWrite{Operation: authz.OperationDelete, Tuple: member})
			continue
		}
		guest := member
		guest.Subject.Type = authz.GuestType
		// The new tuple comes first, so the person never loses the row between the two.
		writes = append(writes, authz.TupleWrite{Operation: authz.OperationTouch, Tuple: member}, authz.TupleWrite{Operation: authz.OperationDelete, Tuple: guest})
	}
	if len(writes) == 0 {
		return authz.Revocation{}, false, nil
	}
	handle, err := rt.cfg.Authz.BindShares(staging.NewStaging(), tx, t, by, s.relations())
	if err != nil {
		return authz.Revocation{}, false, fmt.Errorf("command: the authorization handle of the shares was not bound: %w", err)
	}
	revocation, err := handle.WriteAll(ctx, writes)
	if err != nil {
		return authz.Revocation{}, false, fmt.Errorf("command: the tuples of the shares of a person were not staged: %w", err)
	}
	return revocation, true, nil
}

// endShares ends the shares and the open invitations of the deleted rows ids by statement, the EndShares of their entity,
// in the transaction of the delete. The delete of all tuples of a row, which the runtime stages for each, takes the tuples
// of its shares. A call over many rows keeps the rows, and writeTuples ends their shares in one step.
func (s *state) endShares(ctx context.Context, statement string, ids ...string) error {
	if statement == "" {
		return nil
	}
	if s.tuples != nil {
		if s.unshared == nil {
			s.unshared = map[string][]string{}
		}
		s.unshared[statement] = append(s.unshared[statement], ids...)
		return nil
	}
	const step = "end the shares of deleted rows"
	rows, err := s.query(ctx, statement, s.tenant.ID(), ids)
	if err != nil {
		return s.fail(ctx, step, err)
	}
	defer rows.Close()
	for rows.Next() {
		var person string
		if err := rows.Scan(&person); err != nil {
			return s.fail(ctx, step, err)
		}
		_, account, _ := strings.Cut(person, ":")
		if guest := authz.GuestType + ":" + account; !slices.Contains(s.unguested, guest) {
			s.unguested = append(s.unguested, guest)
		}
	}
	if err := rows.Err(); err != nil {
		return s.fail(ctx, step, err)
	}
	return nil
}
