package compiler

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"strings"
	"testing"
	"time"

	v1 "github.com/authzed/authzed-go/proto/authzed/api/v1"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/metadata"

	"github.com/910-software-solutions/stego/internal/declaration"
	"github.com/910-software-solutions/stego/internal/localtest"
	"github.com/910-software-solutions/stego/internal/types"
)

// depthForm is one form of a schema whose steps the test measures at a real SpiceDB: the permissions of node, the
// definitions beside it, the tuples of each row beside its parent, the tuples of the form, and the room, the levels
// that SpiceDB still answers above the largest depth that checking permits.
type depthForm struct {
	name, permissions, beside string
	row                       func(id string, level int) []string
	fixed                     []string
	mark, shelf, small        bool
	fits, room                int
}

// depthSchema is the schema of a form: node is the tree, and each other type is used by one form or more.
const depthSchema = `use self
definition user {}
definition group {
	relation member: user | group#member
}
definition space {
	relation owner: user
	relation member: user | group#member
	permission manage = owner
	permission read = member + manage
}
definition node {
	relation space: space
	relation parent: node
	relation owner: user
	relation viewer: user | group#member
	relation editor: user
%s}
`

// depthForms are the forms. Each denied subject opens every branch, so it takes the longest way.
var depthForms = []depthForm{
	{name: "one relation on each level, with a group in a group", fits: 47, room: 0,
		permissions: "\tpermission view = viewer + parent->view\n", row: groupsOnTop},
	{name: "a chain of permissions, a space and a group in a group", fits: 46, room: 0,
		permissions: "\tpermission view = viewer + edit + space->read + parent->view\n\tpermission edit = editor + remove + parent->edit\n\tpermission remove = owner + space->manage + parent->remove\n",
		row: func(id string, level int) []string {
			return append(groupsOnTop(id, level), "node:"+id+"#space@space:s")
		},
		fixed: []string{"space:s#member@group:a#member"}},
	// A person who fails one side of an intersection ends it early, so the person half holds one side on each row and
	// opens the other side down to the top row.
	{name: "two permissions on each level, one of them an intersection", fits: 24, room: 0,
		permissions: "\tpermission view = viewer & open\n\tpermission open = editor + parent->view\n",
		row: func(id string, level int) []string {
			tree, _, _ := strings.Cut(id, "r")
			tuples := []string{"node:" + id + "#viewer@user:half", "node:" + id + "#viewer@user:" + tree}
			if level == 1 {
				tuples = append(tuples, "node:"+id+"#editor@user:"+tree)
			}
			return tuples
		}},
	{name: "an exclusion and an arrow that needs each parent", fits: 24, room: 0,
		permissions: "\tpermission view = viewer + held\n\tpermission held = parent.all(view) - editor\n", row: groupsOnTop},
	{name: "nested parentheses, an arrow any and self", fits: 49, room: 0,
		permissions: "\tpermission view = editor + (owner + self + (parent.any(view) + nil))\n", row: plainTop},
	{name: "a type that reaches the tree", fits: 48, room: 0, mark: true,
		permissions: "\tpermission view = editor + parent->view\n", beside: "definition mark {\n\trelation node: node\n\tpermission view = node->view\n}\n",
		row: func(id string, level int) []string { return append(plainTop(id, level), "mark:"+id+"#node@node:"+id) }},
	{name: "a tree of ten levels above the tree", fits: 39, room: 0, shelf: true,
		permissions: "\trelation shelf: shelf\n\tpermission view = editor + parent->view + shelf->view\n",
		beside:      "definition shelf {\n\trelation parent: shelf\n\trelation reader: user\n\tpermission view = reader + parent->view\n}\n",
		row:         func(id string, level int) []string { return append(plainTop(id, level), "node:"+id+"#shelf@shelf:r10") },
		fixed:       shelves(10)},
	// SpiceDB takes no step for a permission that is only another name, which the number holds.
	{name: "a permission that is only another name", fits: 24, room: 25,
		permissions: "\tpermission view = seen\n\tpermission seen = editor + parent->view\n", row: plainTop},
	{name: "the search of a list of small expected cardinality", fits: 48, room: 0, small: true,
		permissions: "\tpermission view = editor + parent->view\n", row: plainTop},
	{name: "the search of a list of small expected cardinality with checks", fits: 23, room: 1, small: true,
		permissions: "\tpermission view = editor + parent.all(view)\n", row: plainTop},
}

// plainTop gives the row of the top level the person of the tree as editor and viewer.
func plainTop(id string, level int) []string {
	if level > 1 {
		return nil
	}
	tree, _, _ := strings.Cut(id, "r")
	person := "@user:" + tree
	return []string{"node:" + id + "#editor" + person, "node:" + id + "#viewer" + person}
}

// groupsOnTop gives the row of the top level what plainTop gives it, and a viewer group that holds another group.
func groupsOnTop(id string, level int) []string {
	if level > 1 {
		return nil
	}
	return append(plainTop(id, level), "node:"+id+"#viewer@group:a#member")
}

// shelves gives the tuples of a shelf tree with the levels.
func shelves(levels int) []string {
	var tuples []string
	for l := 2; l <= levels; l++ {
		tuples = append(tuples, fmt.Sprintf("shelf:r%d#parent@shelf:r%d", l, l-1))
	}
	return tuples
}

// service gives the declaration that TreeSteps reads for the form.
func (f depthForm) service() (*types.ServiceDeclaration, types.Entity) {
	tree := func(name, resourceType string, levels float64) types.Entity {
		return types.Entity{Name: name, Tree: &types.Tree{Parent: "parent_id", MaxDepth: &levels}, EntityAuthorization: types.EntityAuthorization{ResourceType: resourceType,
			Permissions: map[types.Operation]string{types.OpRead: "view", types.OpList: "view"}, References: map[string]types.Reference{"parent_id": {Relation: "parent", Permission: "view"}}}}
	}
	node := tree("Node", "node", 20)
	if f.small {
		node.ExpectedCardinality = types.CardinalitySmall
	}
	service := &types.ServiceDeclaration{Authorization: &types.Authorization{SubjectFromIdentity: "user"}, Entities: []types.Entity{node}}
	if f.mark {
		service.Entities = append(service.Entities, types.Entity{Name: "Mark", EntityAuthorization: types.EntityAuthorization{ResourceType: "mark"}})
	}
	if f.shelf {
		service.Entities = append(service.Entities, tree("Shelf", "shelf", 10))
	}
	return service, node
}

// depthServer is the SpiceDB of the test.
type depthServer struct {
	schemas     v1.SchemaServiceClient
	permissions v1.PermissionsServiceClient
}

// write writes the tuples, each such as node:a#parent@node:b, in one request for each 500.
func (s depthServer) write(ctx context.Context, t *testing.T, tuples []string) {
	t.Helper()
	var updates []*v1.RelationshipUpdate
	for _, tuple := range tuples {
		resource, subject, _ := strings.Cut(tuple, "@")
		object, relation, _ := strings.Cut(resource, "#")
		resourceType, id, _ := strings.Cut(object, ":")
		subjectObject, subjectRelation, _ := strings.Cut(subject, "#")
		subjectType, subjectID, _ := strings.Cut(subjectObject, ":")
		updates = append(updates, &v1.RelationshipUpdate{Operation: v1.RelationshipUpdate_OPERATION_TOUCH, Relationship: &v1.Relationship{
			Resource: &v1.ObjectReference{ObjectType: resourceType, ObjectId: id}, Relation: relation,
			Subject: &v1.SubjectReference{Object: &v1.ObjectReference{ObjectType: subjectType, ObjectId: subjectID}, OptionalRelation: subjectRelation}}})
	}
	for len(updates) > 0 {
		n := min(len(updates), 500)
		if _, err := s.permissions.WriteRelationships(ctx, &v1.WriteRelationshipsRequest{Updates: updates[:n]}); err != nil {
			t.Fatalf("write the tuples: %v", err)
		}
		updates = updates[n:]
	}
}

var fullyConsistent = &v1.Consistency{Requirement: &v1.Consistency_FullyConsistent{FullyConsistent: true}}

// check decides the permission of the object for the person, and gives the error that SpiceDB answers.
func (s depthServer) check(ctx context.Context, objectType, id, permission, person string) (bool, error) {
	answer, err := s.permissions.CheckPermission(ctx, &v1.CheckPermissionRequest{Consistency: fullyConsistent, Permission: permission,
		Resource: &v1.ObjectReference{ObjectType: objectType, ObjectId: id}, Subject: &v1.SubjectReference{Object: &v1.ObjectReference{ObjectType: "user", ObjectId: person}}})
	return answer.GetPermissionship() == v1.CheckPermissionResponse_PERMISSIONSHIP_HAS_PERMISSION, err
}

// search gives the number of nodes on which the person holds the permission, by the resource search.
func (s depthServer) search(ctx context.Context, permission, person string) (int, error) {
	stream, err := s.permissions.LookupResources(ctx, &v1.LookupResourcesRequest{Consistency: fullyConsistent, ResourceObjectType: "node", Permission: permission,
		Subject: &v1.SubjectReference{Object: &v1.ObjectReference{ObjectType: "user", ObjectId: person}}, OptionalLimit: 200})
	for found := 0; ; found++ {
		if err == nil {
			_, err = stream.Recv()
		}
		if errors.Is(err, io.EOF) {
			return found, nil
		}
		if err != nil {
			return found, err
		}
	}
}

// answers makes a tree with the levels and tells whether SpiceDB answers every permission of its lowest row for each
// person who holds none of them, and, for the form of a search, gives every row to the person of the top row.
func (f depthForm) answers(ctx context.Context, t *testing.T, s depthServer, schema *declaration.AuthzSchema, levels int) bool {
	t.Helper()
	tree := fmt.Sprintf("t%d", levels)
	var tuples []string
	for level := 1; level <= levels; level++ {
		id := fmt.Sprintf("%sr%d", tree, level)
		if level > 1 {
			tuples = append(tuples, fmt.Sprintf("node:%s#parent@node:%sr%d", id, tree, level-1))
		}
		tuples = append(tuples, f.row(id, level)...)
	}
	s.write(ctx, t, tuples)
	lowest := fmt.Sprintf("%sr%d", tree, levels)
	kinds := []string{"node"}
	if f.mark {
		kinds = append(kinds, "mark")
	}
	deep := func(err error) bool {
		if err != nil && !strings.Contains(err.Error(), "max") {
			t.Fatalf("%d levels: SpiceDB answers %v, which is no error of the maximum depth", levels, err)
		}
		return err != nil
	}
	for _, kind := range kinds {
		for _, permission := range permissionNames(schema, kind) {
			for _, person := range []string{"nobody", "half"} {
				allowed, err := s.check(ctx, kind, lowest, permission, person)
				if deep(err) {
					return false
				}
				if allowed {
					t.Fatalf("%d levels: %s#%s allows %s", levels, kind, permission, person)
				}
			}
		}
	}
	if f.small {
		found, err := s.search(ctx, "view", tree)
		if deep(err) {
			return false
		}
		if found != levels {
			t.Fatalf("%d levels: the search gives %d rows", levels, found)
		}
	}
	return true
}

// permissionNames gives the permissions of the type of the schema.
func permissionNames(schema *declaration.AuthzSchema, typeName string) []string {
	var names []string
	for _, name := range []string{"view", "edit", "remove", "open", "held", "seen"} {
		if _, ok := schema.PermissionRewrite(typeName, name); ok {
			names = append(names, name)
		}
	}
	return names
}

func TestTreeDepthAtSpiceDB(t *testing.T) {
	suffix := make([]byte, 4)
	_, _ = rand.Read(suffix)
	key := "depth-" + hex.EncodeToString(suffix)
	// The server has the maximum depth that spicedb serve has when no flag gives another.
	endpoint := localtest.SpiceDB(t, "serve", "--grpc-preshared-key", key, "--datastore-engine", "memory", "--telemetry-endpoint", "")
	connection, err := grpc.NewClient(endpoint, grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		t.Fatal(err)
	}
	defer connection.Close()
	server := depthServer{schemas: v1.NewSchemaServiceClient(connection), permissions: v1.NewPermissionsServiceClient(connection)}
	ctx, cancel := context.WithTimeout(metadata.AppendToOutgoingContext(context.Background(), "authorization", "Bearer "+key), 5*time.Minute)
	defer cancel()
	for _, f := range depthForms {
		t.Run("ST-DECL-INV118-T L: SpiceDB answers a denied person on the lowest row of the largest max_depth that checking permits: "+f.name, func(t *testing.T) {
			text := fmt.Sprintf(depthSchema, f.permissions) + f.beside
			schema, err := declaration.CompileAuthzSchema("authz/schema.zed", []byte(text))
			if err != nil {
				t.Fatal(err)
			}
			service, node := f.service()
			fits := 0
			for levels := 2; declaration.TreeSteps(service, schema, node, levels).Steps <= declaration.MaxDispatchSteps; levels++ {
				fits = levels
			}
			if fits != f.fits {
				t.Fatalf("checking permits %d levels, want %d", fits, f.fits)
			}
			for _, kind := range []string{"node", "space", "group", "mark", "shelf"} {
				// A type that the schema before does not define has no tuples.
				_, _ = server.permissions.DeleteRelationships(ctx, &v1.DeleteRelationshipsRequest{RelationshipFilter: &v1.RelationshipFilter{ResourceType: kind}})
			}
			// The server can be slow to start: the first request waits for it.
			if _, err := server.schemas.WriteSchema(ctx, &v1.WriteSchemaRequest{Schema: text}, grpc.WaitForReady(true)); err != nil {
				t.Fatalf("write the schema: %v", err)
			}
			server.write(ctx, t, append([]string{"group:a#member@group:b#member"}, f.fixed...))
			if !f.answers(ctx, t, server, schema, fits) {
				t.Fatalf("SpiceDB does not answer %d levels, which checking permits with %d steps", fits, declaration.TreeSteps(service, schema, node, fits).Steps)
			}
			if allowed, err := server.check(ctx, "node", fmt.Sprintf("t%dr%d", fits, fits), "view", fmt.Sprintf("t%d", fits)); err != nil || !allowed {
				t.Errorf("the person of the top row on the lowest of %d levels: allowed %t, %v", fits, allowed, err)
			}
			room := 0
			for room <= f.room && f.answers(ctx, t, server, schema, fits+room+1) {
				room++
			}
			if room != f.room {
				t.Errorf("SpiceDB answers %d levels above the %d that checking permits (more are not tried), want %d", room, fits, f.room)
			}
			t.Logf("%s: checking permits %d levels with %d steps, and SpiceDB answers %d levels", f.name, fits, declaration.TreeSteps(service, schema, node, fits).Steps, fits+room)
		})
	}
}
