package authz

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
)

// counted counts the batches that reach SpiceDB.
type counted struct {
	*SpiceDB
	batches int
}

func (c *counted) EvaluateBatch(ctx context.Context, request BatchRequest) ([]EvaluationResult, error) {
	c.batches++
	return c.SpiceDB.EvaluateBatch(ctx, request)
}

func TestEvaluateEach(t *testing.T) {
	ctx := context.Background()
	alice := mustPerson(t, "alice")

	t.Run("ST-SUP-RP11-LC27-T01 A page of 1,000 rows with five permissions is one provider request, and each answer is of its row and permission", func(t *testing.T) {
		db := startSpiceDB(t, fixtureSchema)
		var rows []Row
		var tuples []Tuple
		for i := range 1000 {
			row := doc(fmt.Sprintf("0000000a-0000-7000-8000-%012d", i))
			rows = append(rows, Row{Resource: row})
			// The rows take turns: an owner, a viewer, a viewer that is banned and nothing.
			switch i % 4 {
			case 0:
				tuples = append(tuples, Tuple{Resource: row, Relation: "owner", Subject: alice.Subject()})
			case 1:
				tuples = append(tuples, Tuple{Resource: row, Relation: "viewer", Subject: alice.Subject()})
			case 2:
				tuples = append(tuples, Tuple{Resource: row, Relation: "viewer", Subject: alice.Subject()},
					Tuple{Resource: row, Relation: "banned", Subject: alice.Subject()})
			}
		}
		for part := range slices.Chunk(tuples, 500) {
			if _, err := db.provider.Touch(ctx, part, nil); err != nil {
				t.Fatal(err)
			}
		}
		provider := &counted{SpiceDB: db.provider}
		handle := bindUnit(t, newUnitRuntime(t, provider), nil, alice)
		each, err := handle.EvaluateEach(ctx, []string{"view", "edit", "owner", "viewer", "banned"}, rows)
		if err != nil {
			t.Fatal(err)
		}
		if provider.batches != 1 || len(each) != len(rows) {
			t.Fatalf("%d provider requests gave %d rows, want 1 request and %d rows", provider.batches, len(each), len(rows))
		}
		want := [][]bool{{true, true, true, false, false}, {true, false, false, true, false}, {false, false, false, true, true}, {false, false, false, false, false}}
		for i := range each {
			if !slices.Equal(each[i], want[i%4]) {
				t.Fatalf("row %d gave %v, want %v", i, each[i], want[i%4])
			}
		}
	})

	t.Run("ST-SUP-RP11-LC27-T02 The batch of several permissions runs at the floor, or fresh while the floor is zero, whatever the tokens of the rows are, and takes no row of another tenant", func(t *testing.T) {
		fake := &recorder{allow: func(r EvaluationRequest) bool { return r.Resource == doc("b") && r.Action.Name == "edit" }}
		floor := &floorSeq{tokens: []Token{{}, tok(7)}}
		handle := bindUnit(t, newUnitRuntime(t, fake), floor, alice)
		rows := []Row{{Resource: doc("a"), Token: tok(2)}, {Resource: doc("b"), Token: tok(9)}, {Resource: doc("c")}}
		for n, want := range []string{"fresh", "at_least"} {
			each, err := handle.EvaluateEach(ctx, []string{"view", "edit"}, rows)
			if err != nil || len(each) != 3 || !slices.Equal(each[0], []bool{false, false}) || !slices.Equal(each[1], []bool{false, true}) || !slices.Equal(each[2], []bool{false, false}) {
				t.Fatalf("the batch gave %v, %v; want only edit on b", each, err)
			}
			batch := fake.batches[n]
			if len(batch.Evaluations) != 6 || batch.Semantic != ExecuteAll {
				t.Fatalf("the provider got %d evaluations with %s, want 6 with execute_all", len(batch.Evaluations), batch.Semantic)
			}
			for _, e := range batch.Evaluations {
				if e.Consistency.String() != want || e.Subject != alice.Subject() {
					t.Errorf("an evaluation ran as %s at %s, want alice at %s", e.Subject, e.Consistency, want)
				}
			}
		}
		if got := atLeast(t, fake.batches[1].Evaluations[0].Consistency); got != tok(7) {
			t.Errorf("the second batch ran at least as fresh as %q, want the floor t-7", got.Text())
		}
		if _, err := handle.EvaluateEach(ctx, []string{"view"}, append(rows, Row{Resource: docIn("t2", "a")})); !errors.Is(err, ErrOtherTenant) {
			t.Errorf("a row of another tenant gave %v, want ErrOtherTenant", err)
		}
		if _, err := handle.EvaluateEach(ctx, nil, rows); err == nil {
			t.Error("no permission gave no error")
		}
		if each, err := handle.EvaluateEach(ctx, []string{"view"}, nil); err != nil || each != nil {
			t.Errorf("no row gave %v, %v; want nothing", each, err)
		}
		if len(fake.batches) != 2 {
			t.Errorf("the provider got %d batches, want 2: a refused call does not reach it", len(fake.batches))
		}
	})

	t.Run("ST-SUP-RP11-LC27-T03 A batch over the limits of one SpiceDB call goes in more than one, each at one consistency, with each answer in its place", func(t *testing.T) {
		// The last row alone is allowed, so an answer in the wrong place shows.
		for name, c := range map[string]struct {
			rows, permissions, key, want int
		}{
			"at the most items":   {5000, 2, 1, 1},
			"one more":            {5001, 2, 1, 2},
			"IDs near their most": {1000, 6, 700, 3},
		} {
			rows := make([]Row, c.rows)
			for i := range rows {
				rows[i] = Row{Resource: doc(fmt.Sprintf("%0*d", c.key, i))}
			}
			last := rows[len(rows)-1].Resource
			fake := &recorder{allow: func(r EvaluationRequest) bool { return r.Resource == last }}
			permissions := strings.Split("a b c d e f", " ")[:c.permissions]
			each, err := bindUnit(t, newUnitRuntime(t, fake), nil, alice).EvaluateEach(ctx, permissions, rows)
			if err != nil {
				t.Fatal(err)
			}
			if len(fake.batches) != c.want || len(each) != c.rows {
				t.Fatalf("%s: %d batches gave %d rows, want %d and %d", name, len(fake.batches), len(each), c.want, c.rows)
			}
			for i, row := range each {
				if len(row) != c.permissions || slices.Contains(row, i != len(rows)-1) {
					t.Fatalf("%s: row %d gave %v", name, i, row)
				}
			}
		}
	})
}
