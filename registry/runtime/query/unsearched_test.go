package query

import (
	"errors"
	"testing"
)

func TestListUnsearched(t *testing.T) {
	t.Run("ST-SUP-RP11-LC24-T01 A list refuses a filter and an order on a field out of the search, and takes them on a searched field", func(t *testing.T) {
		load := func(Row) (struct{}, error) { return struct{}{}, nil }
		memo, err := NewEntity(Spec{Name: "memo", Schema: "app", Table: "memos", Key: "id",
			Columns: []string{"id", "title", "body"}, Unsearched: []string{"body"}}, load)
		if err != nil {
			t.Fatal(err)
		}
		e := &memo.e
		err = e.checkFilter([]Equal{{Field: "body", Value: "b"}})
		if want := "query: the request is not valid: the field body of memo is out of the search, and a list does not filter on it"; err == nil || !errors.Is(err, ErrBadRequest) || err.Error() != want {
			t.Fatalf("filter on body: got %v, want %q", err, want)
		}
		err = e.checkOrder([]OrderBy{{Field: "body"}})
		if want := "query: the request is not valid: the field body of memo is out of the search, and a list does not order by it"; err == nil || !errors.Is(err, ErrBadRequest) || err.Error() != want {
			t.Fatalf("order by body: got %v, want %q", err, want)
		}
		if err := e.checkFilter([]Equal{{Field: "title", Value: "t"}}); err != nil {
			t.Fatalf("filter on title: %v", err)
		}
		if err := e.checkOrder([]OrderBy{{Field: "title", Descending: true}}); err != nil {
			t.Fatalf("order by title: %v", err)
		}
		// NewEntity keeps its own copy of the set, so a later change of the caller's slice does not open the field.
		set := []string{"body"}
		copied, err := NewEntity(Spec{Name: "memo", Schema: "app", Table: "memos", Key: "id",
			Columns: []string{"id", "title", "body"}, Unsearched: set}, load)
		if err != nil {
			t.Fatal(err)
		}
		set[0] = "title"
		if err := copied.e.checkFilter([]Equal{{Field: "body", Value: "b"}}); !errors.Is(err, ErrBadRequest) {
			t.Fatalf("filter on body after the change of the caller's slice: %v", err)
		}
		// A name out of the search that is not a column is a wrong declaration: NewEntity refuses it.
		_, err = NewEntity(Spec{Name: "memo", Schema: "app", Table: "memos", Key: "id",
			Columns: []string{"id", "title"}, Unsearched: []string{"body"}}, load)
		if want := `query: the entity memo declares "body" out of the search, which is not one of its columns`; err == nil || err.Error() != want {
			t.Fatalf("NewEntity with an unknown unsearched column: got %v, want %q", err, want)
		}
	})
}
