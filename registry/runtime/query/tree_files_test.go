package query

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/910-software-solutions/stego/registry/runtime/audit"
)

func TestTreeFiles(t *testing.T) {
	// The tree has the file column content, which is personal data, and preview.
	withFiles := func(s *Spec) {
		for _, column := range []string{"content", "preview"} {
			s.Columns = append(s.Columns, column)
			s.Types[column] = ColumnFile
			s.Tree.Files = append(s.Tree.Files, column)
		}
		s.Fields = audit.Fields{"content": audit.PII}
	}
	newFilesEnv := func(t *testing.T) *env {
		t.Helper()
		e := newTreeEnv(t)
		e.insert(t, "ALTER TABLE app.nodes ADD COLUMN content jsonb, ADD COLUMN preview jsonb")
		return e
	}
	file := func(t *testing.T, e *env, n int, column string, bytes int, mediaType string) {
		t.Helper()
		e.insert(t, "UPDATE app.nodes SET "+column+" = $1 WHERE id = $2", fmt.Sprintf(`{"id": "%s", "state": "ready", "bytes": %d, "media_type": "%s", "sha256": "ab", "version": 2}`, nid(n), bytes, mediaType), nid(n))
	}

	t.Run("ST-SUP-RP11-LC30-T01 A count and a size add up the files of the rows that they count, and a tree with no file gives no size of files", func(t *testing.T) {
		e := newFilesEnv(t)
		e.node(t, "t1", 1, 0, "Top")
		e.node(t, "t1", 2, 1, "Sub")
		for n := 3; n <= 6; n++ {
			e.node(t, "t1", n, 2, "leaf")
			file(t, e, n, "content", 100*n, "application/pdf")
		}
		file(t, e, 3, "preview", 7, "image/png")
		e.node(t, "t1", 7, 1, "empty")
		e.node(t, "t1", 8, 1, "one")
		file(t, e, 8, "content", 5_000_000_000, "application/pdf")
		rt := e.runtimeOf(t, &fakeDecision{decide: allowAll})
		nodes := nodeEntity(t, withFiles)
		if got, err := sizeOf(t, rt, nodes, nid(1)); err != nil || got.Rows != 7 || got.Bytes == nil || *got.Bytes != 300+400+500+600+7+5_000_000_000 {
			t.Errorf("the size of the top is %+v, %v", got, err)
		}
		if got, err := sizeOf(t, rt, nodes, nid(7)); err != nil || got.Rows != 0 || got.Bytes == nil || *got.Bytes != 0 {
			t.Errorf("the size of a row with none below it is %+v, %v", got, err)
		}
		// Three equal files, of which the size counts two.
		for n := 4; n <= 6; n++ {
			file(t, e, n, "content", 300, "application/pdf")
		}
		file(t, e, 3, "content", 293, "application/pdf")
		if got, err := sizeOf(t, rt, nodeEntity(t, func(s *Spec) { withFiles(s); s.Tree.MaxRows = 2 }), nid(2)); err != nil || got.Rows != 2 || !got.More || *got.Bytes != 600 {
			t.Errorf("the size of at most 2 rows is %+v, %v", got, err)
		}
		page, err := onNodes(t, rt, nodes, "t1", "user:u-7", func(ctx context.Context, repo *Repository[Node]) (TreePage[Node], error) {
			return repo.Children(ctx, TreeRequest{Parent: nid(1)})
		})
		if err != nil {
			t.Fatal(err)
		}
		got := map[string]int64{}
		for _, item := range page.Items {
			got[item.Value.Value().Name] = *item.Children.Bytes
		}
		if fmt.Sprint(got) != "map[Sub:1200 empty:0 one:0]" {
			t.Errorf("the files below the children have %v bytes", got)
		}
		if got, err := sizeOf(t, rt, nodeEntity(t, nil), nid(1)); err != nil || got.Bytes != nil {
			t.Errorf("the size of a tree with no file is %+v, %v", got, err)
		}
		spec := nodeSpec()
		spec.Tree.Files = []string{"name"}
		if _, err := NewEntity(spec, func(Row) (Node, error) { return Node{}, nil }); err == nil {
			t.Error("a tree whose files are a text column was taken")
		}
	})

	t.Run("ST-SUP-RP11-LC30-T02 A level is ordered by the size and by the type of a file page by page, also of a personal one, with the rows with no file last", func(t *testing.T) {
		e := newFilesEnv(t)
		for n, c := range []struct {
			name, kind string
			bytes      int
		}{{"a", "image/png", 9}, {"b", "application/pdf", 100}, {"c", "", 0}, {"d", "application/pdf", 9}, {"e", "", 0}, {"f", "audio/wav", 11}} {
			e.node(t, "t1", n+1, 0, c.name)
			if c.kind != "" {
				file(t, e, n+1, "content", c.bytes, c.kind)
			}
		}
		rt := e.runtimeOf(t, &fakeDecision{decide: allowAll})
		nodes := nodeEntity(t, withFiles)
		for _, c := range []struct {
			order []OrderBy
			want  string
		}{
			{[]OrderBy{{Field: "content", Part: FileBytes}}, "a d f b c e"},
			{[]OrderBy{{Field: "content", Part: FileBytes, Descending: true}}, "b f a d c e"},
			{[]OrderBy{{Field: "content", Part: FileType}, {Field: "content", Part: FileBytes}}, "d b f a c e"},
			{[]OrderBy{{Field: "content", Part: FileType, Descending: true}, {Field: "name", Descending: true}}, "a f d b e c"},
		} {
			for _, limit := range []int{1, 2, 100} {
				got, err := childrenOf(t, rt, nodes, "t1", "user:u-7", TreeRequest{ListRequest: ListRequest{Limit: limit, Order: c.order}})
				if err != nil || strings.Join(got, " ") != c.want {
					t.Errorf("%v with %d rows a page gave %v, %v; want %s", c.order, limit, got, err, c.want)
				}
			}
		}
		for _, bad := range [][]OrderBy{{{Field: "content"}}, {{Field: "content", Part: "sha256"}}, {{Field: "name", Part: FileBytes}},
			{{Field: "content", Part: FileType, NoCase: true}}, slices.Repeat([]OrderBy{{Field: "content", Part: FileBytes}}, 2)} {
			if _, err := childrenOf(t, rt, nodes, "t1", "user:u-7", TreeRequest{ListRequest: ListRequest{Order: bad}}); !errors.Is(err, ErrBadRequest) {
				t.Errorf("%v gave %v, want a bad request", bad, err)
			}
		}
	})
}
