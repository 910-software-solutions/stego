package gen

import (
	"errors"
	"testing"
)

func TestValidateNamespace_AllFilesInside(t *testing.T) {
	t.Run("ST-GEN-INV07-T files inside the namespace are accepted", func(t *testing.T) {
		files := []File{
			{Path: "internal/api/handler.go", Content: []byte("package api")},
			{Path: "internal/api/routes.go", Content: []byte("package api")},
			{Path: "internal/api/sub/deep.go", Content: []byte("package sub")},
		}
		if err := ValidateNamespace("internal/api", files); err != nil {
			t.Fatalf("expected no error, got: %v", err)
		}
	})
}

func TestValidateNamespace_FileOutside(t *testing.T) {
	t.Run("ST-GEN-INV07-T a file outside the namespace is refused", func(t *testing.T) {
		files := []File{
			{Path: "internal/api/handler.go", Content: []byte("package api")},
			{Path: "internal/storage/models.go", Content: []byte("package storage")},
			{Path: "cmd/main.go", Content: []byte("package main")},
		}
		err := ValidateNamespace("internal/api", files)
		if err == nil {
			t.Fatal("expected error for files outside namespace")
		}

		var nsErr *NamespaceError
		if !errors.As(err, &nsErr) {
			t.Fatalf("expected *NamespaceError, got %T", err)
		}
		if nsErr.Namespace != "internal/api" {
			t.Errorf("expected namespace %q, got %q", "internal/api", nsErr.Namespace)
		}
		if len(nsErr.Violations) != 2 {
			t.Fatalf("expected 2 violations, got %d: %v", len(nsErr.Violations), nsErr.Violations)
		}
	})
}

func TestValidateNamespace_EmptyNamespace(t *testing.T) {
	t.Run("ST-GEN-INV07-T a component that generates files and declares no namespace is refused", func(t *testing.T) {
		files := []File{{Path: "foo.go", Content: []byte("package foo")}}
		err := ValidateNamespace("", files)
		if err == nil {
			t.Fatal("expected error for empty namespace")
		}
	})
}

func TestValidateNamespace_DotNamespace(t *testing.T) {
	t.Run("ST-GEN-INV07-T the namespace . is refused", func(t *testing.T) {
		files := []File{{Path: "foo.go", Content: []byte("package foo")}}
		err := ValidateNamespace(".", files)
		if err == nil {
			t.Fatal("expected error for dot namespace")
		}
	})
}

func TestValidateNamespace_TraversalRejected(t *testing.T) {
	t.Run("ST-GEN-INV07-T a path that leaves the namespace is refused", func(t *testing.T) {
		files := []File{
			{Path: "internal/api/../storage/models.go", Content: []byte("package storage")},
		}
		err := ValidateNamespace("internal/api", files)
		if err == nil {
			t.Fatal("expected error for path traversal outside namespace")
		}
		var nsErr *NamespaceError
		if !errors.As(err, &nsErr) {
			t.Fatalf("expected *NamespaceError, got %T", err)
		}
	})
}

func TestValidateNamespace_EmptyFileList(t *testing.T) {
	t.Run("ST-GEN-INV07-T no files is no fault", func(t *testing.T) {
		if err := ValidateNamespace("internal/api", nil); err != nil {
			t.Fatalf("expected no error for empty file list, got: %v", err)
		}
	})
}

func TestValidateNamespace_PrefixOverlap(t *testing.T) {
	t.Run("ST-GEN-INV07-T a sibling folder with the namespace as prefix is outside it", func(t *testing.T) {
		// "internal/api-v2/handler.go" should NOT match namespace "internal/api"
		files := []File{
			{Path: "internal/api-v2/handler.go", Content: []byte("package apiv2")},
		}
		err := ValidateNamespace("internal/api", files)
		if err == nil {
			t.Fatal("expected error: internal/api-v2 is not under internal/api/")
		}
	})
}

func TestFileBytes_IncludesHeader(t *testing.T) {
	f := File{
		Path:    "internal/api/handler.go",
		Content: []byte("package api"),
	}
	got := string(f.Bytes())
	want := Header + "\n\npackage api"
	if got != want {
		t.Errorf("Bytes() =\n%s\nwant:\n%s", got, want)
	}
}

func TestFileBytes_EmptyContent(t *testing.T) {
	f := File{Path: "internal/api/empty.go", Content: []byte{}}
	got := string(f.Bytes())
	want := Header + "\n\n"
	if got != want {
		t.Errorf("Bytes() with empty content =\n%q\nwant:\n%q", got, want)
	}
}

func TestFileBytes_JSONNoHeader(t *testing.T) {
	// Non-Go files must not get a Go-comment header (it makes them unparseable).
	f := File{
		Path:    "internal/api/openapi.json",
		Content: []byte(`{"openapi":"3.0.3"}`),
	}
	got := string(f.Bytes())
	if got != `{"openapi":"3.0.3"}` {
		t.Errorf("JSON file Bytes() should return content as-is, got:\n%s", got)
	}
}

func TestNamespaceErrorMessage(t *testing.T) {
	t.Run("ST-GEN-INV07-T the refusal names the files outside the namespace", func(t *testing.T) {
		e := &NamespaceError{
			Namespace:  "internal/api",
			Violations: []string{"cmd/main.go", "internal/storage/models.go"},
		}
		msg := e.Error()
		if msg == "" {
			t.Fatal("expected non-empty error message")
		}
		if want := `files outside namespace "internal/api": cmd/main.go, internal/storage/models.go`; msg != want {
			t.Errorf("got: %s\nwant: %s", msg, want)
		}
	})
}

func TestUnsafeNamespacesAndFilePaths(t *testing.T) {
	t.Run("ST-SUP-INV13-T an unsafe namespace or file path is refused before rendering", func(t *testing.T) {
		for _, name := range []string{"", ".", "..", "../fills", "/tmp/output", "internal/../fills", "internal//api", "internal/api/", `C:\output`, `internal\api`, "internal/\x00api", "internal/\napi", "internal/NUL.go", "internal/COM1.go", "internal/api.", "internal/api "} {
			t.Run(name, func(t *testing.T) {
				if err := ValidateNamespace(name, nil); err == nil {
					t.Fatalf("unsafe namespace %q was accepted", name)
				}
				if err := ValidateNamespace("internal", []File{{Path: name}}); err == nil {
					t.Fatalf("unsafe file path %q was accepted", name)
				}
			})
		}
	})
}
