package main

import (
	"os"
	"testing"
)

func TestRecoverWithoutTransactionDoesNotNeedRegistry(t *testing.T) {
	t.Run("ST-GEN-UC06-R01-T02 With no interrupted apply, recover completes nothing, changes nothing and needs no registry", func(t *testing.T) {
		project := t.TempDir()
		t.Chdir(project)
		t.Setenv("STEGO_REGISTRY", "/missing-registry")
		if err := runRecover(nil); err != nil {
			t.Fatal(err)
		}
		entries, err := os.ReadDir(project)
		if err != nil || len(entries) != 0 {
			t.Fatalf("recovery without a transaction changed the project: %v", err)
		}
	})
}

func TestRecoverRejectsArguments(t *testing.T) {
	t.Run("ST-GEN-UC06-R01-T02 Recover refuses an argument", func(t *testing.T) {
		if err := runRecover([]string{"unexpected"}); err == nil {
			t.Fatal("unexpected argument was ignored")
		}
	})
}
