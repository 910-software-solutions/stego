package service

import (
	"context"
	"errors"
	"math"
	"runtime/debug"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/910-software-solutions/stego/registry/runtime/command"
	"github.com/910-software-solutions/stego/registry/runtime/files"
	"github.com/910-software-solutions/stego/registry/runtime/manifest"
	"github.com/910-software-solutions/stego/registry/runtime/outbox"
)

func TestFileSettings(t *testing.T) {
	t.Run("ST-SUP-RC20-OC65-T11 The settings of the files are optional, and a wrong one is refused with its name and without its value", func(t *testing.T) {
		names := []string{FileTenantBytesSetting, FileTransfersSetting, FileTransfersEachSetting, FileRowGoneSetting, FileRemoveShareSetting}
		for _, name := range names {
			t.Setenv(name, "")
		}
		s, err := ReadFileSettings(false)
		if err != nil || s.TenantBytes != 0 || s.Transfers == nil || s.RowGone != 24*time.Hour {
			t.Fatalf("with no setting ReadFileSettings gives %+v and %v, want no bytes, the places of the pod and a wait of 24 hours", s, err)
		}
		t.Setenv(FileTenantBytesSetting, "5368709120")
		if s, err = ReadFileSettings(false); err != nil || s.TenantBytes != 5<<30 {
			t.Fatalf("ReadFileSettings gives %+v and %v, want 5 GiB", s, err)
		}
		t.Setenv(FileTenantBytesSetting, "")
		t.Setenv(FileRowGoneSetting, "0s")
		if s, err = ReadFileSettings(false); err != nil || s.RowGone != 0 {
			t.Fatalf("ReadFileSettings gives %+v and %v, want no wait", s, err)
		}
		t.Setenv(FileRowGoneSetting, "")
		t.Setenv(FileRemoveShareSetting, "100")
		if s, err = ReadFileSettings(false); err != nil || s.RemoveShare != 100 {
			t.Fatalf("ReadFileSettings gives %+v and %v, want a share of 100", s, err)
		}
		t.Setenv(FileRemoveShareSetting, "")
		for _, c := range []struct{ name, value string }{
			{FileTenantBytesSetting, "0"}, {FileTenantBytesSetting, "-51"}, {FileTenantBytesSetting, "51GiB"}, {FileTenantBytesSetting, "99999999999999999999"},
			{FileTransfersSetting, "0"}, {FileTransfersSetting, "257"}, {FileTransfersEachSetting, "4294967297"}, {FileTransfersEachSetting, "many"},
			{FileRowGoneSetting, "-1s"}, {FileRowGoneSetting, "721h"}, {FileRowGoneSetting, "25"},
			{FileRemoveShareSetting, "0"}, {FileRemoveShareSetting, "101"}, {FileRemoveShareSetting, "10%"},
		} {
			t.Setenv(c.name, c.value)
			_, err := ReadFileSettings(false)
			var setting *SettingError
			if !errors.As(err, &setting) || setting.Variable != c.name || StartStage(err) != "service.start.setting.command."+c.name || len(c.value) > 1 && strings.Contains(err.Error(), " "+c.value) {
				t.Errorf("%s=%s gives %v, want a setting error that names it and no value", c.name, c.value, err)
			}
			t.Setenv(c.name, "")
		}
		// 128 transfers can take 1 GiB, and half of the memory limit is less.
		defer debug.SetMemoryLimit(debug.SetMemoryLimit(1 << 30))
		t.Setenv(FileTransfersSetting, "128")
		if _, err := ReadFileSettings(false); StartStage(err) != "service.start.setting.command."+FileTransfersSetting {
			t.Errorf("128 transfers with a memory limit of 1 GiB give %v", err)
		}
		debug.SetMemoryLimit(math.MaxInt64)
		if _, err := ReadFileSettings(false); err != nil {
			t.Errorf("128 transfers with no memory limit give %v", err)
		}
	})

	t.Run("ST-SUP-RC20-OC65-T20 A service that takes large files reads the numbers of their places, and a wrong one is refused with its name", func(t *testing.T) {
		for _, name := range []string{FileTenantBytesSetting, FileTransfersSetting, FileTransfersEachSetting, FileRowGoneSetting, FileLargeTransfersSetting, FileLargeTransfersEachSetting} {
			t.Setenv(name, "")
		}
		read := func() error {
			s, err := ReadFileSettings(true)
			if err != nil {
				t.Fatal(err)
			}
			if s.Transfers.TakeLarge(t.Context(), "", "a") != nil {
				t.Error("a service that takes no large file has a place for one")
			}
			if err := ReadLargeFileSettings(s); err != nil {
				return err
			}
			if s.Transfers.TakeLarge(t.Context(), "", "a") == nil {
				t.Error("a service that takes large files has no place for one")
			}
			return nil
		}
		if err := read(); err != nil {
			t.Error(err)
		}
		for _, c := range []struct{ name, value string }{{FileLargeTransfersSetting, "0"}, {FileLargeTransfersSetting, "257"}, {FileLargeTransfersEachSetting, "many"}, {FileLargeTransfersEachSetting, "257"}} {
			t.Setenv(c.name, c.value)
			if err := read(); StartStage(err) != "service.start.setting.command."+c.name {
				t.Errorf("%s=%s gives %v", c.name, c.value, err)
			}
			t.Setenv(c.name, "")
		}
	})
}

func TestFileTables(t *testing.T) {
	t.Run("ST-SUP-RP31-LC02-T12 The migration job makes the tables of the files, and gives the worker role a right on them only while a consuming worker uses an entity with a file", func(t *testing.T) {
		endpoint, key := startSpiceDB(t)
		f := newFixture(t)
		settings := MigrationSettings{DatabaseURL: f.database, SpiceDB: SpiceDB{Endpoint: endpoint, Key: key, InsecureLoopback: true}}
		migrate := func(what string, change func(p *Parts)) []string {
			t.Helper()
			m := f.migration(nil)
			change(m.Parts)
			s := &steps{backends: map[int]bool{}}
			stepped = s.record(t)
			defer func() { stepped = nil }()
			if err := Migrate(context.Background(), settings, m); err != nil {
				t.Fatalf("%s: %v", what, err)
			}
			// The start checks the same manifest.
			want, err := joinedManifest(*m.Parts, f.runtime)
			if err != nil {
				t.Fatal(err)
			}
			if held := slices.ContainsFunc(want.Tables, func(t manifest.Table) bool { return t.Schema == files.Schema }); held != (m.Parts.Files != nil) {
				t.Errorf("%s: the manifest names a table of the files: %t", what, held)
			}
			return s.names
		}
		rights := func(role string) string {
			t.Helper()
			var got []string
			for _, table := range []string{"files", "chunks", "usage"} {
				for _, privilege := range []string{"SELECT", "INSERT", "UPDATE", "DELETE", "TRUNCATE"} {
					var has bool
					if err := f.admin.QueryRow(`SELECT has_schema_privilege($1, 'stego_files', 'USAGE') AND has_table_privilege($1, 'stego_files.' || $2, $3)`, role, table, privilege).Scan(&has); err != nil {
						t.Fatal(err)
					}
					if has {
						got = append(got, table+":"+privilege)
					}
				}
			}
			return strings.Join(got, " ")
		}
		if steps := migrate("a service with no file field", func(*Parts) {}); slices.Contains(steps, StepFileTables) {
			t.Errorf("a service with no file field ran %v", steps)
		}
		var there bool
		if err := f.admin.QueryRow(`SELECT to_regnamespace('stego_files') IS NOT NULL`).Scan(&there); err != nil || there {
			t.Fatalf("a service with no file field has the schema of the files: %t (%v)", there, err)
		}
		consumers := func(*command.Runtime, *outbox.Worker, func(string) command.WorkerObserver) error { return nil }
		with := func(tables []string, reads map[string][]string) func(p *Parts) {
			return func(p *Parts) {
				p.Files = &FileParts{Entities: []files.Entity{{ID: "Order", Table: "orders"}}}
				p.Workers.Consumers, p.Workers.ConsumerTables, p.Workers.ConsumerReadTables = consumers, tables, reads
			}
		}
		if steps := migrate("a worker that writes orders", with([]string{"orders"}, nil)); !slices.Contains(steps, StepFileTables) {
			t.Errorf("a service with a file field ran %v, want %s", steps, StepFileTables)
		}
		all := rights(f.runtime)
		if all == "" || strings.Contains(all, "chunks:UPDATE") || strings.Contains(all, "TRUNCATE") {
			t.Errorf("the runtime role has the rights %s, want no change of a piece and no truncate", all)
		}
		if got := rights(f.worker); got != all {
			t.Errorf("the worker role has %q, want those of the runtime role, %q", got, all)
		}
		migrate("a worker that uses no file", with(nil, nil))
		if got := rights(f.worker); got != "" {
			t.Errorf("a worker that uses no file keeps %q", got)
		}
		migrate("a service with no worker", func(p *Parts) { p.Files = &FileParts{Entities: []files.Entity{{ID: "Order", Table: "orders"}}} })
		if got := rights(f.worker); got != "" {
			t.Errorf("a service with no consuming worker gives the worker role %q", got)
		}
	})
}
