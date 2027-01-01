package service

import (
	"context"
	"encoding/base64"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/910-software-solutions/stego/registry/runtime/authn/authntest"
	"github.com/910-software-solutions/stego/registry/runtime/command"
	"github.com/910-software-solutions/stego/registry/runtime/files"
	"github.com/910-software-solutions/stego/registry/runtime/files/clamav"
	"github.com/910-software-solutions/stego/registry/runtime/files/objectstore"
	"github.com/910-software-solutions/stego/registry/runtime/idempotency"
	"github.com/910-software-solutions/stego/registry/runtime/internal/objecttest"
	"github.com/910-software-solutions/stego/registry/runtime/lease"
	"github.com/910-software-solutions/stego/registry/runtime/modes"
	"github.com/910-software-solutions/stego/registry/runtime/outbox"
	"github.com/910-software-solutions/stego/registry/runtime/probe"
	"github.com/910-software-solutions/stego/registry/runtime/sealed"
)

func TestFileStoreSettings(t *testing.T) {
	credential := filepath.Join(t.TempDir(), "credential")
	if err := os.WriteFile(credential, []byte("ID:secret\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	set := func(t *testing.T, change map[string]string) {
		t.Helper()
		for name, value := range map[string]string{FileStoreURLSetting: "https://photos.nyc3.example.com", FileStoreRegionSetting: "nyc3", FileStoreCredentialSetting: credential} {
			t.Setenv(name, value)
		}
		for name, value := range change {
			t.Setenv(name, value)
		}
	}

	t.Run("ST-SUP-RP31-LC04-T16 The settings of the object storage name one bucket and a former one, each with a name of its own, and where the files go", func(t *testing.T) {
		set(t, nil)
		s, err := ReadFileStoreSettings(objectstore.Open)
		if err != nil {
			t.Fatal(err)
		}
		defer s.close()
		name := s.stores[0].Name()
		if len(s.stores) != 1 || !strings.HasPrefix(name, "b-photos-") || s.to() != name || s.above != files.MoveAbove || s.waiting != 0 || s.takeOver != "" {
			t.Errorf("the settings are %+v with the store %s", s, name)
		}
		set(t, map[string]string{FormerFileStoreURLSetting: "https://s3.example.org/photos", FormerFileStoreRegionSetting: "eu-west-1", FormerFileStoreCredentialSetting: credential,
			FilesHomeSetting: "database", FilesMoveAboveSetting: "0", FilesWaitingBytesSetting: "5", FileStoreTakeOverSetting: "mark"})
		two, err := ReadFileStoreSettings(objectstore.Open)
		if err != nil {
			t.Fatal(err)
		}
		defer two.close()
		if len(two.stores) != 2 || two.stores[0].Name() != name || !strings.HasPrefix(two.stores[1].Name(), "b-photos-") || two.to() != "" || two.above != 0 || two.waiting != 5 || two.takeOver != "mark" {
			t.Errorf("the settings are %+v", two)
		}
	})

	t.Run("ST-SUP-RP31-LC04-T17 A setting of the object storage or of the scan that is missing or wrong is a fault that names it and holds no secret", func(t *testing.T) {
		for name, c := range map[string]struct {
			change map[string]string
			fault  string
		}{
			"no address":          {map[string]string{FileStoreURLSetting: ""}, FileStoreURLSetting},
			"no region":           {map[string]string{FileStoreRegionSetting: ""}, FileStoreRegionSetting},
			"no credential":       {map[string]string{FileStoreCredentialSetting: ""}, FileStoreCredentialSetting},
			"no TLS":              {map[string]string{FileStoreURLSetting: "http://photos.example.com"}, FileStoreURLSetting},
			"a former one, no ID": {map[string]string{FormerFileStoreURLSetting: "https://old.example.com"}, FormerFileStoreRegionSetting},
			"the same bucket": {map[string]string{FormerFileStoreURLSetting: "https://photos.nyc3.example.com", FormerFileStoreRegionSetting: "nyc3",
				FormerFileStoreCredentialSetting: credential}, FormerFileStoreURLSetting},
			"another home":    {map[string]string{FilesHomeSetting: "cloud"}, FilesHomeSetting},
			"a negative size": {map[string]string{FilesMoveAboveSetting: "-1"}, FilesMoveAboveSetting},
			"no number":       {map[string]string{FilesWaitingBytesSetting: "many"}, FilesWaitingBytesSetting},
		} {
			t.Run(name, func(t *testing.T) {
				set(t, c.change)
				_, err := ReadFileStoreSettings(objectstore.Open)
				var setting *SettingError
				if !errors.As(err, &setting) || !strings.HasPrefix(setting.Variable, c.fault) || setting.Component != "command" || strings.Contains(err.Error(), "secret") {
					t.Errorf("got %v", err)
				}
			})
		}
		t.Setenv(FileScanClamAVSetting, "")
		if scanners, err := ReadFileScanners(clamav.Open); err != nil || len(scanners) != 1 || scanners[0].MaxBytes() != files.ScanBytes {
			t.Errorf("the scanners are %v, %v", scanners, err)
		}
		t.Setenv(FileScanClamAVSetting, "clamd.other:3310")
		var setting *SettingError
		if _, err := ReadFileScanners(clamav.Open); !errors.As(err, &setting) || setting.Variable != FileScanClamAVSetting {
			t.Errorf("a clamd on another host gave %v", err)
		}
	})
}

// photo is a row of the orders table with the file field photo.
type photo struct {
	ID, Status string
	Photo      files.File
}

// photoEntity is the entity Order with a file field that declares a scan, as the generated code declares it.
func photoEntity(t *testing.T) *command.Entity[photo] {
	t.Helper()
	const columns = "id, status, photo, version, authz_token"
	selectRow := "SELECT " + columns + " FROM public.orders WHERE tenant_id = $1 AND id = $2"
	e, err := command.NewEntity(command.EntitySpec[photo]{
		Name: "Order", ResourceType: "order", ReadPermission: "view", ListPermission: "view",
		Select: selectRow, SelectForUpdate: selectRow + " FOR NO KEY UPDATE", SelectForDelete: selectRow + " FOR UPDATE",
		Insert:    "INSERT INTO public.orders (tenant_id, id, status, photo) VALUES ($1, $2, $3, $4) RETURNING " + columns,
		Update:    "UPDATE public.orders SET status = $5, photo = $6, version = version + 1 WHERE tenant_id = $1 AND id = $2 AND version = $3 AND $4::text = id RETURNING " + columns,
		Delete:    "DELETE FROM public.orders WHERE tenant_id = $1 AND id = $2 AND version = $3",
		Unchanged: "SELECT id FROM public.orders WHERE tenant_id = $1 AND id = ANY($2::text[]) AND (id, version) IN (SELECT * FROM unnest($2::text[], $3::bigint[])) FOR SHARE",
		Scan: func(s command.Scanner) (photo, command.Meta, error) {
			var v photo
			var m command.Meta
			err := s.Scan(&v.ID, &v.Status, files.Into(&v.Photo), &m.Version, &m.Token)
			m.ID = v.ID
			return v, m, err
		},
		Values: func(v photo) []any { return []any{v.ID, v.Status, files.Column(v.Photo)} },
		State: func(v photo) map[string]any {
			return map[string]any{"id": v.ID, "status": v.Status, "photo": v.Photo.Audited()}
		},
		Files: []command.FileField[photo]{{EntityID: "Order", ID: "photo", Name: "photo", MediaTypes: []string{files.Any}, MaxBytes: files.MaxOutsideBytes, Scan: true,
			Get: func(v photo) files.File { return v.Photo }, Set: func(v *photo, f files.File) { v.Photo = f }}},
		KeyChanged: func(photo, photo) bool { return false },
		Clone:      func(v photo) photo { return v },
		ValidID:    func(id string) bool { return id != "" },
	})
	if err != nil {
		t.Fatal(err)
	}
	return e
}

// clean is a scanner that finds nothing.
type clean struct{}

func (clean) Name() string                { return "clean" }
func (clean) MaxBytes() int64             { return files.MaxOutsideBytes }
func (clean) Check(context.Context) error { return nil }
func (clean) Scan(_ context.Context, _ int64, body io.Reader) (files.Verdict, error) {
	_, err := io.Copy(io.Discard, body)
	return files.Verdict{}, err
}

func TestFilesOutside(t *testing.T) {
	t.Run("ST-SUP-RP31-LC04-T18 A service with object storage and a scan makes its tables, scans a file, moves it to the bucket and removes it with its row", func(t *testing.T) {
		ctx := context.Background()
		bucket := objecttest.Start(t)
		for name, value := range map[string]string{FileStoreURLSetting: bucket.URL, FileStoreRegionSetting: objecttest.Region, FileStoreCredentialSetting: bucket.CredentialFile,
			FileStoreCASetting: bucket.CAFile, FilesMoveAboveSetting: "0"} {
			t.Setenv(name, value)
		}
		endpoint, key := startSpiceDB(t)
		f := newFixture(t)
		spice := SpiceDB{Endpoint: endpoint, Key: key, InsecureLoopback: true}
		declared := &FileParts{Entities: []files.Entity{{ID: "Order", Table: "orders"}}, ObjectStorage: true, Scans: []command.CheckedField{{Entity: "Order", Field: "photo", Provider: "clean"}}}
		// The job runs with neither, then with both, then again, and each time its own check of the manifest passes.
		for _, with := range []*FileParts{{Entities: []files.Entity{{ID: "Order", Table: "orders"}}}, declared, {Entities: []files.Entity{{ID: "Order", Table: "orders"}}}, declared, declared} {
			job := f.migration(nil)
			job.Parts.Files = with
			if err := Migrate(ctx, MigrationSettings{DatabaseURL: f.database, SpiceDB: spice}, job); err != nil {
				t.Fatalf("the job with %+v gave %v", with, err)
			}
		}
		for _, statement := range []string{
			"ALTER ROLE " + f.worker + " LOGIN PASSWORD '" + rolePassword + "'",
			"ALTER ROLE " + f.relay + " LOGIN PASSWORD '" + rolePassword + "'",
			"GRANT SELECT, UPDATE (authz_token) ON public.orders TO " + f.worker,
			"ALTER TABLE public.orders ADD COLUMN photo jsonb",
			"INSERT INTO public.stego_tenants (tenant_id) VALUES ('t1')",
		} {
			if _, err := f.admin.ExecContext(ctx, statement); err != nil {
				t.Fatalf("%.60s: %v", statement, err)
			}
		}
		relate(t, f, endpoint, key, "service", "todo-svc", "operator", "user:u-7")
		relate(t, f, endpoint, key, "order", "o1", "owner", "user:u-7")
		signing := authntest.NewKey(t, "k1")
		settings := Settings{DatabaseURL: f.runtimeURL(), Issuer: "https://issuer.example", Audience: "todo",
			KeysFile: writeFile(t, "keys.json", authntest.Document(signing.JWK())), SpiceDB: spice,
			CursorKey: []byte(strings.Repeat("k", 32)), ServiceVersion: "1.0.0"}
		var err error
		if settings.Ring, err = sealed.ParseRing([]byte("1 " + base64.StdEncoding.EncodeToString([]byte(strings.Repeat("r", 32))) + "\n")); err != nil {
			t.Fatal(err)
		}
		orders := photoEntity(t)
		p := parts([]command.Declared{orders}, nil)
		p.Collections, p.Commands, p.Schema, p.Files, p.KeyRing = p.Commands, nil, ordersManifest(), declared, true
		p.Workers = workerParts(&recordingSink{}, &deliveries{})
		read := func() Settings {
			t.Helper()
			s := settings
			if s.Files, err = ReadFileSettings(false); err != nil {
				t.Fatal(err)
			}
			if _, err := New(ctx, s, p); err == nil {
				t.Fatal("a service with object storage started with no settings of it")
			}
			if s.Files.Outside, err = ReadFileStoreSettings(objectstore.Open); err != nil {
				t.Fatal(err)
			}
			s.Files.Scanners = []files.Scanner{clean{}}
			return s
		}
		// A bucket that keeps old versions with no end refuses the start, and the setting is named.
		bucket.With(func() {
			bucket.Settings["versioning"] = `<VersioningConfiguration><Status>Enabled</Status></VersioningConfiguration>`
		})
		var setting *SettingError
		if _, err := New(ctx, read(), p); !errors.As(err, &setting) || setting.Variable != FileStoreURLSetting {
			t.Fatalf("a bucket that keeps deleted files gave %v", err)
		}
		bucket.With(func() { delete(bucket.Settings, "versioning") })
		svc, err := New(ctx, read(), p)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = svc.Close() })

		run := func(name string, fill func(ctx context.Context, h *command.Handle[struct{}], orders *command.Repository[photo]) error) {
			t.Helper()
			cmd, err := command.NewCommand(command.CommandSpec[struct{}]{Name: name, Writes: []command.Declared{orders},
				Probe: func(*probe.Probe) struct{} { return struct{}{} }, Permission: "create_order", Resource: &command.Resource{Type: "service", Service: "todo-svc"}})
			if err != nil {
				t.Fatal(err)
			}
			fingerprint, err := idempotency.Fingerprint("POST", "/"+name, []byte(`{}`))
			if err != nil {
				t.Fatal(err)
			}
			if _, err := command.Run(ctx, svc.Collections(), cmd, command.Request{Tenant: mustTenant(t, "t1"), Principal: mustPrincipal(t, "user:u-7"), Key: name, Fingerprint: fingerprint, Body: []byte(`{}`)},
				func([]byte) (struct{}, error) { return struct{}{}, nil },
				func(ctx context.Context, _ struct{}, h *command.Handle[struct{}]) (idempotency.Response, error) {
					repo, err := command.Repo(h, orders)
					if err == nil {
						err = fill(ctx, h, repo)
					}
					return idempotency.Response{Status: 200, Body: []byte(`{}`)}, err
				}); err != nil {
				t.Fatalf("%s gave %v", name, err)
			}
		}
		run("add", func(ctx context.Context, h *command.Handle[struct{}], repo *command.Repository[photo]) error {
			file, err := h.NewFile("application/octet-stream", []byte("some bytes of a file"))
			if err != nil {
				return err
			}
			_, err = repo.Create(ctx, photo{ID: "o1", Status: "new", Photo: file}, nil)
			return err
		})
		fast := outbox.DefaultWorkerConfig()
		fast.PollInterval = 20 * time.Millisecond
		all, err := svc.Start(ctx, StartConfig{Selection: modes.Selection{modes.All}, Workers: WorkerSettings{WorkerDatabaseURL: f.loginURL(f.worker), RelayDatabaseURL: f.loginURL(f.relay)},
			Holder: "replica-a", LeaseSettings: lease.Settings{TTL: 3 * time.Second, Renew: time.Second, Retry: 200 * time.Millisecond}, WorkerConfig: &fast})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = all.Shutdown(ctx) })
		where := func() (state, store string, pieces int) {
			_ = f.admin.QueryRowContext(ctx, `SELECT f.state, CASE WHEN f.store = (SELECT s.store FROM stego_files.stores AS s WHERE s.installation IS NOT NULL) THEN 'bucket' ELSE f.store END, (SELECT count(*) FROM stego_files.chunks) FROM stego_files.files AS f JOIN public.orders AS o ON o.id = f.row_id WHERE o.photo->>'state' = f.state`).Scan(&state, &store, &pieces)
			return state, store, pieces
		}
		eventually(t, "the file is scanned and in the bucket", func() bool {
			state, store, pieces := where()
			return state == "ready" && store == "bucket" && pieces == 0
		})
		objects := func() (n int) {
			for _, name := range bucket.Names() {
				if strings.HasPrefix(name, "files/") {
					n++
				}
			}
			return n
		}
		if objects() != 1 {
			t.Fatalf("the bucket holds %v", bucket.Names())
		}
		run("drop", func(ctx context.Context, h *command.Handle[struct{}], repo *command.Repository[photo]) error {
			o, err := repo.GetForDelete(ctx, "o1")
			if err != nil {
				return err
			}
			return repo.Delete(ctx, o)
		})
		eventually(t, "the object goes with the row", func() bool { return objects() == 0 })
	})
}
