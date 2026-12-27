package command

import (
	"context"
	"database/sql"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/910-software-solutions/stego/registry/runtime/files"
	"github.com/910-software-solutions/stego/registry/runtime/files/filesoutbox"
	"github.com/910-software-solutions/stego/registry/runtime/files/objectstore"
	"github.com/910-software-solutions/stego/registry/runtime/internal/objecttest"
	"github.com/910-software-solutions/stego/registry/runtime/lease"
	"github.com/910-software-solutions/stego/registry/runtime/outbox"
	"github.com/910-software-solutions/stego/registry/runtime/tenant"
)

// outsides is the upload env of a service with object storage: the store outside is a server of its own, and the test
// runs the job of the controller and the worker of the outbox.
type outsides struct {
	*resumes
	bucket *objecttest.Server
	store  *files.Store
	mover  *files.Mover
	held   *lease.Held
}

func newOutsides(t *testing.T) *outsides {
	t.Helper()
	ctx := context.Background()
	o := &outsides{bucket: objecttest.Start(t)}
	client, err := objectstore.New(objectstore.Config{Name: "bucket", URL: o.bucket.URL, Region: objecttest.Region, CredentialFile: o.bucket.CredentialFile, CAFile: o.bucket.CAFile})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(client.Close)
	o.resumes = newResumes(t, func(c *Config) {
		store, err := files.NewStore(c.Ring)
		if err != nil {
			t.Fatal(err)
		}
		if o.store, err = store.WithOutside(client); err != nil {
			t.Fatal(err)
		}
		c.Files, c.FilesTo, c.FilesWaiting = o.store, "bucket", 2*files.SmallBytes
	})
	for _, migration := range []func(...string) (string, error){files.Migration, files.OutsideMigration} {
		text, err := migration(o.roles[0], o.roles[1])
		if err != nil {
			t.Fatal(err)
		}
		o.exec(text)
	}
	list, err := tenant.Migration("public", o.roles[0])
	if err != nil {
		t.Fatal(err)
	}
	o.exec(list, "INSERT INTO public.stego_tenants (tenant_id) VALUES ('t1')")
	o.exec(lease.LeasesTable, "GRANT SELECT, UPDATE ON public.leases TO "+o.roles[0])
	if err := lease.Declare(ctx, o.admin, "files"); err != nil {
		t.Fatal(err)
	}
	holder, err := lease.New(o.rt.cfg.DB, "files", "one", lease.Settings{})
	if err != nil {
		t.Fatal(err)
	}
	if o.held, err = holder.Acquire(ctx); err != nil {
		t.Fatal(err)
	}
	if o.mover, err = files.NewMover(files.MoveConfig{DB: o.rt.cfg.DB, Schema: "public", Store: o.store, To: "bucket", Above: files.MoveAbove,
		Leave: func(ctx context.Context, tx *sql.Tx, objects []files.Object) error {
			return filesoutbox.Leave(ctx, o.rt.cfg.Outbox, tx, objects)
		}, Oldest: filesoutbox.Oldest}); err != nil {
		t.Fatal(err)
	}
	return o
}

// move runs the job once and gives what it cannot do.
func (o *outsides) move() string {
	o.t.Helper()
	if err := o.held.Renew(context.Background()); err != nil {
		o.t.Fatal(err)
	}
	if err := o.mover.Run(context.Background(), o.held); err != nil {
		o.t.Fatal(err)
	}
	return o.mover.Degraded()
}

// deliver runs the worker of the outbox until the test ends.
func (o *outsides) deliver() {
	o.t.Helper()
	config := outbox.DefaultWorkerConfig()
	config.PollInterval, config.RetryMin, config.RetryMax, config.AttemptTimeout = 10*time.Millisecond, 10*time.Millisecond, 50*time.Millisecond, 2*time.Second
	worker, err := outbox.NewWorker(o.wqueue, config)
	if err != nil {
		o.t.Fatal(err)
	}
	destination, err := filesoutbox.Destination(o.store)
	if err != nil {
		o.t.Fatal(err)
	}
	if err := worker.Register(destination); err != nil {
		o.t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); _ = worker.Run(ctx) }()
	o.t.Cleanup(func() { cancel(); <-done })
}

func TestFilesOutside(t *testing.T) {
	large := pictureOf(files.SmallBytes+files.PieceBytes+5, "large")
	objects := func(o *outsides) (n int) {
		for _, name := range o.bucket.Names() {
			if name != files.MarkName {
				n++
			}
		}
		return n
	}

	t.Run("ST-SUP-RP31-LC03-T15 The delete of a row whose file is in a store outside commits with one message, and the worker removes the object when the store answers again", func(t *testing.T) {
		o := newOutsides(t)
		if a := o.put("p1", "extra", "image/png", large, nil); a.status != http.StatusCreated {
			t.Fatalf("the upload gave %d %v", a.status, a.body)
		}
		if why := o.move(); why != "" || objects(o) != 1 || o.count(allPieces) != 0 {
			t.Fatalf("after the move, %q, the store holds %d objects and the database %d pieces", why, objects(o), o.count(allPieces))
		}
		o.bucket.With(func() { o.bucket.Status = http.StatusServiceUnavailable })
		o.deliver()
		if err := o.edit("", func(ctx context.Context, h *Handle[testProbe], r *Repository[picture], _ Loaded[order]) error {
			row, err := r.GetForDelete(ctx, "p1")
			if err != nil {
				return err
			}
			return r.Delete(ctx, row)
		}); err != nil {
			t.Fatal(err)
		}
		if got := o.stored(); got != [3]int{} {
			t.Errorf("after the delete the database holds %v", got)
		}
		const waiting = `SELECT count(*) FROM stego_outbox.messages WHERE destination = 'file-objects' AND must_land AND state <> 'done'`
		if n := o.count(waiting); n != 1 || objects(o) != 1 {
			t.Errorf("%d messages wait for %d objects", n, objects(o))
		}
		o.exec(`UPDATE stego_outbox.messages SET created_at = created_at - interval '25 hours' WHERE destination = 'file-objects'`)
		o.bucket.With(func() { o.bucket.Status = 0 })
		o.waitFor(0, waiting)
		if n := objects(o); n != 0 || o.count(`SELECT count(*) FROM stego_files.objects`) != 0 {
			t.Errorf("%d objects are left", n)
		}
	})

	t.Run("ST-SUP-RP31-LC03-T16 A removal that waits for more than 24 hours is in the health of the job, and a release that does not know the store deletes no such row", func(t *testing.T) {
		o := newOutsides(t)
		if a := o.put("p1", "extra", "image/png", large, nil); a.status != http.StatusCreated {
			t.Fatalf("the upload gave %d %v", a.status, a.body)
		}
		if why := o.move(); why != "" {
			t.Fatal(why)
		}
		remove := func() error {
			return o.edit("", func(ctx context.Context, h *Handle[testProbe], r *Repository[picture], _ Loaded[order]) error {
				row, err := r.GetForDelete(ctx, "p1")
				if err != nil {
					return err
				}
				return r.Delete(ctx, row)
			})
		}
		known := o.rt.files
		plain, err := files.NewStore(o.rt.cfg.Ring)
		if err != nil {
			t.Fatal(err)
		}
		o.rt.files = plain
		if err := remove(); err == nil || !strings.Contains(err.Error(), "does not know") || o.count(allRecords) != 1 {
			t.Errorf("a release that does not know the store gave %v", err)
		}
		o.rt.files = known
		if err := remove(); err != nil {
			t.Fatal(err)
		}
		if why := o.move(); why != "" {
			t.Errorf("a new removal gives %q", why)
		}
		o.exec(`UPDATE stego_outbox.messages SET created_at = created_at - interval '25 hours' WHERE destination = 'file-objects'`)
		if why := o.move(); why == "" {
			t.Error("a removal of 25 hours is not in the health of the job")
		}
	})

	t.Run("ST-SUP-RP31-LC04-T12 While more bytes wait for the store outside than the limit, a new upload gets 503, one that began goes on, and the limit ends with the move", func(t *testing.T) {
		o := newOutsides(t)
		address := o.begin("p9", 1000, large[:100])
		o.bucket.With(func() { o.bucket.Status = http.StatusServiceUnavailable })
		for _, id := range []string{"p1", "p2"} {
			if a := o.put(id, "extra", "image/png", large, nil); a.status != http.StatusCreated {
				t.Fatalf("the upload of %s gave %d %v", id, a.status, a.body)
			}
		}
		if why := o.move(); why == "" {
			t.Error("a store that is down is not in the health of the job")
		}
		start := []string{"Content-Type", "image/png", UploadCompleteHeader, "?0", UploadLengthHeader, "9"}
		for name, a := range map[string]answer{"a small one": o.put("p3", "content", "image/png", pictureOf(60, ""), nil), "a large one": o.put("p3", "extra", "image/png", large, nil),
			"a start": o.call(http.MethodPut, "/pictures/p3/extra", nil, start...)} {
			if a.status != http.StatusServiceUnavailable || a.code() != CodeFileWaiting || a.header.Get("Retry-After") == "" {
				t.Errorf("%s gave %d %v", name, a.status, a.body)
			}
		}
		if a := o.patch(address, 100, large[100:1000], true); a.status != http.StatusCreated {
			t.Errorf("an upload that began before gave %d %v", a.status, a.body)
		}
		o.bucket.With(func() { o.bucket.Status = 0 })
		if why := o.move(); why != "" {
			t.Errorf("the job says %q", why)
		}
		if a := o.put("p3", "extra", "image/png", large, nil); a.status != http.StatusCreated {
			t.Errorf("an upload after the move gave %d %v", a.status, a.body)
		}
	})
}
