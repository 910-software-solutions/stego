// Package migrationidentity computes the migration identity of a release (ST-DLV-DS03): one SHA-256 digest of all that
// the migration job of the release does, computed from the files of the service project alone.
package migrationidentity

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"go/ast"
	"go/build"
	"go/parser"
	"go/printer"
	"go/token"
	"io"
	"io/fs"
	"maps"
	"path"
	"slices"
	"strconv"
	"strings"

	"golang.org/x/mod/modfile"
	"golang.org/x/mod/module"
)

// MigrationIdentityForm names the form of the migration identity. The digest holds it, so a change of the form
// changes the identity of every release, and two identities of different forms never compare equal.
const MigrationIdentityForm = "stego-migration-identity/1"

// RuntimeModule is the module of the runtime library, whose code holds the steps of the migration job and the
// migration texts of the outbox, audit, idempotency, tenant and authorization tables.
const RuntimeModule = "github.com/910-software-solutions/stego/registry/runtime"

// runtimeDependencies are the modules that the runtime library requires directly (registry/runtime/go.mod; a test
// holds the two equal): the code that the job runs through the runtime library, such as the driver (pgx) that runs
// the migration texts and the SpiceDB client and schema compiler (authzed-go, spicedb) that write and read back the
// schema. The version of each that the go.mod of the project selects, with its go.sum hash, is a part.
var runtimeDependencies = []string{
	"github.com/authzed/authzed-go", "github.com/authzed/spicedb", "github.com/coreos/go-oidc/v3", "github.com/felixge/httpsnoop",
	"github.com/golang-jwt/jwt/v5", "github.com/google/uuid", "github.com/jackc/pgx/v5", "github.com/twmb/franz-go",
	"github.com/twmb/franz-go/pkg/kfake", "github.com/twmb/franz-go/pkg/kmsg", "go.opentelemetry.io/otel",
	"go.opentelemetry.io/otel/exporters/otlp/otlplog/otlploggrpc",
	"go.opentelemetry.io/otel/exporters/otlp/otlpmetric/otlpmetricgrpc",
	"go.opentelemetry.io/otel/exporters/otlp/otlptrace/otlptracegrpc", "go.opentelemetry.io/otel/log",
	"go.opentelemetry.io/otel/metric", "go.opentelemetry.io/otel/sdk", "go.opentelemetry.io/otel/sdk/log",
	"go.opentelemetry.io/otel/sdk/metric", "go.opentelemetry.io/otel/trace", "go.opentelemetry.io/proto/otlp",
	"golang.org/x/crypto", "golang.org/x/net", "golang.org/x/text", "google.golang.org/genproto/googleapis/rpc", "google.golang.org/grpc",
	"google.golang.org/protobuf", "gopkg.in/yaml.v3",
}

// The paths, in the project, of the generated output, of the package of the runtime wiring (compiler
// RuntimeWiringNamespace in the output), and of the go.mod and go.sum of the service module.
const (
	identityOutput = "out"
	identityWiring = "out/internal/stegoruntime"
)

// partsClassifiedFor are the versions of the runtime library, with their go.sum hash, whose service.Migrate the
// lists partsNotRead and workerPartsNotRead were checked against. For a project that requires another version of
// the runtime library no field is left out: a later runtime library may read a field that these lists drop.
var partsClassifiedFor = map[string]string{
	"v0.223.0": "h1:lU+S2jFVvqwwN2bOB9mI/Du6IiRxO7nKJOUjp49gkYw=",
	// v0.224.0 (PR #100) changes service.New only: service.Migrate, Parts and WorkerParts are those of v0.223.0.
	"v0.224.0": "h1:o++bB4MSWoENySIdoZXqcwa6P8UupNW5z5baUc7W648=",
	// v0.225.0 (ST-SUP-Q254) changes how manifest.Check and CheckCatalog read the catalog, not what they check:
	// service.Migrate, Parts and WorkerParts are those of v0.224.0.
	"v0.225.0": "h1:GLSorvgj78s1xj87WIrtdYh4rbqRbTjHZXYTmD4dzTA=",
	// v0.226.0 changes only a test file of the manifest package (security review sec-102, C1 and C2): service.Migrate,
	// Parts and WorkerParts are those of v0.225.0.
	"v0.226.0": "h1:66a44VCzyC9ZjXNbttx3kcx99kMD4FipyYqiIISi114=",
	// v0.227.0 (ST-SUP-Q257) changes only the command package (CommandSpec.Reads): service.Migrate, Parts and
	// WorkerParts are those of v0.226.0.
	"v0.227.0": "h1:UrRjHadzZ6lqUzTbHM86ynGc9AtOxjdQ2AVGyrBmLGw=",
	// v0.228.0 (production hotfix of 2026-12-04) changes only the lease package (Beat, Periodic) and adds the package pgconn/cancel: service.Migrate,
	// Parts and WorkerParts are those of v0.227.0.
	"v0.228.0": "h1:pzEo9H698mjq5vjJtcjQJGWPuJKVYlJ8/86daNwmWWU=",
	// v0.231.0 is v0.228.0 with the cancel request in the leaf package pgconn/cancel (CI of PR #108): service.Migrate,
	// Parts and WorkerParts are those of v0.227.0.
	"v0.231.0": "h1:0tN/w/dMCQqGThwsCRUN9TwfLos14Ow6wnRzfANJTP4=",
	// v0.234.0 is v0.231.0 with pgconn.Canceler back as a forwarder to pgconn/cancel (CI of PR #108): service.Migrate,
	// Parts and WorkerParts are those of v0.227.0.
	"v0.234.0": "h1:8hPl50tBgIfDjk3br3nZWZtGFrmBSEOAua2D3T9km1g=",
	// v0.235.0 (ST-SUP-Q256) is v0.234.0 with CommandSpec.WaitsForOwnWrites, authz WaitForOwn and BuildPendingIndex, and
	// the step authorization_index of service.Migrate, which reads AuthzSchema, a field that the job already reads:
	// Parts and WorkerParts are those of v0.234.0, and no field of partsNotRead or workerPartsNotRead is read.
	"v0.235.0": "h1:mjKnrcBHl+C1J6xrygt7wPh5cVfFleRYe65GOmXcq8o=",
	// v0.236.0 (follow-up run 20) is v0.235.0 with a change of the command package (the read of a child decides the
	// read permission of its parent), the refusal text of checkDigests in New, and the refusal of a database whose server
	// encoding is not UTF8 in manifest.Check and CheckCatalog, which reads no field of Parts: Parts and WorkerParts are
	// those of v0.235.0.
	"v0.236.0": "h1:y1Eo7s/CI64jx1wuMXlnuAtZXMjkDleoC+ViaCtWdzs=",
	// v0.237.0 is v0.236.0 with go 1.26.12 and golang.org/x/net v0.64.0 (GO-2026-7052; go mod tidy moves x/crypto,
	// x/sync, x/sys and x/text) in go.mod and go.sum, and no change of a package: Parts and WorkerParts are those of
	// v0.236.0.
	"v0.237.0": "h1:ISo9VmTgryKplJWFyALp076/6+JfMyofsfS0rgTmU8c=",
	// v0.238.0 (ST-SUP-Q260) is v0.237.0 with a change of the query package (a read whose caller went away answers 499,
	// query.CallerGone) and of the otel package (the completion log of 499 is INFO), which read no field of Parts:
	// Parts and WorkerParts are those of v0.237.0.
	"v0.238.0": "h1:HlZ/U2VvYev4K7hQHMqbzJd9iKuHvb/l2AM/6l8OCJ4=",
	// v0.239.0 moves the tenant runtime's connector to the package pgconn (ST-STD-RUNTIME-R06): Parts.TenantConfig
	// gives a pgconn.Config, not a tenant.Config, and Migrate opens the owner pool with pgconn.OpenOwner. No field of
	// Parts or WorkerParts is added, removed or read in another way: Parts and WorkerParts are those of v0.238.0.
	"v0.239.0": "h1:ZnC2d5KJtv1cvO/oqAVA1zLFcCYqRw6YAb7O/SG2U5E=",
	// v0.240.0 adds the tests of the transaction standard rules (ST-STD-TXN-R05..R11, R14, R16, R18) to the runtime
	// module; no package source changes. Parts and WorkerParts are those of v0.239.0.
	"v0.240.0": "h1:oaZlO17SL1zu1OporJox3Pb/ZV+fmx6Wr/8n/WMtgpQ=",
	// v0.241.0 restores the v0.238.0 API of the tenant connectors (tenant.Config and its connect functions, as
	// wrappers over pgconn/connector) so that apidiff against v0.238.0 passes. No field of Parts or WorkerParts is
	// added, removed or read in another way: Parts and WorkerParts are those of v0.240.0.
	"v0.241.0": "h1:46HQouKtZLtcyihhasT/xkNechfGmA2khAOx8+HE4JU=",
	// v0.242.0 changes only a test of the package manifest (the case-insensitive tenant red-team change runs on
	// PostgreSQL 18); no package source changes. Parts and WorkerParts are those of v0.241.0.
	"v0.242.0": "h1:au/CFRgpQamecY2cMC/4aCm475608BKGcS3GYY6pE7A=",
	// v0.243.0 changes only a test of the package audit/auditoutbox (ST-STD-TXN-R06-T03 compares the sink's events
	// as a set); no package source changes. Parts and WorkerParts are those of v0.242.0.
	"v0.243.0": "h1:AGh67oxWcKTvkzdJInfNYVWPB4m/CPegG6aECzQ0XNM=",
	// v0.244.0 is v0.243.0 with a test of the package audit changed (the test roles get a per-run suffix and are
	// dropped); no package source changes. Parts and WorkerParts are those of v0.243.0.
	"v0.244.0": "h1:YjAptL5yjFZdbC68qzmcuWtJyUFse3H8il8I3sZsOR8=",
	// v0.245.0 is v0.244.0 with a change to the tests and the test helper internal/pgtest (the PostgreSQL tests also
	// run as a role with CREATEDB and CREATEROLE that is not a superuser, and drop their roles and databases); no
	// package source changes. Parts and WorkerParts are those of v0.244.0.
	"v0.245.0": "h1:eI1IxxvV2sPFXS3oNNNTqr32aGx84OgV9KV3lsLBkRs=",
	// v0.246.0 is v0.245.0 with additions to the package controller only (ST-STD-RUNTIME-R05, C1): the code that the
	// controller generator emitted the same for every declaration (sequence, the state journal and state protection,
	// ErrNotReady, HealthHandler), MonitorListener, Recorder, Outcome and UseRecorder, through which the generated
	// Main of a service with otel-tracing records the controller work, and UseReconnectDrain, with which the generated
	// Main turns the reconnect drain of ST-SUP-RP02-LC10 off. The controller generator (component controller 2.0.0)
	// and the keycloak-provider and kubernetes-service generators import it. No package that service.Migrate reaches
	// changes (service imports no controller package), and no field of Parts or WorkerParts is added, removed or read
	// in another way: Parts and WorkerParts are those of v0.245.0.
	"v0.246.0": "h1:G6hOxyIHJDmKvmFiHcGfA1MX2L3/gp9lLeiNVA9rLDc=",
	// v0.247.0 is v0.246.0 with History and Change in the package audit, the entity history query of the audit-log
	// component (ST-SUP-RC28-OC09). Only the package audit changes, and it only adds a function and a type that read
	// no field of Parts or WorkerParts: service.Migrate, Parts and WorkerParts are those of v0.246.0.
	"v0.247.0": "h1:6+WsnrM2VXpeJ/LEvwf5mAwM2K/laoTl9AYOFdZuAPc=",
	// v0.248.0 is v0.247.0 with the new package pgconn/pgclient, the PostgreSQL client that postgres-client emitted
	// the same for every declaration (ReadRow, the database lifecycle, WithDatabaseOwner, Options with Trace and
	// OperationTracer), which postgres-client 2.0.0 imports, and a version-server starter in the test helper
	// internal/pgtest. Additions only (apidiff compatible). The package service and the migration job import no
	// pgclient, so Parts and WorkerParts are those of v0.247.0.
	"v0.248.0": "h1:by8Wg7AjQbP+qa2FHtiLJa9Xbxz/aeevf7mRqJWnMp4=",
	// v0.249.0 is v0.248.0 with the new package tracing, the telemetry runtime that otel-tracing emitted the same for
	// every declaration (Runtime, NewRuntime and NewTracingRuntime with the declared service name, the signal helpers
	// and their types, errors and limits), which otel-tracing 2.0.0 and its callers import. Additions only (apidiff compatible). No other package of the
	// runtime imports tracing, and the package service and the migration job don't, so Parts and WorkerParts are
	// those of v0.248.0.
	"v0.249.0": "h1:AnjdV/scf4CI5uO/qXh0DjAon4RYIq3Ia2+zWcfqC9A=",
	// v0.250.0 is v0.249.0 with the new package keycloak, the Keycloak provider that keycloak-provider emitted the same
	// for every declaration (Options with Platform, New, Client and its operations, the client lifecycles on the
	// controller runtime, VerifyServiceAccountToken and ManagedClientBinding), which keycloak-provider 1.0.0 imports.
	// Additions only (apidiff compatible). No other package of the runtime imports keycloak, and the package service
	// and the migration job don't, so Parts and WorkerParts are those of v0.249.0.
	"v0.250.0": "h1:mEJUB919pmLM80+CId1LxMj97koJHT08MIGaXuNgGCQ=",
	// v0.251.0 is v0.250.0 with eight new packages, httpclient, httptransport, kubernetes, deploy, grpc/transport,
	// grpc/process, cli and buildidentity (STEGO R05 move L2), and the new direct requirements go-oidc, golang.org/x/net
	// and yaml.v3 that they import. No source of an existing package changes, and neither the package service nor the
	// migration job imports a new package, so Parts and WorkerParts are those of v0.250.0.
	"v0.251.0": "h1:hONxQogYe5XBclzELwYMFF3w3Gkt6IeamPt4D8yerQI=",
	// v0.254.0 is v0.251.0 with a test of the package controller changed (only the deadline case of
	// TestScanStopsOnFailureAndCancellation sets a 1 ms page timeout); no package source changes. Parts and
	// WorkerParts are those of v0.251.0.
	// v0.252.0 and v0.253.0 are not released: branches of work items pinned them with other content.
	"v0.254.0": "h1:26p/3UhbJwDQCDks/9s4JPrYRpHTsNXDdh3pxorj/Sw=",
	// v0.255.0 is v0.254.0 with the new package jwtauth (STEGO R05 move 01a27760-0b69, the JWT authentication that
	// jwt-auth and rh-sso-auth emitted) and its new direct requirement github.com/golang-jwt/jwt/v5, and with
	// Options.Partner, ErrNotSent, ErrRedirect and MaxPartnerResponseBytes added to httpclient, and HTTPSPlatform added
	// to keycloak (apidiff: compatible, additions only). Neither the package service nor the migration job imports
	// jwtauth, httpclient or keycloak, so Parts and WorkerParts are those of v0.254.0. v0.253.0, the same change on
	// the branch of that work item before main took v0.254.0, is not released.
	"v0.255.0": "h1:5QYkuXun498sIBtRaqpsTDJ8JcGkCMxbVsP3S9RcoDk=",
	// v0.258.0 is v0.255.0 with two new packages, pgconn/pgadapter and health, and one new file each in tenant
	// (Isolation) and outbox (MigrationAfterFormer) (apidiff: compatible, additions only); no existing source file
	// changes, and the package service does not change, so Parts and WorkerParts are those of v0.255.0. v0.256.0 and
	// v0.257.0, earlier heads of the same change on the branch of its work item, are not released.
	"v0.258.0": "h1:80I7oiX/2WW9d03d/AfqlTR+f60lTm4liF75QscUcAY=",
	// v0.259.0 is v0.258.0 with a change of the package lease (a backfill batch reads the lease row with no lock
	// before its step and locks it with Fence only from the end of its step to its commit, also when it writes no
	// checkpoint, so a renew of the holder no longer waits for a batch that waits on a row lock or runs a long
	// statement and lose its own lease). Only the source of lease changes (backfill.go and lease.go, apidiff: no change
	// of the exported API); it reads no field of Parts or WorkerParts, and service.Migrate reads the same fields, so
	// Parts and WorkerParts are those of v0.258.0.
	"v0.259.0": "h1:LVJucjQqkJu2mUL5tMrYSfaI7Je+vyuj8/L6AJE6gPI=",
	// v0.260.0 is v0.259.0 with a fix of the package lease: the read of the lease row with no lock before the step
	// of a backfill batch (Held.check) accepts each token of the holder from its token before the read up to its token
	// or next token after it, so a renew that commits between the read and the check no longer stops the holder with
	// a false ErrFenced. Only the source of lease changes (lease.go, and backfill_test.go; apidiff: no change of the
	// exported API); it reads no field of Parts or WorkerParts, and service.Migrate reads the same fields, so Parts
	// and WorkerParts are those of v0.259.0.
	"v0.260.0": "h1:RD2MBNDsHO5qI/3vbhMaLCZPA16SVEwOZ7+nkt3/e84=",
	// v0.261.0 is v0.260.0 with tests of the package audit changed (the cost tests of ST-SUP-RP05-LC04-T07 and T08
	// measure CPU as the least of equal-repeat runs per size in alternating order, run first, and compare a chain of
	// sizes from the bottom up); no package source changes. Parts and WorkerParts are those of v0.260.0.
	"v0.261.0": "h1:AUhIq6UdbBM6dubRjwNegqL5wvijoQN+owL35Bx0cOE=",
	// v0.262.0 is v0.261.0 with a fix of the package httpclient: Do refuses an answer whose declared length is above
	// MaxResponseBytes before it reads the body, and keeps the class of an answer it read (a success, a refused
	// response, a redirect) when the time limit ends after the read, so a body above the limit is a response failure,
	// not a deadline. Only the source of httpclient changes (client.go, and completion_test.go; no change of
	// the exported API); it reads no field of Parts or WorkerParts, so Parts and WorkerParts are those of v0.261.0.
	"v0.262.0": "h1:nwzazYgYonzBUIz9FSFkNcI7tWo8dsOgXCFxOVDUmzM=",
	// v0.263.0 (ST-SUP-Q305) is v0.262.0 with changes of the packages query (query.Spec CodePoint and Collated: the
	// text of a list compared, ordered and paged in the C collation; SQLSTATE 57014 with a live caller answered 503),
	// command (57014 with a live caller answered 503), internal/unavailable (QueryCanceled) and manifest
	// (Index.Collations: Check refuses an index key in another collation than the C collation that the manifest
	// names). service.Migrate does not change, and the manifest check that it runs reads the schema manifest of Parts,
	// a field that the job already reads, so no field of partsNotRead or workerPartsNotRead is read: Parts and
	// WorkerParts are those of v0.262.0.
	"v0.263.0": "h1:qvAl7JQtNx7g17hC5QGYXNXM+nJ91SjZ0XyHH9XPtS8=",
	// v0.263.1 is v0.263.0 with a change to the tests of the package pgconn and the test helper internal/pgtest (the
	// TLS test of pgconn turns TLS on in a PostgreSQL container of its own, pgtest.OwnDSN, never in the shared
	// server); no package source changes. Parts and WorkerParts are those of v0.263.0.
	"v0.263.1": "h1:4+DtsP78xlr9c9jocHHNNgQdDjwt6876iNG9T7ZFRIE=",
	// v0.263.2 is v0.263.1 with a fix of the package service (workers.go): in the worker mode the idle bound of the
	// worker role's pool follows its open bound (at least its claim slots and 2), and an operator who sets
	// STEGO_DATABASE_MAX_IDLE_CONNECTIONS still bounds it; and a change to a test of the package audit (TestEvent
	// RP05-LC05-T04 bounds the CPU time of its thread and its allocations, not the wall clock; event_test.go). The
	// source of the package service changes only in Start (startWorker and the new workerIdleLimit), which the
	// migration job does not run; service.Migrate and the fields of Parts and WorkerParts that it reads are those of
	// v0.263.1, so Parts and WorkerParts are those of v0.263.1.
	"v0.263.2": "h1:gFO3EOfM4gulRFe/FDh/Xs9d6Q1qQOKGuLZ+TUDFg54=",
	// v0.263.3 changes only tests and their internal helper. Parts and WorkerParts stay as in v0.263.2.
	"v0.263.3": "h1:qPQMOrq8T8k0zpeni6BZYGmfNL4EBuTICHSnvSAjB7E=",
	// v0.264.0 is v0.263.3 with a change of the package authn: the token verifier accepts a token whose header has no
	// typ, as Dex sends it, and the middleware logs the fixed reason of a refused token (authn.token.refused). Only
	// the source of the package authn changes, with two new exported names. Parts and WorkerParts are those of
	// v0.263.3.
	"v0.264.0": "h1:VxYnmHOosjLrZp6nX8DnpYVs3GBHReZ4eBeWvyJWT1U=",
	// v0.264.1 is v0.264.0 with a fix of the package command: a locked read of a row of a child entity that moved to
	// another parent before the lock is a conflict, as a write of that row is, and gives no row of a parent that the
	// command did not decide. Only the source of the package command changes, with no change of the exported API.
	// Parts and WorkerParts are those of v0.264.0.
	"v0.264.1": "h1:h9SCRH6a73+gi9WnyjlXT/UyeflfuYv2jz0AWOcvSyY=",
	// v0.265.0 is v0.264.1 with one new function of the package command, AwaitOwnWritesAfterConflict, which the
	// generated upsert calls when its insert meets a unique key. Only the source of the package command changes, with
	// that one new exported name. Parts and WorkerParts are those of v0.264.1.
	"v0.265.0": "h1:vnnOf72EN8SgBWmL4QZvXUFzwQngjkkHcUzeUZhdt4w=",
	// v0.266.0 is v0.265.0 with the authz relay landing the relationship writes that wait in one request, and with
	// extra claim slots for it within the worker pool. The source of the packages authz, outbox and service changes.
	// Parts and WorkerParts are those of v0.265.0.
	"v0.266.0": "h1:MegaG5ywU246rOTF3UvjcCL2czvzTyqrfHEsjgrm0HY=",
	// v0.266.1 is v0.266.0 with a change of the package authn: Verifier.Authenticate, which a gRPC call uses, writes the
	// line authn.token.refused of a refused token too. Only the source of the package authn changes. Parts and
	// WorkerParts are those of v0.266.0.
	"v0.266.1": "h1:R0N2O9fqywgIp6UIL0YE580Qb2/ZzbiH3kcsa4fJJ/g=",
	// v0.267.0 is v0.266.1 with a locked read of a child row that decides the given parent before it reads the row,
	// and that answers a row under another parent as a missing one. Only the source of the package command changes,
	// with no new exported name. Parts and WorkerParts are those of v0.266.1.
	"v0.267.0": "h1:e+3+NBLwTxyE0Ib2l6PuMou1nPHpoJ55FMtxdm6TjZM=",
	// v0.268.0 is v0.267.0 with the erasure of stored answers, slot messages and sink entries, the activity and the
	// viewers of a row, a delete of a row in use as an answer of its own, and the page limit of a resource search. The
	// source of the packages audit, authz, command, idempotency, lease, manifest, outbox, query and service changes.
	// Parts has the new fields Activity and ViewersKept, which the migration job reads, so they are in no list below.
	// WorkerParts are those of v0.267.0.
	"v0.268.0": "h1:h651lE/XWsoHpvuGBYqGSSNzB2XJD3OExOUPjnuMBKA=",
	// v0.269.0 is v0.268.0 with the third release train: the invitations and the roles of a tenant, a second sign-in,
	// several sign-in providers, large files, one SpiceDB for each service, the end of a tenant claim, and the
	// retiring of a background job. partsNotRead names each field of Parts that the migration job does not read.
	"v0.269.0": "h1:wAen7I/FC8vTVzmYuKBLCUKCBgsxwlt2+wMTCm9BJpo=",
	// v0.270.0 is v0.269.0 with the version of a row, trees, kept versions of a file, two versions of an API, the people
	// of a company and a start that waits for an outage. The new packages are apiversion, companydomain and scim. Parts
	// has the new field Guests, which the migration job reads. WorkerParts has the new fields TreeTables, TreeAttempts
	// and TreeValues, which it reads, and Trees, which it does not read and which workerPartsNotRead holds.
	"v0.270.0": "h1:BSHlE9pPzO5Dzj+l5NA5fhZT0cvZZ02EJ280ae5ukus=",
	// v0.271.0 is v0.270.0 with rows that follow another one, a trash and an archive, guests, the recovery of an account
	// and the check of the start. It has no new public package. Parts has the new fields Trash and Children, which the
	// migration job does not read and which partsNotRead holds. WorkerParts has the new fields ChildTables and
	// TreeShares, which it reads.
	"v0.271.0": "h1:wEhCo/YVhh8UIRu4f56GCSHp1Ii+ip4QHKrTvS484CE=",
	// v0.272.0 is v0.271.0 with the permanent IDs of the callers, the choice of a tenant to forbid guests, and processes
	// that wait at their start. It has no new public package. Parts and WorkerParts have no new field. Guests of Parts has
	// the new fields Administrator and NotInNewTenants, and the migration job reads Guests.
	"v0.272.0": "h1:9DBSwZYWDWBMKUumqZah8014XPCInDhMSZXcysRFt7k=",
	// v0.273.0 is v0.272.0 with the tables of stego in the database schema stego, and the move of an older database
	// (ST-SUP-RP14-LC29). Parts and WorkerParts have no new field. The migration job also reads RelayRole of Parts, for
	// the rights on the new schema; partsNotRead does not hold it.
	"v0.273.0": "h1:tvqgTxYvDv+Xw3jwl1wRnta4ztNZr/Q2agRUhcCgZkI=",
	// v0.273.1 is v0.273.0 with a test of the package controller changed (the check that an observation waits for its
	// callbacks runs on the clock of testing/synctest); no package source changes. Parts and WorkerParts are those of
	// v0.273.0.
	"v0.273.1": "h1:/en9MfaMPWFN6MG/UQJO+RjBM9ID4j6xxic5Gz4/cvE=",
}

// partsNotRead are the fields of service.Parts that the migration job (service.Migrate, runtime library
// partsClassifiedFor) does not read: the job reads only Release and WorkerNames (the release identity row), Senders
// (the record of the destinations), Schema, the roles, AuthzSchema, Grants, Activity and ViewersKept (the index of the
// activity of a row and the tables of the viewers), Workers and Files (the joined schema manifest, the tenant keys, the
// grants of the worker role, the tables of the files), Members (the tables of the invitations and the roles), and Guests (the tables of the shares). The
// value of a field of this list, in the Parts literal of the wiring, is not part of the identity when it runs no code (it
// has no call). Every other field is, so a field that a later runtime adds is part of the identity until it is
// classified.
var partsNotRead = []string{
	"Service", "DeclarationVersion", "Instance", "SchemaSteps", "Migrations", "EarlierMigrations",
	"SubjectType", "ProblemType", "ProblemCode", "TenantConfig", "NewQueue", "AuditQueue", "NewAuthz",
	"AuditSettings", "Commands", "Collections", "WorkerEntities", "Definitions", "Relations", "Destinations",
	"Reseal", "Seal", "Relate", "KeyRing", "Provisioning", "SchemaText",
	"Limits", "SingleTenant", "Trash", "Children",
}

// partsReadForGrants are the fields of partsNotRead that the job reads after all when the wiring calls
// service.ReadProvisioningGrants: the resource, the relations and the subject type of the operators and the openers
// that the deployment names (ST-SUP-RP14-LC15). They are then part of the identity.
var partsReadForGrants = []string{"Service", "SubjectType", "Provisioning"}

// workerPartsNotRead are the fields of service.WorkerParts that the migration job does not read: it reads only
// AnchorPeriod and RetentionMonths (the manifest of the audit record), TenantSchema (the manifest of the release
// identity row), and Consumers, ConsumerTables, ConsumerReadTables, TreeTables, ChildTables, TreeAttempts, TreeValues
// and TreeShares (the grants of the worker role).
var workerPartsNotRead = []string{"NewWorker", "NewRelay", "WatchInterval", "AuditJobs", "Tickers", "Inboxes", "Inbox", "Trees"}

// mainStops are the declarations of the generated main package that the migrate mode does not reach: run starts
// the other modes, and main returns after Migrate in the mode migrate.
var mainStops = []string{"run"}

// otherSources are the file name suffixes of the non-Go sources that the go command compiles or links into a
// package (cgo, assembly, objects): code that no declaration shows.
var otherSources = []string{".c", ".cc", ".cpp", ".cxx", ".h", ".hh", ".hpp", ".hxx", ".m", ".s", ".S", ".sx", ".f", ".F",
	".for", ".f90", ".syso", ".swig", ".swigcxx"}

// MigrationPart is one part of the migration identity: its name and the lower-case hex SHA-256 of its content.
type MigrationPart struct {
	Name, Digest string
}

// MigrationIdentity is the migration identity of a release: the lower-case hex SHA-256 over MigrationIdentityForm
// and its parts, in byte order of their names.
type MigrationIdentity struct {
	Digest string
	Parts  []MigrationPart
}

// ComputeMigrationIdentity computes the migration identity of the release of a service project from its files
// alone (ST-DLV-DS03): the digest of all that the migration job of the release (the mode migrate of its binary)
// does. Its parts are the runtime library that go.mod requires, with its go.sum hash, and the modules that the
// runtime library requires, at the version that go.mod selects, with theirs; each declaration of the generated main
// and runtime wiring packages that the mode migrate runs: what main and Migrate reach, each func init, and each
// package-level var whose value runs code (has a call or a receive), with what they reach, printed with no comment,
// with the fields of service.Parts and service.WorkerParts that the job does not read left out when their value
// runs no code and the runtime library is one that the lists were checked against; each func init and each var
// whose value runs code, with what they reach, of every other generated package that those packages import,
// directly, through another generated package or through a hand-written package (a fill); and each file of every
// generated package that one of those declarations names, that a part imports, or that a part imports with the dot
// name, with each CR LF as LF. For a runtime library that the lists were not checked against, every module that
// go.mod requires is a part. Hand-written code (fills, domain packages), the declarations of a generated package
// that run only in the other modes, and the settings of the environment (STEGO_SERVICE_VERSION among them) are not
// parts. It refuses a project with no runtime wiring, a runtime library that go.mod replaces or that go.sum does
// not hash, a generated file that does not parse, a file that is not a regular file, and a main or wiring package
// whose code no declaration shows (//go:embed, //go:linkname, cgo, a non-Go source).
func ComputeMigrationIdentity(project fs.FS) (MigrationIdentity, error) {
	module, version, sum, err := identityModule(project)
	if err != nil {
		return MigrationIdentity{}, err
	}
	b := &identityBuilder{project: project, module: module, parts: map[string][]byte{}, packages: map[string]bool{},
		initDone: map[string]bool{}, handDone: map[string]bool{}, classified: partsClassifiedFor[version] == sum}
	b.parts["runtime "+RuntimeModule] = []byte(version + " " + sum)
	if err := b.dependencies(); err != nil {
		return MigrationIdentity{}, err
	}
	mainPkg, err := b.parse(identityOutput)
	if err != nil {
		return MigrationIdentity{}, err
	}
	if mainPkg.decls["main"] == nil {
		return MigrationIdentity{}, fmt.Errorf("the generated output %s has no func main", identityOutput)
	}
	wiring, err := b.parse(identityWiring)
	if err != nil {
		return MigrationIdentity{}, err
	}
	if wiring.decls["Migrate"] == nil {
		return MigrationIdentity{}, fmt.Errorf("the runtime wiring %s has no func Migrate, so it has no migration job", identityWiring)
	}
	if wiring.selects("ReadProvisioningGrants") {
		b.readsToo = append(b.readsToo, partsReadForGrants...)
	}
	for _, pkg := range []*goPackage{mainPkg, wiring} {
		if err := pkg.refuseHidden(); err != nil {
			return MigrationIdentity{}, err
		}
	}
	b.packages[identityOutput], b.packages[identityWiring] = true, true
	if err := b.reach(mainPkg, "main", mainStops); err != nil {
		return MigrationIdentity{}, err
	}
	if err := b.reach(wiring, "Migrate", nil); err != nil {
		return MigrationIdentity{}, err
	}
	b.initQueue = append(slices.Clone(mainPkg.imports), wiring.imports...)
	if err := b.handWrittenImports(append(slices.Clone(mainPkg.handWritten), wiring.handWritten...)); err != nil {
		return MigrationIdentity{}, err
	}
	for {
		for len(b.queue) > 0 {
			dir := b.queue[0]
			b.queue = b.queue[1:]
			if err := b.whole(dir); err != nil {
				return MigrationIdentity{}, err
			}
		}
		if len(b.initQueue) == 0 {
			break
		}
		dir := b.initQueue[0]
		b.initQueue = b.initQueue[1:]
		if b.packages[dir] || b.initDone[dir] {
			continue
		}
		if err := b.initialize(dir); err != nil {
			return MigrationIdentity{}, err
		}
	}
	// A package that a later step adds whole needs no declaration parts of its own: its files hold them. So the
	// parts are the same whatever order the packages are visited in.
	for dir := range b.initDone {
		if b.packages[dir] {
			maps.DeleteFunc(b.parts, func(name string, _ []byte) bool { return strings.HasPrefix(name, "decl "+dir+" ") })
		}
	}
	return identityOf(b.parts), nil
}

// identityOf gives the identity of the parts.
func identityOf(parts map[string][]byte) MigrationIdentity {
	id := MigrationIdentity{}
	total := sha256.New()
	total.Write([]byte(MigrationIdentityForm + "\n"))
	for _, name := range slices.Sorted(maps.Keys(parts)) {
		sum := sha256.Sum256(parts[name])
		part := MigrationPart{Name: name, Digest: hex.EncodeToString(sum[:])}
		id.Parts = append(id.Parts, part)
		fmt.Fprintf(total, "%d:%s\n%s\n", len(name), name, part.Digest)
	}
	id.Digest = hex.EncodeToString(total.Sum(nil))
	return id
}

// identityModule reads the module path of the service from go.mod and the version of the runtime library that it
// requires, with its go.sum hash. It refuses a replaced runtime library, which has no fixed identity.
func identityModule(project fs.FS) (module, version, sum string, err error) {
	file, sums, err := readModule(project)
	if err != nil {
		return "", "", "", err
	}
	for _, r := range file.Replace {
		if r.Old.Path == RuntimeModule {
			return "", "", "", fmt.Errorf("go.mod replaces the runtime library %s, which then has no fixed identity: require a released version", RuntimeModule)
		}
	}
	for _, r := range file.Require {
		if r.Mod.Path == RuntimeModule {
			version = r.Mod.Version
		}
	}
	if version == "" {
		return "", "", "", fmt.Errorf("go.mod of the project does not require the runtime library %s", RuntimeModule)
	}
	if sum = moduleSum(sums, RuntimeModule, version); sum == "" {
		return "", "", "", fmt.Errorf("go.sum of the project has no hash of the runtime library %s %s", RuntimeModule, version)
	}
	return file.Module.Mod.Path, version, sum, nil
}

// readModule reads go.mod and go.sum of the project.
func readModule(project fs.FS) (*modfile.File, string, error) {
	data, err := fs.ReadFile(project, "go.mod")
	if err != nil {
		return nil, "", fmt.Errorf("reading go.mod of the project: %w", err)
	}
	file, err := modfile.Parse("go.mod", data, nil)
	if err != nil {
		return nil, "", err
	}
	if file.Module == nil || file.Module.Mod.Path == "" {
		return nil, "", errors.New("go.mod of the project names no module")
	}
	sums, err := fs.ReadFile(project, "go.sum")
	if err != nil {
		return nil, "", fmt.Errorf("reading go.sum of the project: %w", err)
	}
	return file, strings.ReplaceAll(string(sums), "\r\n", "\n"), nil
}

// moduleSum gives the go.sum hash of the module zip of path at version, or "".
func moduleSum(sums, modulePath, version string) string {
	for _, line := range strings.Split(sums, "\n") {
		fields := strings.Fields(line)
		if len(fields) == 3 && fields[0] == modulePath && fields[1] == version {
			return fields[2]
		}
	}
	return ""
}

// dependencies adds a part for each module of runtimeDependencies that go.mod requires: the selected version, its
// go.sum hash, and its replacement; for a runtime library that the lists were not checked against, which may
// require other modules, a part for each module that go.mod requires but the project's own modules (a module whose
// path is under the module path of the project and that go.mod replaces with a folder of the project, such as a
// domain module replaced with ./domain: the runtime library cannot require it, and its code is hand-written; a
// module path alone does not make a module the project's own, sec-99 Q2). It refuses a module of a part that go.mod
// replaces with a folder, which has no fixed identity.
func (b *identityBuilder) dependencies() error {
	file, sums, err := readModule(b.project)
	if err != nil {
		return err
	}
	b.modFile = file
	for _, r := range file.Require {
		if r.Mod.Path == RuntimeModule || (b.classified && !slices.Contains(runtimeDependencies, r.Mod.Path)) {
			continue
		}
		if _, own := projectFolder(file, r.Mod); own && strings.HasPrefix(r.Mod.Path, b.module+"/") && !slices.Contains(runtimeDependencies, r.Mod.Path) {
			continue
		}
		text := r.Mod.Version + " " + moduleSum(sums, r.Mod.Path, r.Mod.Version)
		for _, rep := range file.Replace {
			if rep.Old.Path != r.Mod.Path || (rep.Old.Version != "" && rep.Old.Version != r.Mod.Version) {
				continue
			}
			if rep.New.Version == "" {
				return fmt.Errorf("go.mod replaces the module %s, a part of the migration identity, with the folder %s, which has no fixed identity: require a released version", r.Mod.Path, rep.New.Path)
			}
			text += " => " + rep.New.Path + " " + rep.New.Version + " " + moduleSum(sums, rep.New.Path, rep.New.Version)
		}
		b.parts["module "+r.Mod.Path] = []byte(text)
	}
	return nil
}

// projectFolder gives the folder of the project, as a path of the project, with which go.mod replaces the module
// mod, and false when go.mod does not replace it with a folder or the folder is not in the project (an absolute
// path, a path out of the project, or a path with a backslash or a colon, which another system reads in another
// way).
func projectFolder(file *modfile.File, mod module.Version) (string, bool) {
	folder := ""
	for _, rep := range file.Replace {
		if rep.Old.Path == mod.Path && (rep.Old.Version == "" || rep.Old.Version == mod.Version) {
			folder = ""
			if rep.New.Version == "" {
				folder = rep.New.Path
			}
			if rep.Old.Version != "" {
				break
			}
		}
	}
	if folder == "" || path.IsAbs(folder) || strings.ContainsAny(folder, "\\:") {
		return "", false
	}
	folder = path.Clean(folder)
	if folder == ".." || strings.HasPrefix(folder, "../") {
		return "", false
	}
	return folder, true
}

// identityBuilder collects the parts of one identity.
type identityBuilder struct {
	project fs.FS
	module  string
	parts   map[string][]byte
	// packages are the folders of the generated packages that are parts or that are queued, and queue the folders
	// whose files are still to add whole.
	packages map[string]bool
	queue    []string
	// initQueue are the folders of the generated packages that a decl-level package imports, whose func init and
	// var initializers run at the start of the mode migrate; initDone those whose roots are parts.
	initQueue []string
	initDone  map[string]bool
	// handDone are the folders of the hand-written packages of the module whose imports were read.
	handDone map[string]bool
	// modFile is go.mod of the project.
	modFile *modfile.File
	// classified holds when the runtime library is one whose Parts fields partsNotRead was checked against.
	classified bool
	// readsToo are the fields of partsNotRead that the job of this wiring reads: partsReadForGrants when it calls
	// service.ReadProvisioningGrants.
	readsToo []string
}

// goPackage is one generated package, parsed with no comment: its top-level declarations by name, and the file of
// each, whose imports name the packages that it uses.
type goPackage struct {
	dir   string
	decls map[string][]declaration
	// methods are the methods of each type name.
	methods map[string][]declaration
	// roots are the declarations that run whatever the package does: each func init, each var spec of the blank
	// name, and each var spec whose value runs code.
	roots []declaration
	// imports are the folders of the generated packages that a file of the package imports, and dotted those that a
	// file imports with the dot name, whose names the declarations use with no package name.
	imports, dotted []string
	// handWritten are the import paths of the packages under the module path out of the generated output (fills,
	// domain packages) that a file of the package imports.
	handWritten []string
	// hidden are the constructs of the package whose code or input no declaration shows: //go:embed and
	// //go:linkname directives, an import of C, and non-Go sources; embeds holds when a file embeds files.
	hidden []string
	embeds bool
}

// declaration is one top-level declaration: a func, or one spec of a const, var or type declaration.
type declaration struct {
	node    ast.Node
	tok     token.Token
	imports map[string]string
	name    string
}

// selects tells whether a declaration of the package names name by a selector, such as service.ReadProvisioningGrants.
func (p *goPackage) selects(name string) bool {
	found := false
	for _, specs := range p.decls {
		for _, d := range specs {
			ast.Inspect(d.node, func(n ast.Node) bool {
				if sel, ok := n.(*ast.SelectorExpr); ok && sel.Sel.Name == name {
					found = true
				}
				return !found
			})
		}
	}
	return found
}

// parse parses the Go files of the folder dir of the project (no test file).
func (b *identityBuilder) parse(dir string) (*goPackage, error) {
	entries, err := fs.ReadDir(b.project, dir)
	if err != nil {
		return nil, fmt.Errorf("reading the generated package %s: %w", dir, err)
	}
	pkg := &goPackage{dir: dir, decls: map[string][]declaration{}, methods: map[string][]declaration{}}
	fset := token.NewFileSet()
	for _, entry := range entries {
		name := entry.Name()
		if !entry.IsDir() && slices.ContainsFunc(otherSources, func(s string) bool { return strings.HasSuffix(name, s) }) {
			pkg.hidden = append(pkg.hidden, "the non-Go source "+path.Join(dir, name))
		}
		if !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			continue
		}
		if !entry.Type().IsRegular() {
			return nil, fmt.Errorf("%s is not a regular file", path.Join(dir, name))
		}
		data, err := fs.ReadFile(b.project, path.Join(dir, name))
		if err != nil {
			return nil, err
		}
		commented, err := parser.ParseFile(fset, path.Join(dir, name), data, parser.ParseComments|parser.SkipObjectResolution)
		if err != nil {
			return nil, fmt.Errorf("parsing the generated file: %w", err)
		}
		pkg.scanHidden(commented, path.Join(dir, name))
		// The declarations are parsed again with no comment, so a comment is not part of their printed form.
		file, err := parser.ParseFile(fset, path.Join(dir, name), data, parser.SkipObjectResolution)
		if err != nil {
			return nil, fmt.Errorf("parsing the generated file: %w", err)
		}
		imports, err := b.importsOf(file)
		if err != nil {
			return nil, err
		}
		pkg.handWritten = append(pkg.handWritten, b.handWrittenOf(file)...)
		for name, dir := range imports {
			pkg.imports = append(pkg.imports, dir)
			if strings.HasPrefix(name, ". ") {
				pkg.dotted = append(pkg.dotted, dir)
			}
		}
		pkg.add(file, name, imports)
	}
	slices.Sort(pkg.imports)
	pkg.imports = slices.Compact(pkg.imports)
	slices.Sort(pkg.dotted)
	slices.Sort(pkg.handWritten)
	pkg.handWritten = slices.Compact(pkg.handWritten)
	return pkg, nil
}

// scanHidden records the directives of file that change what the package holds or links, and an import of C.
func (p *goPackage) scanHidden(file *ast.File, name string) {
	for _, group := range file.Comments {
		for _, c := range group.List {
			switch {
			case strings.HasPrefix(c.Text, "//go:embed"):
				p.embeds = true
				p.hidden = append(p.hidden, "the directive //go:embed in "+name)
			case strings.HasPrefix(c.Text, "//go:linkname"):
				p.hidden = append(p.hidden, "the directive //go:linkname in "+name)
			}
		}
	}
	for _, spec := range file.Imports {
		// The go command reads the path unquoted, so import `C` is cgo too.
		if importPath, err := strconv.Unquote(spec.Path.Value); err == nil && importPath == "C" {
			p.hidden = append(p.hidden, "the import of C (cgo) in "+name)
		}
	}
}

// refuseHidden refuses a package of declaration parts (main, the wiring) with code or input that no declaration
// shows, which its printed declarations would leave out of the identity.
func (p *goPackage) refuseHidden() error {
	if len(p.hidden) == 0 {
		return nil
	}
	return fmt.Errorf("the generated package %s holds %s, which the migration identity cannot cover: no migration identity", p.dir, p.hidden[0])
}

// importsOf gives the generated packages that file imports, by the name that the file uses for each.
func (b *identityBuilder) importsOf(file *ast.File) (map[string]string, error) {
	imports := map[string]string{}
	for _, spec := range file.Imports {
		importPath, err := strconv.Unquote(spec.Path.Value)
		if err != nil {
			return nil, err
		}
		dir, ok := b.generatedDir(importPath)
		if !ok {
			continue
		}
		name := ""
		if spec.Name != nil {
			name = spec.Name.Name
		} else if name, err = b.packageName(dir); err != nil {
			return nil, err
		}
		if name == "_" || name == "." {
			// More than one file or import may use the blank or the dot name: each keeps its own key.
			name += " " + dir
		}
		imports[name] = dir
	}
	return imports, nil
}

// generatedDir gives the folder, in the project, of an import path of the generated output.
func (b *identityBuilder) generatedDir(importPath string) (string, bool) {
	rest, ok := strings.CutPrefix(importPath, b.module+"/")
	if !ok || (rest != identityOutput && !strings.HasPrefix(rest, identityOutput+"/")) {
		return "", false
	}
	return rest, true
}

// handWrittenOf gives the folders, in the project, of the packages of the module out of the generated output that
// file imports.
func (b *identityBuilder) handWrittenOf(file *ast.File) []string {
	var dirs []string
	for _, spec := range file.Imports {
		importPath, err := strconv.Unquote(spec.Path.Value)
		if err != nil {
			continue
		}
		if _, ok := b.generatedDir(importPath); ok {
			continue
		}
		if importPath == b.module || strings.HasPrefix(importPath, b.module+"/") {
			dirs = append(dirs, importPath)
		}
	}
	return dirs
}

// handWrittenDir gives the folder, in the project, of the hand-written package of the import path importPath under
// the module path (sec-99 Q1). A package of a module that go.mod requires, whose path is longer than the module path
// and holds the import path, is of that module, as the build finds it: in the folder of the project with which go.mod
// replaces that module; a module that go.mod does not replace with a folder of the project (a released version, or
// a folder out of the project) is refused, because the build compiles its code, which the identity does not read,
// and a generated package that it imports runs in the mode migrate. Else the package is of the main module, in its
// folder of the project.
func (b *identityBuilder) handWrittenDir(importPath string) (string, error) {
	var owner *modfile.Require
	for _, r := range b.modFile.Require {
		if len(r.Mod.Path) > len(b.module) && (importPath == r.Mod.Path || strings.HasPrefix(importPath, r.Mod.Path+"/")) &&
			(owner == nil || len(r.Mod.Path) > len(owner.Mod.Path)) {
			owner = r
		}
	}
	if owner == nil {
		if importPath == b.module {
			return ".", nil
		}
		return strings.TrimPrefix(importPath, b.module+"/"), nil
	}
	folder, ok := projectFolder(b.modFile, owner.Mod)
	if !ok {
		return "", fmt.Errorf("the hand-written package %s, which the migration identity follows, is of the module %s, which go.mod requires and does not replace with a folder of the project: a file that the build compiles (linux/amd64, CGO_ENABLED=0) imports it, so the build compiles its code, which the identity does not read; move the package into the project, or replace the module with a folder of the project", importPath, owner.Mod.Path)
	}
	return path.Join(folder, strings.TrimPrefix(strings.TrimPrefix(importPath, owner.Mod.Path), "/")), nil
}

// handWrittenImports reads the import lines of the hand-written packages of the folders dirs, and of each
// hand-written package that they import, directly or not, and queues each generated package that one of them
// imports for its initialization: Go runs it at the start of every mode, the mode migrate included. The code of a
// hand-written package is not a part. A file that the build leaves out (compiled) only adds packages: its imports
// are read too, but its import of a package that handWrittenDir refuses is skipped. imports are import paths, each
// found in its folder by handWrittenDir, which refuses a package of a module out of the project. A folder of the
// project that is not there (an import of a file that the build leaves out) and a file whose imports or build
// constraints do not parse are skipped: no code of theirs runs, because the build leaves out the file, or else stops
// with an error. A file that is not a regular file is refused.
func (b *identityBuilder) handWrittenImports(imports []string) error {
	for len(imports) > 0 {
		dir, err := b.handWrittenDir(imports[0])
		if err != nil {
			return err
		}
		imports = imports[1:]
		if b.handDone[dir] {
			continue
		}
		b.handDone[dir] = true
		entries, err := fs.ReadDir(b.project, dir)
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			return fmt.Errorf("reading the hand-written package %s: %w", dir, err)
		}
		for _, entry := range entries {
			name := path.Join(dir, entry.Name())
			if entry.IsDir() || !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
				continue
			}
			if !entry.Type().IsRegular() {
				return fmt.Errorf("%s is not a regular file", name)
			}
			data, err := fs.ReadFile(b.project, name)
			if err != nil {
				return err
			}
			file, err := parser.ParseFile(token.NewFileSet(), name, data, parser.ImportsOnly)
			if err != nil {
				continue
			}
			compiled, err := b.compiled(dir, entry.Name())
			if err != nil {
				continue
			}
			// The build of buildTarget has CGO_ENABLED=0, so it leaves out a file that imports C (security review
			// sec-101, I4). Its imports are read all the same: this only adds packages.
			compiled = compiled && !importsC(file)
			for _, spec := range file.Imports {
				importPath, err := strconv.Unquote(spec.Path.Value)
				if err != nil {
					continue
				}
				generated, ok := b.generatedDir(importPath)
				if !ok {
					continue
				}
				if _, err := fs.Stat(b.project, generated); errors.Is(err, fs.ErrNotExist) {
					continue
				}
				b.initQueue = append(b.initQueue, generated)
			}
			for _, imported := range b.handWrittenOf(file) {
				// A file that the build leaves out only adds packages: an import of it that handWrittenDir refuses is
				// skipped (security review sec-101, V2).
				if _, err := b.handWrittenDir(imported); err != nil && !compiled {
					continue
				}
				imports = append(imports, imported)
			}
		}
	}
	return nil
}

// buildGoVersion is the Go release of the build: that of the builder image of the generated Containerfile
// (delivery.BuilderImage) and of appbuild.GoVersion, which a test holds equal to it (security review sec-103, D1).
const buildGoVersion = "go1.26.12"

// buildTarget is the build that the generated Containerfile runs: linux/amd64 with CGO_ENABLED=0, GOAMD64=v1, an
// empty GOEXPERIMENT and no extra build tag, with Go buildGoVersion. Its tool and release tags are fixed here:
// build.Default takes them from the environment of the stego process and the Go that built stego, which can differ
// from the build (security review sec-101, W1). The tool tags are those of buildGoVersion; a test compares them
// with go list of that Go.
var buildTarget = func() build.Context {
	target := build.Default
	target.GOOS, target.GOARCH, target.CgoEnabled, target.BuildTags = "linux", "amd64", false, nil
	target.ToolTags = []string{"goexperiment.regabiwrappers", "goexperiment.regabiargs", "goexperiment.dwarf5",
		"goexperiment.greenteagc", "goexperiment.randomizedheapbase64", "amd64.v1"}
	var latest int
	if _, err := fmt.Sscanf(buildGoVersion, "go1.%d.", &latest); err != nil || latest < 1 {
		panic("the Go release " + buildGoVersion + " of the build has no minor version")
	}
	target.ReleaseTags = nil
	for minor := 1; minor <= latest; minor++ {
		target.ReleaseTags = append(target.ReleaseTags, fmt.Sprintf("go1.%d", minor))
	}
	return target
}()

// importsC tells whether file imports the package C (cgo).
func importsC(file *ast.File) bool {
	for _, spec := range file.Imports {
		if importPath, err := strconv.Unquote(spec.Path.Value); err == nil && importPath == "C" {
			return true
		}
	}
	return false
}

// compiled tells whether the build of buildTarget compiles the Go file name of the folder dir of the project, by its
// name and its build constraints (go/build MatchFile).
func (b *identityBuilder) compiled(dir, name string) (bool, error) {
	target := buildTarget
	target.JoinPath = path.Join
	target.OpenFile = func(name string) (io.ReadCloser, error) { return b.project.Open(name) }
	return target.MatchFile(dir, name)
}

// packageName reads the package clause of the first Go file of dir.
func (b *identityBuilder) packageName(dir string) (string, error) {
	entries, err := fs.ReadDir(b.project, dir)
	if err != nil {
		return "", fmt.Errorf("reading the generated package %s: %w", dir, err)
	}
	for _, entry := range entries {
		if strings.HasSuffix(entry.Name(), ".go") && !strings.HasSuffix(entry.Name(), "_test.go") {
			data, err := fs.ReadFile(b.project, path.Join(dir, entry.Name()))
			if err != nil {
				return "", err
			}
			file, err := parser.ParseFile(token.NewFileSet(), entry.Name(), data, parser.PackageClauseOnly)
			if err != nil {
				return "", fmt.Errorf("parsing the generated file: %w", err)
			}
			return file.Name.Name, nil
		}
	}
	return "", fmt.Errorf("the generated package %s has no Go file", dir)
}

// add adds the top-level declarations of file, of the name fileName, to the package. Each func init and each var
// spec of the blank name is a root of its own, named by its file and its place in it, so two of the same text are
// two parts: each runs.
func (p *goPackage) add(file *ast.File, fileName string, imports map[string]string) {
	count := map[string]int{}
	positional := func(name string) string {
		count[name]++
		return fmt.Sprintf("%s %s#%d", name, fileName, count[name])
	}
	for _, d := range file.Decls {
		switch d := d.(type) {
		case *ast.FuncDecl:
			decl := declaration{node: d, imports: imports, name: d.Name.Name}
			if d.Recv != nil && len(d.Recv.List) > 0 {
				decl.name = receiverName(d.Recv.List[0].Type) + "." + d.Name.Name
				p.methods[receiverName(d.Recv.List[0].Type)] = append(p.methods[receiverName(d.Recv.List[0].Type)], decl)
				continue
			}
			if d.Name.Name == "init" {
				decl.name = positional("init")
				p.roots = append(p.roots, decl)
				continue
			}
			p.decls[d.Name.Name] = append(p.decls[d.Name.Name], decl)
		case *ast.GenDecl:
			p.addGen(d, imports, positional)
		}
	}
}

// addGen adds the specs of a const, var or type declaration. A const spec with no value repeats the one before it
// (iota), so each name of such a declaration stands for the whole declaration. A var spec whose value runs code is
// a root: it runs at the start of the program whether a declaration names it or not.
func (p *goPackage) addGen(d *ast.GenDecl, imports map[string]string, positional func(string) string) {
	whole := false
	for _, spec := range d.Specs {
		if v, ok := spec.(*ast.ValueSpec); ok && len(v.Values) == 0 && d.Tok == token.CONST {
			whole = true
		}
	}
	for _, spec := range d.Specs {
		node := ast.Node(&ast.GenDecl{Tok: d.Tok, Specs: []ast.Spec{spec}})
		if whole {
			node = d
		}
		switch s := spec.(type) {
		case *ast.TypeSpec:
			p.decls[s.Name.Name] = append(p.decls[s.Name.Name], declaration{node: node, tok: d.Tok, imports: imports, name: s.Name.Name})
		case *ast.ValueSpec:
			runs := d.Tok == token.VAR && slices.ContainsFunc(s.Values, func(e ast.Expr) bool { return runsCode(e) })
			rooted := false
			for _, n := range s.Names {
				decl := declaration{node: node, tok: d.Tok, imports: imports, name: n.Name}
				if n.Name == "_" {
					decl.name = positional("_")
					p.roots = append(p.roots, decl)
					rooted = true
					continue
				}
				p.decls[n.Name] = append(p.decls[n.Name], decl)
				if runs && !rooted {
					p.roots = append(p.roots, decl)
					rooted = true
				}
			}
		}
	}
}

// runsCode tells whether evaluating expr runs code: it holds a call or a receive outside the body of a func literal.
// A conversion counts as a call, which at worst makes a part of what runs no code.
func runsCode(expr ast.Node) bool {
	found := false
	ast.Inspect(expr, func(n ast.Node) bool {
		switch n := n.(type) {
		case *ast.FuncLit:
			return false
		case *ast.CallExpr:
			found = true
		case *ast.UnaryExpr:
			if n.Op == token.ARROW {
				found = true
			}
		}
		return !found
	})
	return found
}

// receiverName gives the type name of a receiver.
func receiverName(expr ast.Expr) string {
	switch e := expr.(type) {
	case *ast.StarExpr:
		return receiverName(e.X)
	case *ast.IndexExpr:
		return receiverName(e.X)
	case *ast.IndexListExpr:
		return receiverName(e.X)
	case *ast.Ident:
		return e.Name
	}
	return ""
}

// reach adds the declarations of pkg that root reaches (none for an empty root), and its roots, as parts, and
// queues each generated package that they name and that the package imports with the dot name. It does not follow
// a name of stops from root; the roots, which run at the start of every mode, follow every name.
func (b *identityBuilder) reach(pkg *goPackage, root string, stops []string) error {
	seen := map[string]bool{}
	for _, dir := range pkg.dotted {
		b.enqueue(dir)
	}
	if err := b.follow(pkg, slices.Clone(pkg.roots), seen); err != nil {
		return err
	}
	if root == "" || seen[root] {
		return nil
	}
	seen[root] = true
	for _, s := range stops {
		seen[s] = true
	}
	return b.follow(pkg, slices.Clone(pkg.decls[root]), seen)
}

// follow adds the declarations of queue, and those that they reach and that seen does not hold, as parts.
func (b *identityBuilder) follow(pkg *goPackage, queue []declaration, seen map[string]bool) error {
	for i := 0; i < len(queue); i++ {
		decl := queue[i]
		b.filterParts(decl.node, decl.imports)
		text, err := printNode(decl.node)
		if err != nil {
			return err
		}
		key := "decl " + pkg.dir + " " + decl.name
		for b.parts[key] != nil && !bytes.Equal(b.parts[key], text) {
			key += "'"
		}
		b.parts[key] = text
		for _, name := range namesOf(decl.node, decl.imports, b.enqueue) {
			if seen[name] {
				continue
			}
			seen[name] = true
			queue = append(queue, pkg.decls[name]...)
			for _, m := range pkg.methods[name] {
				queue = append(queue, m)
			}
		}
	}
	return nil
}

// initialize adds what runs at the start of the program in the generated package of the folder dir, which a
// package of declaration parts imports but no declaration names: its func init and var initializers that run code,
// with what they reach. A package whose code or input no declaration shows is added whole instead. It queues the
// packages that the package imports, whose initialization runs too.
func (b *identityBuilder) initialize(dir string) error {
	b.initDone[dir] = true
	pkg, err := b.parse(dir)
	if err != nil {
		return err
	}
	if len(pkg.hidden) > 0 {
		b.enqueue(dir)
		return nil
	}
	b.initQueue = append(b.initQueue, pkg.imports...)
	if err := b.handWrittenImports(pkg.handWritten); err != nil {
		return err
	}
	return b.reach(pkg, "", nil)
}

// enqueue queues the generated package of the folder dir, to add its files whole.
func (b *identityBuilder) enqueue(dir string) {
	if !b.packages[dir] {
		b.packages[dir] = true
		b.queue = append(b.queue, dir)
	}
}

// filterParts leaves out of each service.Parts and service.WorkerParts literal in node the fields that the migration
// job does not read, when their value runs no code and the runtime library is one that the lists were checked
// against. A value that runs code (Collections: api.Entities()) is evaluated by the job, so it stays a part.
func (b *identityBuilder) filterParts(node ast.Node, imports map[string]string) {
	if !b.classified {
		return
	}
	ast.Inspect(node, func(n ast.Node) bool {
		lit, ok := n.(*ast.CompositeLit)
		if !ok {
			return true
		}
		sel, ok := lit.Type.(*ast.SelectorExpr)
		if !ok {
			return true
		}
		x, ok := sel.X.(*ast.Ident)
		if !ok || x.Name != runtimeServiceName(imports) {
			return true
		}
		var drop []string
		switch sel.Sel.Name {
		case "Parts":
			drop = partsNotRead
			if len(b.readsToo) > 0 {
				drop = slices.DeleteFunc(slices.Clone(drop), func(field string) bool { return slices.Contains(b.readsToo, field) })
			}
		case "WorkerParts":
			drop = workerPartsNotRead
		default:
			return true
		}
		lit.Elts = slices.DeleteFunc(lit.Elts, func(e ast.Expr) bool {
			kv, ok := e.(*ast.KeyValueExpr)
			if !ok {
				return false
			}
			key, ok := kv.Key.(*ast.Ident)
			return ok && slices.Contains(drop, key.Name) && !runsCode(kv.Value)
		})
		return true
	})
}

// runtimeServiceName is the name under which a file imports the service package of the runtime library: service,
// as the generated wiring imports it. The imports of a declaration hold generated packages only, so a generated
// package of the name service hides it.
func runtimeServiceName(imports map[string]string) string {
	if _, ok := imports["service"]; ok {
		return ""
	}
	return "service"
}

// namesOf gives the identifiers that node names, and calls generated for the folder of each generated package that
// it names by a selector out of a func signature, and of each generated package whose type a parameter or result
// of a func of node has when node uses that parameter out of a func signature: a method called on it, even on nil,
// runs code of that package, and so may each other use (a copy, an interface, a generic func, fmt). A type of a
// generated package in the parameters or results of a func that does not use the value runs no code of that
// package.
func namesOf(node ast.Node, imports map[string]string, generated func(dir string)) []string {
	params := map[string][]string{}
	ast.Inspect(node, func(n ast.Node) bool {
		if ft, ok := n.(*ast.FuncType); ok {
			for _, list := range []*ast.FieldList{ft.Params, ft.Results} {
				if list == nil {
					continue
				}
				for _, field := range list.List {
					dirs := typePackages(field.Type, imports)
					for _, name := range field.Names {
						params[name.Name] = append(params[name.Name], dirs...)
					}
				}
			}
		}
		return true
	})
	var names []string
	var walk func(n ast.Node, signature bool) bool
	walk = func(n ast.Node, signature bool) bool {
		switch n := n.(type) {
		case *ast.FuncType:
			if !signature {
				ast.Inspect(n, func(m ast.Node) bool { return walk(m, true) })
				return false
			}
		case *ast.SelectorExpr:
			if x, ok := n.X.(*ast.Ident); ok {
				if dir, ok := imports[x.Name]; ok {
					if !signature {
						generated(dir)
					}
					return false
				}
			}
		case *ast.Ident:
			if !signature {
				for _, dir := range params[n.Name] {
					generated(dir)
				}
			}
			names = append(names, n.Name)
		}
		return true
	}
	ast.Inspect(node, func(n ast.Node) bool { return walk(n, false) })
	return names
}

// typePackages gives the folders of the generated packages that a type expression names.
func typePackages(expr ast.Expr, imports map[string]string) []string {
	var dirs []string
	ast.Inspect(expr, func(n ast.Node) bool {
		if sel, ok := n.(*ast.SelectorExpr); ok {
			if x, ok := sel.X.(*ast.Ident); ok {
				if dir, ok := imports[x.Name]; ok {
					dirs = append(dirs, dir)
				}
			}
		}
		return true
	})
	return dirs
}

// printNode prints node in the gofmt form, with no comment.
func printNode(node ast.Node) ([]byte, error) {
	var out bytes.Buffer
	config := printer.Config{Mode: printer.UseSpaces | printer.TabIndent, Tabwidth: 8}
	if err := config.Fprint(&out, token.NewFileSet(), node); err != nil {
		return nil, fmt.Errorf("printing a generated declaration: %w", err)
	}
	return out.Bytes(), nil
}

// whole adds each file of the generated package of the folder dir, and of its folders that hold no Go file (such as
// migrations), as a part, with each CR LF as LF, and queues each generated package that a Go file of it imports. A
// package that embeds files adds every file of its folder tree, sub-folders with Go files and test files included:
// a //go:embed pattern may name any of them.
func (b *identityBuilder) whole(dir string) error {
	pkg, err := b.parse(dir)
	if err != nil {
		return err
	}
	for _, imported := range pkg.imports {
		b.enqueue(imported)
	}
	if err := b.handWrittenImports(pkg.handWritten); err != nil {
		return err
	}
	return b.files(dir, true, pkg.embeds)
}

// files adds the files of dir and of each sub-folder that holds no Go file, or of each sub-folder when all holds.
func (b *identityBuilder) files(dir string, top, all bool) error {
	entries, err := fs.ReadDir(b.project, dir)
	if err != nil {
		return err
	}
	if !top && !all && slices.ContainsFunc(entries, func(e fs.DirEntry) bool { return !e.IsDir() && strings.HasSuffix(e.Name(), ".go") }) {
		return nil
	}
	for _, entry := range entries {
		name := path.Join(dir, entry.Name())
		switch {
		case entry.IsDir():
			if err := b.files(name, false, all); err != nil {
				return err
			}
		case !entry.Type().IsRegular():
			return fmt.Errorf("%s is not a regular file", name)
		case strings.HasSuffix(name, "_test.go") && !all:
		default:
			data, err := fs.ReadFile(b.project, name)
			if err != nil {
				return err
			}
			b.parts["file "+name] = bytes.ReplaceAll(data, []byte("\r\n"), []byte("\n"))
		}
	}
	return nil
}
