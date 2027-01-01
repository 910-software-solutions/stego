package service

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/910-software-solutions/stego/registry/runtime/command"
	"github.com/910-software-solutions/stego/registry/runtime/files"
	"github.com/910-software-solutions/stego/registry/runtime/files/filesoutbox"
	"github.com/910-software-solutions/stego/registry/runtime/lease"
	"github.com/910-software-solutions/stego/registry/runtime/manifest"
)

// The settings of the files of a service, which are optional: only a service with a file field reads them
// (ST-SUP-RC20-OC65).
const (
	// FileTenantBytesSetting is the most bytes of the files of one tenant, in place of the declared number.
	FileTenantBytesSetting = "STEGO_FILES_TENANT_BYTES"
	// FileTransfersSetting is the most transfers of a pod at one time, and FileTransfersEachSetting those of one
	// principal.
	FileTransfersSetting     = "STEGO_FILES_TRANSFERS"
	FileTransfersEachSetting = "STEGO_FILES_TRANSFERS_PER_PRINCIPAL"
	// FileLargeTransfersSetting and FileLargeTransfersEachSetting are the same for the files of more than 100 MiB, in a
	// service that takes them.
	FileLargeTransfersSetting     = "STEGO_FILES_LARGE_TRANSFERS"
	FileLargeTransfersEachSetting = "STEGO_FILES_LARGE_TRANSFERS_PER_PRINCIPAL"
	// FileRowGoneSetting is how long a file stays whose row is gone while no delete named it, such as 24h, which holds when
	// it is not set: from 0s to 720h (ST-SUP-RP31-LC02).
	FileRowGoneSetting = "STEGO_FILES_ROW_GONE_WAIT"
	// FileRemoveShareSetting is the largest share of the files, in percent, that one run of a cleaning may remove because it
	// finds no row or no record of them: 1 to 100, or 10 when it is not set.
	FileRemoveShareSetting = "STEGO_FILES_REMOVE_SHARE"
)

// FileCleanJobName is the name of the job that removes the uploads that did not end and the files whose row is gone, and FileCleanInterval its
// interval in the controller mode (ST-SUP-RP31-LC02).
const (
	FileCleanJobName  = "file-clean"
	FileCleanInterval = 10 * time.Minute
)

// StepFileTables is the step of the migration job that makes the tables of the files. A service with no file field
// has no such step.
const StepFileTables = "file_tables"

// FileParts are the parts of a service with a file field (ST-DECL-EN18).
type FileParts struct {
	// TenantBytes is the declared most bytes of the files of one tenant, or zero for files.DefaultTenantBytes.
	TenantBytes int64
	// Entities are the entities with a file field, with their tables. The cleaning removes the files whose row is not in
	// its table any more. The worker role gets the tables of the files only when a consuming worker uses one of these.
	Entities []files.Entity
	// ObjectStorage is true for a service that declares files.object_storage: its files go to a bucket after their upload
	// (ST-SUP-RP31-LC04). Scans are the fields that declare a scan (ST-SUP-RP31-LC06), and ChangeEvents the names of the
	// change events of their entities.
	ObjectStorage bool
	Scans         []command.CheckedField
	ChangeEvents  []command.ChangeEvents
}

// FileSettings are the settings of the files of a running service, which ReadFileSettings reads.
type FileSettings struct {
	// TenantBytes is the most bytes of the files of one tenant that the deployment sets, or zero for the declared one.
	TenantBytes int64
	// Transfers holds the places for the transfers of the pod.
	Transfers *files.Transfers
	// RowGone is how long a file stays whose row is gone.
	RowGone time.Duration
	// RemoveShare is the largest share of the files, in percent, that one run of a cleaning removes, or zero for
	// files.RemoveShare.
	RemoveShare int
	// Outside are the settings of the object storage, which ReadFileStoreSettings reads for a service that declares it,
	// and Scanners the providers of ReadFileScanners for a service with a scan.
	Outside  *FileStoreSettings
	Scanners []files.Scanner
}

// ReadFileSettings reads the settings of the files. The generated code of a service with a file field calls it for each
// process that runs the api, the worker or the controller mode. It refuses a setting that is no whole number above
// zero, and transfers that the memory limit of the process cannot hold, with a *SettingError. oneTenant tells that the
// tenancy kind of the service is single, so that its one tenant has all places.
func ReadFileSettings(oneTenant bool) (*FileSettings, error) {
	bytes, err := number(FileTenantBytesSetting)
	if err != nil {
		return nil, err
	}
	all, err := number(FileTransfersSetting)
	if err != nil {
		return nil, err
	}
	each, err := number(FileTransfersEachSetting)
	if err != nil {
		return nil, err
	}
	if all > files.MaxTransfers {
		return nil, settingError(FileTransfersSetting, fmt.Sprintf("is more than %d", files.MaxTransfers))
	}
	if each > files.MaxTransfers {
		return nil, settingError(FileTransfersEachSetting, fmt.Sprintf("is more than %d", files.MaxTransfers))
	}
	transfers, err := files.NewTransfers(int(all), int(each), oneTenant)
	if err != nil {
		return nil, settingError(FileTransfersSetting, "does not fit: "+strings.TrimPrefix(err.Error(), "files: "))
	}
	gone := files.RowGoneFor
	if text := os.Getenv(FileRowGoneSetting); text != "" {
		if gone, err = time.ParseDuration(text); err != nil || gone < 0 || gone > files.MaxRowGoneFor {
			return nil, settingError(FileRowGoneSetting, "is not a time from 0s to 720h, such as 24h")
		}
	}
	share, err := number(FileRemoveShareSetting)
	if err != nil {
		return nil, err
	}
	if share > 100 {
		return nil, settingError(FileRemoveShareSetting, "is more than 100")
	}
	return &FileSettings{TenantBytes: bytes, Transfers: transfers, RowGone: gone, RemoveShare: int(share)}, nil
}

// ReadLargeFileSettings adds the places for the files of more than 100 MiB to s. The generated code of a service with a
// file field that takes them calls it after ReadFileSettings (ST-SUP-RC20-OC65).
func ReadLargeFileSettings(s *FileSettings) error {
	all, err := number(FileLargeTransfersSetting)
	if err != nil {
		return err
	}
	each, err := number(FileLargeTransfersEachSetting)
	if err != nil {
		return err
	}
	if all > files.MaxTransfers {
		return settingError(FileLargeTransfersSetting, fmt.Sprintf("is more than %d", files.MaxTransfers))
	}
	if each > files.MaxTransfers {
		return settingError(FileLargeTransfersEachSetting, fmt.Sprintf("is more than %d", files.MaxTransfers))
	}
	if err := s.Transfers.AddLarge(int(all), int(each)); err != nil {
		return settingError(FileLargeTransfersSetting, "does not fit: "+strings.TrimPrefix(err.Error(), "files: "))
	}
	return nil
}

// number reads an optional setting that is a whole number above zero, and gives zero for one that is not set.
func number(name string) (int64, error) {
	value := os.Getenv(name)
	if value == "" {
		return 0, nil
	}
	n, err := strconv.ParseInt(value, 10, 64)
	if err != nil || n < 1 {
		return 0, settingError(name, "is not a whole number above zero")
	}
	return n, nil
}

// fileRoles are the roles that read and write files: the runtime role, and the worker role when a consuming worker
// uses an entity with a file field, or when the rows of a tree have one, which the removal of the rows below a deleted
// row deletes (ST-SUP-RP10-LC67).
func fileRoles(p *Parts, runtimeRole, workerRole string) []string {
	roles := []string{runtimeRole}
	for _, e := range p.Files.Entities {
		if slices.Contains(p.Workers.TreeTables, e.Table) || slices.Contains(p.Workers.ChildTables, e.Table) {
			return append(roles, workerRole)
		}
	}
	if p.Workers.Consumers == nil {
		return roles
	}
	for _, e := range p.Files.Entities {
		if _, reads := p.Workers.ConsumerReadTables[e.Table]; reads || slices.Contains(p.Workers.ConsumerTables, e.Table) {
			return append(roles, workerRole)
		}
	}
	return roles
}

// fileText is the migration text of the tables of the files, or empty for a service with no file field. A worker role
// whose worker uses no file any more loses the rights that an earlier release gave it.
func fileText(p *Parts, runtimeRole, workerRole string) (string, error) {
	if p.Files == nil {
		return "", nil
	}
	roles := fileRoles(p, runtimeRole, workerRole)
	text, err := files.Migration(roles...)
	if err != nil {
		return "", err
	}
	if !slices.Contains(roles, workerRole) {
		role := quote(workerRole)
		text += "REVOKE ALL ON ALL TABLES IN SCHEMA " + files.Schema + " FROM " + role + ";\nREVOKE ALL ON SCHEMA " + files.Schema + " FROM " + role + ";\n"
	}
	text += files.PlainMigration(p.Files.ObjectStorage, len(p.Files.Scans) > 0)
	if len(p.Files.Scans) > 0 {
		text += files.ScanMigration()
	}
	if p.Files.ObjectStorage {
		// The outbox worker removes the objects of deleted files as the worker role (ST-SUP-RP31-LC03).
		outside, err := files.OutsideMigration(runtimeRole, workerRole)
		if err != nil {
			return "", err
		}
		text += outside
	}
	return text, nil
}

// fileManifest is the schema manifest of the tables of the files, or an empty one for a service with no file field.
func fileManifest(p *Parts, runtimeRole string) (manifest.Manifest, error) {
	if p.Files == nil {
		return manifest.Manifest{}, nil
	}
	m, err := files.Manifest(fileRoles(p, runtimeRole, p.WorkerRole)...)
	if err != nil {
		return m, err
	}
	return files.ExtendManifest(m, p.Files.ObjectStorage, len(p.Files.Scans) > 0, runtimeRole, p.WorkerRole)
}

// fileKeyColumn is the column of the sealed file keys for the re-seal job (ST-SUP-RP10-LC46): a new first key of the
// ring seals the key of each file again, and no byte of a file.
func fileKeyColumn() command.ResealColumn {
	const older = "tenant_id = $1 AND substring(file_key from 1 for 5) <> $2"
	return command.ResealColumn{Entity: "file", Table: files.Table, Column: files.KeyColumn, FirstNull: true,
		Select: "SELECT id::text, file_key FROM " + files.Table + " WHERE " + older + " AND ($4::uuid IS NULL OR id > $4::uuid) ORDER BY " + files.Table + ".id LIMIT $3 FOR UPDATE SKIP LOCKED",
		Update: "UPDATE " + files.Table + " SET file_key = $3 WHERE tenant_id = $1 AND id = $2::uuid AND file_key = $4",
		Left:   "SELECT count(*) FROM " + files.Table + " WHERE " + older}
}

// fileCleanJob is the job that removes the uploads that did not end, and the files whose row is gone, for each tenant of the tenant list.
func (svc *Service) fileCleanJob() (*lease.Job, error) {
	if svc.parts.Files == nil {
		return nil, nil
	}
	schema := svc.parts.Workers.TenantSchema
	if schema == "" {
		return nil, errors.New("service: the cleaning of the files needs the schema of the tenant list")
	}
	// The objects of a file whose row is gone go with its record, through the outbox (ST-SUP-RP31-LC03).
	cleaning := files.Cleaning{RowGone: svc.fileRowGone, Guard: svc.fileGuard()}
	if svc.parts.Files.ObjectStorage {
		cleaning.Leave = func(ctx context.Context, tx *sql.Tx, objects []files.Object) error {
			return filesoutbox.Leave(ctx, svc.queue, tx, objects)
		}
	}
	// A cleaning that its guard stopped is no failed run: the health tells its reason until a run ends with none.
	var reason atomic.Pointer[string]
	return &lease.Job{Name: FileCleanJobName, Interval: FileCleanInterval, Run: func(ctx context.Context, _ *lease.Held) error {
		c := cleaning
		reasons := []string{}
		c.Stopped = func(err *files.StoppedError) { reasons = append(reasons, err.Reason) }
		_, err := files.Clean(ctx, svc.pool, schema, c, svc.parts.Files.Entities...)
		text := strings.Join(reasons, "; ")
		reason.Store(&text)
		return err
	}, Degraded: func() string {
		if text := reason.Load(); text != nil && *text != "" {
			return "the removal of files whose row is gone stopped: " + *text
		}
		return ""
	}}, nil
}

// fileGuard stops a cleaning of the files while the tables that it reads are not as the schema of this release states, and
// when it would remove too many (ST-SUP-RP31-LC02).
func (svc *Service) fileGuard() files.Guard {
	return files.Guard{Share: svc.fileRemoveShare, Check: func(ctx context.Context) error {
		var role string
		if err := svc.pool.QueryRowContext(ctx, "SELECT current_user").Scan(&role); err != nil {
			return fmt.Errorf("service: read the runtime role: %w", err)
		}
		want, err := joinedManifest(svc.parts, role)
		if err != nil {
			return err
		}
		return manifest.Check(ctx, svc.pool, fileTablesOf(want, svc.parts.Files.Entities))
	}}
}

// fileTablesOf is the part of the manifest m that the cleanings of the files read: the tables of the files and those of the
// entities with a file.
func fileTablesOf(m manifest.Manifest, entities []files.Entity) manifest.Manifest {
	return manifest.Manifest{Owner: m.Owner, Tables: slices.DeleteFunc(slices.Clone(m.Tables), func(t manifest.Table) bool {
		return t.Schema != files.Schema && !(t.Schema == "public" && slices.ContainsFunc(entities, func(e files.Entity) bool { return e.Table == t.Name }))
	})}
}
