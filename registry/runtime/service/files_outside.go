package service

import (
	"context"
	"database/sql"
	"errors"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/910-software-solutions/stego/registry/runtime/command"
	"github.com/910-software-solutions/stego/registry/runtime/files"
	"github.com/910-software-solutions/stego/registry/runtime/files/filesoutbox"
	"github.com/910-software-solutions/stego/registry/runtime/lease"
)

// The settings of the object storage of the files, which only a service that declares files.object_storage reads
// (ST-SUP-RP31-LC04). The address, the region and the credential file are required. With the settings of the former
// store, the service reads and brings over the files of the bucket that it used before.
const (
	// FileStoreURLSetting is the HTTPS address of the bucket, FileStoreRegionSetting its region, and
	// FileStoreCredentialSetting a private file of one line, <access key ID>:<secret access key>.
	FileStoreURLSetting        = "STEGO_FILES_STORE_URL"
	FileStoreRegionSetting     = "STEGO_FILES_STORE_REGION"
	FileStoreCredentialSetting = "STEGO_FILES_STORE_CREDENTIAL_FILE"
	// FileStoreCASetting is a file of the authorities to trust in place of those of the system, or not set.
	FileStoreCASetting = "STEGO_FILES_STORE_CA_FILE"
	// The settings of the former store, each as the one above.
	FormerFileStoreURLSetting        = "STEGO_FILES_FORMER_STORE_URL"
	FormerFileStoreRegionSetting     = "STEGO_FILES_FORMER_STORE_REGION"
	FormerFileStoreCredentialSetting = "STEGO_FILES_FORMER_STORE_CREDENTIAL_FILE"
	FormerFileStoreCASetting         = "STEGO_FILES_FORMER_STORE_CA_FILE"
	// FileStoreTakeOverSetting is the mark that the bucket holds now, which an operator names to take the bucket over
	// for this installation (ST-SUP-RP31-LC05).
	FileStoreTakeOverSetting = "STEGO_FILES_STORE_TAKE_OVER"
	// FilesHomeSetting is where the files go: object-storage when it is not set, database to bring them back, or stay
	// for no move.
	FilesHomeSetting = "STEGO_FILES_HOME"
	// FilesMoveAboveSetting is the size in bytes above which a file leaves the database, files.MoveAbove when it is not
	// set, and FilesWaitingBytesSetting the most bytes that wait there for the move, files.WaitingBytes when it is not
	// set: above it a new upload gets 503.
	FilesMoveAboveSetting    = "STEGO_FILES_MOVE_ABOVE_BYTES"
	FilesWaitingBytesSetting = "STEGO_FILES_WAITING_BYTES"
	// FileScanClamAVSetting is the address of the clamd that runs in the pod of the controller mode, 127.0.0.1:3310 when
	// it is not set: a loopback address with a port, or unix:<path>. Only a service with a scan by clamav reads it.
	FileScanClamAVSetting = "STEGO_FILES_CLAMAV_ADDRESS"
)

// DefaultClamAVAddress is the address of clamd beside the service.
const DefaultClamAVAddress = "127.0.0.1:3310"

// The values of FilesHomeSetting.
const (
	filesHomeOutside  = "object-storage"
	filesHomeDatabase = files.InDatabase
	filesHomeStay     = "stay"
)

// FileMoveJobName and FileChecksJobName are the names of the jobs that move the files and that scan them, in the
// controller mode.
const (
	FileMoveJobName   = "file-move"
	FileChecksJobName = command.FileChecksName
)

// storeCheckTime bounds the check of the settings of a bucket at the start.
const storeCheckTime = 10 * time.Second

// FileStoreSettings are the settings of the object storage of a running service, which ReadFileStoreSettings reads.
type FileStoreSettings struct {
	stores   []files.Outside
	home     string
	above    int64
	waiting  int64
	takeOver string
}

// ReadFileStoreSettings reads the settings of the object storage. The generated code of a service that declares it
// calls it for each process that runs the api, the worker or the controller mode, with objectstore.Open, so that no
// other service holds that client. It sends no request.
func ReadFileStoreSettings(open func(files.OutsideConfig) (files.Outside, error)) (*FileStoreSettings, error) {
	s := &FileStoreSettings{above: files.MoveAbove, takeOver: os.Getenv(FileStoreTakeOverSetting)}
	add := func(store files.Outside, err error) error {
		if err != nil {
			s.close()
			return err
		}
		s.stores = append(s.stores, store)
		return nil
	}
	if err := add(readFileStore(open, FileStoreURLSetting, FileStoreRegionSetting, FileStoreCredentialSetting, FileStoreCASetting)); err != nil {
		return nil, err
	}
	if os.Getenv(FormerFileStoreURLSetting) != "" {
		if err := add(readFileStore(open, FormerFileStoreURLSetting, FormerFileStoreRegionSetting, FormerFileStoreCredentialSetting, FormerFileStoreCASetting)); err != nil {
			return nil, err
		}
	}
	fault := func(name, problem string) (*FileStoreSettings, error) {
		s.close()
		return nil, settingError(name, problem)
	}
	if len(s.stores) == 2 && s.stores[0].Name() == s.stores[1].Name() {
		return fault(FormerFileStoreURLSetting, "is the address of the store that the service uses now")
	}
	switch s.home = os.Getenv(FilesHomeSetting); s.home {
	case "":
		s.home = filesHomeOutside
	case filesHomeOutside, filesHomeDatabase, filesHomeStay:
	default:
		return fault(FilesHomeSetting, "is not "+filesHomeOutside+", "+filesHomeDatabase+" or "+filesHomeStay)
	}
	if text := os.Getenv(FilesMoveAboveSetting); text != "" {
		n, err := strconv.ParseInt(text, 10, 64)
		if err != nil || n < 0 {
			return fault(FilesMoveAboveSetting, "is not a whole number of zero or more")
		}
		s.above = n
	}
	var err error
	if s.waiting, err = number(FilesWaitingBytesSetting); err != nil {
		s.close()
		return nil, err
	}
	return s, nil
}

// readFileStore opens the store of four settings, and names the first one that is missing or wrong.
func readFileStore(open func(files.OutsideConfig) (files.Outside, error), url, region, credential, ca string) (files.Outside, error) {
	c := files.OutsideConfig{URL: os.Getenv(url), Region: os.Getenv(region), CredentialFile: os.Getenv(credential), CAFile: os.Getenv(ca)}
	for _, s := range [][2]string{{url, c.URL}, {region, c.Region}, {credential, c.CredentialFile}} {
		if s[1] == "" {
			return nil, settingError(s[0], "must be set: the service keeps its files in object storage")
		}
	}
	store, err := open(c)
	if err != nil {
		return nil, settingError(url, "does not give a store: "+strings.TrimPrefix(err.Error(), "objectstore: "))
	}
	return store, nil
}

func (s *FileStoreSettings) close() {
	if s != nil {
		for _, store := range s.stores {
			store.Close()
		}
	}
}

// to is the store that takes the files of an upload, or empty when they do not go outside.
func (s *FileStoreSettings) to() string {
	if s.home == filesHomeOutside {
		return s.stores[0].Name()
	}
	return ""
}

// ReadFileScanners reads the settings of the scan provider clamav, which the generated code of a service with such a
// scan calls with clamav.Open.
func ReadFileScanners(open func(address string, most int64) (files.Scanner, error)) ([]files.Scanner, error) {
	address := os.Getenv(FileScanClamAVSetting)
	if address == "" {
		address = DefaultClamAVAddress
	}
	scanner, err := open(address, files.ScanBytes)
	if err != nil {
		return nil, settingError(FileScanClamAVSetting, "does not name a clamd of the pod: "+strings.TrimPrefix(err.Error(), "clamav: "))
	}
	return []files.Scanner{scanner}, nil
}

// openFileStore gives the file store of the service with its object storage, and refuses a bucket that keeps deleted
// bytes with no end (ST-SUP-RP31-LC03). A bucket that does not answer refuses no start: the files in the database are
// served, and the job that moves files checks it again.
func (svc *Service) openFileStore(ctx context.Context, store *files.Store, s *FileStoreSettings) (*files.Store, error) {
	if s == nil || len(s.stores) == 0 {
		return nil, errors.New("service: the service declares object storage, and its settings do not hold that of the files")
	}
	svc.fileStores = s
	for _, o := range s.stores {
		checked, cancel := context.WithTimeout(ctx, storeCheckTime)
		_, err := o.Check(checked)
		cancel()
		var unsafe *files.UnsafeError
		if errors.As(err, &unsafe) {
			return nil, settingError(FileStoreURLSetting, "names a bucket that must not hold files: "+strings.TrimPrefix(unsafe.Error(), "files: "))
		}
	}
	return store.WithOutside(s.stores...)
}

// fileMoveJob is the job that moves the files between the database and the object storage, and holds the mark of the
// bucket, or nil for a service with no object storage.
func (svc *Service) fileMoveJob() (*lease.Job, error) {
	if svc.parts.Files == nil || !svc.parts.Files.ObjectStorage {
		return nil, nil
	}
	schema := svc.parts.Workers.TenantSchema
	if schema == "" {
		return nil, errors.New("service: the move of the files needs the schema of the tenant list")
	}
	s := svc.fileStores
	to := s.to()
	if s.home == filesHomeDatabase {
		to = files.InDatabase
	}
	mover, err := files.NewMover(files.MoveConfig{DB: svc.pool, Schema: schema, Store: svc.files, To: to, Above: s.above, TakeOver: s.takeOver,
		Leave: func(ctx context.Context, tx *sql.Tx, objects []files.Object) error {
			return filesoutbox.Leave(ctx, svc.queue, tx, objects)
		}, Oldest: filesoutbox.Oldest, Guard: svc.fileGuard()})
	if err != nil {
		return nil, err
	}
	return &lease.Job{Name: FileMoveJobName, Interval: files.MoveEvery, Run: mover.Run, Degraded: mover.Degraded}, nil
}

// fileChecksJob is the job that scans the files, or nil for a service with no scan (ST-SUP-RP31-LC06).
func (svc *Service) fileChecksJob() (*lease.Job, error) {
	if svc.parts.Files == nil || len(svc.parts.Files.Scans) == 0 {
		return nil, nil
	}
	checks, err := command.NewFileChecks(svc.collections, command.FileChecksConfig{Schema: svc.parts.Workers.TenantSchema, Scanners: svc.scanners,
		Fields: svc.parts.Files.Scans, ChangeEvents: svc.parts.Files.ChangeEvents})
	if err != nil {
		return nil, err
	}
	return &lease.Job{Name: FileChecksJobName, Interval: command.FileChecksEvery, Degraded: checks.Degraded, Run: func(ctx context.Context, _ *lease.Held) error {
		return checks.Run(ctx)
	}}, nil
}
