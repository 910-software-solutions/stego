package files

import (
	"database/sql"
	"database/sql/driver"
	"encoding/json"
	"errors"
	"fmt"
)

// The states of a file that the API of a service names. A row with no file is Empty. Only a Ready file can be read. A
// service with a scan also gives Checking and Refused; a client treats each state other than Ready as not readable.
const (
	Empty    = "empty"
	Checking = "checking"
	Ready    = "ready"
	Refused  = "refused"
)

// States gives each state that the API of a service names, so its description holds each of them from the start.
func States() []string { return []string{Empty, Checking, Ready, Refused} }

// The marks of the scan of a file, for a field that declares a scan (ST-SUP-RP31-LC06). ScanPassed is of a file that the
// provider checked as a whole and found clean, and ScanTooLarge of a large video that no provider checked. ScanNone is of
// each other one: a row with no file, a file that waits or that the check refused, and one from before the scan.
const (
	ScanNone     = "none"
	ScanPassed   = "passed"
	ScanTooLarge = "too_large"
)

// ScanMarks gives each mark of the scan of a file.
func ScanMarks() []string { return []string{ScanNone, ScanPassed, ScanTooLarge} }

// File is what the row of an entity holds of its file: which file it is, its state, its size, its media type and the
// SHA-256 of its bytes in hexadecimal. It holds no byte of the file, and only this package makes and changes one. The
// zero File is a row with no file. The column of the field holds it as JSON, or NULL (Column, Into). Its JSON form in a
// response is a View, which names no ID, because the ID is of no use to a client.
type File struct {
	id        string
	state     string
	bytes     int64
	mediaType string
	sha256    string
	// scan is the mark of the scan, or empty for ScanNone. scans tells that the field declares a scan, so that the API, the
	// audit and the event show the mark.
	scan  string
	scans bool

	// content is what a new file still has to store: a file of Prepare, or an upload that ended.
	content *content
}

// View is what the API gives of a file: File with no ID.
type View struct {
	State     string `json:"state"`
	Bytes     *int64 `json:"bytes,omitempty"`
	MediaType string `json:"media_type,omitempty"`
	SHA256    string `json:"sha256,omitempty"`
	// Scan is the mark of the scan, always there for a field that declares one, and empty for each other field.
	Scan string `json:"scan,omitempty"`
}

// stored is the JSON form of the column.
type stored struct {
	ID        string `json:"id"`
	State     string `json:"state"`
	Bytes     int64  `json:"bytes"`
	MediaType string `json:"media_type"`
	SHA256    string `json:"sha256"`
	Scan      string `json:"scan,omitempty"`
}

// ID gives the ID of the file in the store, State its state, Bytes its size, MediaType its media type and SHA256 the
// SHA-256 of its bytes in hexadecimal.
func (f File) ID() string { return f.id }

func (f File) State() string {
	if f.state == "" {
		return Empty
	}
	return f.state
}
func (f File) Bytes() int64      { return f.bytes }
func (f File) MediaType() string { return f.mediaType }
func (f File) SHA256() string    { return f.sha256 }

// Scan gives the mark of the scan of the file, for a field that declares one, and empty text for each other field.
func (f File) Scan() string {
	if f.scans && f.scan == "" {
		return ScanNone
	}
	return f.scan
}

// IsZero tells whether the row has no file.
func (f File) IsZero() bool { return f.id == "" }

// View gives what the API gives of the file, and the state Empty for a row with no file.
func (f File) View() View {
	if f.state == "" {
		return View{State: Empty, Scan: f.Scan()}
	}
	return View{State: f.state, Bytes: &f.bytes, MediaType: f.mediaType, SHA256: f.sha256, Scan: f.Scan()}
}

// Audited gives the file for the audit state of its row: its state and, for a row with a file, its size, its media type,
// its hash and the mark of its scan, and never its ID or a byte of it. The audit record redacts it when the field is
// personal.
func (f File) Audited() map[string]any {
	if f.state == "" {
		return map[string]any{"state": Empty}
	}
	out := map[string]any{"state": f.state, "bytes": f.bytes, "media_type": f.mediaType, "sha256": f.sha256}
	if mark := f.Scan(); mark != "" {
		out["scan"] = mark
	}
	return out
}

// IsNew tells whether the file is a new one that no row holds yet.
func (f File) IsNew() bool { return f.content != nil }

// ToCheck gives the new file in the state Checking, for a field whose files a provider checks before anyone reads them.
// Put stores it in this state, and no reader opens it. A large video, which the provider does not take, stays ready with
// the mark ScanTooLarge (ST-SUP-RP31-LC06).
func (f File) ToCheck() File {
	switch {
	case !f.IsNew():
	case f.content.formed:
		f.scan = ScanTooLarge
	default:
		f.state = Checking
	}
	return f
}

// Same tells whether both files hold the same bytes: a repeated upload of them changes nothing (ST-SUP-RC20-OC63).
func (f File) Same(o File) bool { return f.sha256 != "" && f.sha256 == o.sha256 && f.bytes == o.bytes }

// MarshalJSON gives the View of the file.
func (f File) MarshalJSON() ([]byte, error) { return json.Marshal(f.View()) }

// UnmarshalJSON reads a View: a file with no ID, such as in the request of a slot, which no row can take.
func (f *File) UnmarshalJSON(text []byte) error {
	var v View
	if err := json.Unmarshal(text, &v); err != nil {
		return err
	}
	*f = File{scan: v.Scan, scans: v.Scan != ""}
	if v.State != Empty {
		f.state, f.mediaType, f.sha256 = v.State, v.MediaType, v.SHA256
		if v.Bytes != nil {
			f.bytes = *v.Bytes
		}
	}
	return nil
}

// column is the value of a file column in a statement, and into its scan target.
type (
	column File
	into   struct {
		file  *File
		scans bool
	}
)

// Column gives the statement value of the column of the file f: its JSON, or NULL for a row with no file.
func Column(f File) driver.Valuer { return column(f) }

// Into gives the scan target of the column of a file, which it reads into f.
func Into(f *File) sql.Scanner { return into{file: f} }

// IntoScanned is Into for a field that declares a scan: the file then shows the mark of its scan (File.Scan).
func IntoScanned(f *File) sql.Scanner { return into{file: f, scans: true} }

func (c column) Value() (driver.Value, error) {
	if c.id == "" {
		return nil, nil
	}
	text, err := json.Marshal(stored{ID: c.id, State: c.state, Bytes: c.bytes, MediaType: c.mediaType, SHA256: c.sha256, Scan: c.scan})
	return string(text), err
}

func (i into) Scan(value any) error {
	var text []byte
	switch v := value.(type) {
	case nil:
		*i.file = File{scans: i.scans}
		return nil
	case []byte:
		text = v
	case string:
		text = []byte(v)
	default:
		return fmt.Errorf("files: a file column holds a %T", value)
	}
	var s stored
	if err := json.Unmarshal(text, &s); err != nil || s.ID == "" || s.State == "" {
		return errors.New("files: a file column does not hold a file")
	}
	*i.file = File{id: s.ID, state: s.State, bytes: s.Bytes, mediaType: s.MediaType, sha256: s.SHA256, scan: s.Scan, scans: i.scans}
	return nil
}

// SizeSQL and TypeSQL give the SQL expressions of the size and the media type of the file column of a row, each NULL
// for a row with no file. An index over the tenant, the expression and the key gives a list in this order. column is a
// name that needs no check, such as of the generated code.
func SizeSQL(column string) string { return "((" + column + "->>'bytes')::bigint)" }
func TypeSQL(column string) string { return "(" + column + "->>'media_type')" }
