package files

import (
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

// File is what the row of an entity holds of its file: which file it is, its state, its size, its media type and the
// SHA-256 of its bytes in hexadecimal. It holds no byte of the file. The column of the field holds it as JSON. A nil
// *File is a row with no file.
type File struct {
	ID        string `json:"id"`
	State     string `json:"state"`
	Bytes     int64  `json:"bytes"`
	MediaType string `json:"media_type"`
	SHA256    string `json:"sha256"`

	// content is the sealed content of a new file, which Prepare made and which no transaction stored yet.
	content *content
}

// View is what the API gives of a file: File with no ID, because the ID is of no use to a client.
type View struct {
	State     string `json:"state"`
	Bytes     int64  `json:"bytes,omitempty"`
	MediaType string `json:"media_type,omitempty"`
	SHA256    string `json:"sha256,omitempty"`
}

// View gives what the API gives of the file, and the state Empty for a row with no file.
func (f *File) View() View {
	if f == nil {
		return View{State: Empty}
	}
	return View{State: f.State, Bytes: f.Bytes, MediaType: f.MediaType, SHA256: f.SHA256}
}

// IsNew tells whether the file is a new one that its row does not hold yet.
func (f *File) IsNew() bool { return f != nil && f.content != nil }

// Value gives the JSON that the column holds, or NULL for a row with no file.
func (f *File) Value() (driver.Value, error) {
	if f == nil {
		return nil, nil
	}
	text, err := json.Marshal(f)
	return string(text), err
}

// Scan reads the JSON of the column. A *File in a row is read through **File, so NULL gives nil.
func (f *File) Scan(value any) error {
	var text []byte
	switch v := value.(type) {
	case []byte:
		text = v
	case string:
		text = []byte(v)
	default:
		return fmt.Errorf("files: a file column holds a %T", value)
	}
	*f = File{}
	if err := json.Unmarshal(text, f); err != nil || f.ID == "" || f.State == "" {
		return errors.New("files: a file column does not hold a file")
	}
	return nil
}
