package types

import (
	"fmt"
	"math"
	"slices"
	"strconv"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

// The bounds of the files of a service (ST-DECL-INV116, ST-SUP-RC20-OC65, ST-SUP-RC20-OC66), which the file runtime and
// the command runtime hold too. MaxFileBytes is the most of the file store in the database of the service, and
// MaxOutsideFileBytes the most of one that keeps its files in object storage.
const (
	MaxFileBytes        = 25 << 20
	MaxOutsideFileBytes = 5 << 30
	// LargeFileBytes is the size above which a file goes straight to object storage, and ScanFileBytes the most that a
	// scan provider checks as a whole (ST-SUP-RP31-LC06, ST-SUP-RP31-LC07).
	LargeFileBytes          = 100 << 20
	ScanFileBytes           = 2000 << 20
	DefaultFileBytes        = 10 << 20
	DefaultTenantBytes      = 1 << 30
	MaxCommandFiles         = 1000
	MaxCommandFileBytes     = 16 << 20
	DefaultCommandFiles     = 100
	DefaultCommandFileBytes = 4 << 20
	// MediaTypeAny is the one word that stands for each type of file.
	MediaTypeAny = "any"
	// MaxMediaTypes is the most media types of one field.
	MaxMediaTypes = 20
	// VersionsKeep is the one value of versions of a file field.
	VersionsKeep = "keep"
	// FormatFileName is the format of a string field that holds the name of a file.
	FormatFileName = "file_name"
	// ScanClamAV is the scan provider of ClamAV, which runs in the pod of the controller mode. MaxKeepRefused is the
	// longest time that a refused file keeps its bytes (ST-SUP-RP31-LC06).
	ScanClamAV     = "clamav"
	MaxKeepRefused = 30 * 24 * time.Hour
)

// ScanProviders are the providers that a file field may name in its scan.
var ScanProviders = []string{ScanClamAV}

// FileScan is the scan of a file field.
type FileScan struct {
	Provider string `yaml:"provider"`
	// KeepRefused is how long the bytes of a refused file stay, such as 72h: 24 hours when it is omitted.
	KeepRefused string `yaml:"keep_refused,omitempty" json:"KeepRefused,omitempty"`
	// TooLarge says what becomes of a file that is larger than the provider checks: TooLargeRefuse, which holds when it
	// is omitted, or TooLargeVideo.
	TooLarge string `yaml:"too_large,omitempty" json:"TooLarge,omitempty"`
}

// The values of too_large: such a file is refused, or a video is taken with the mark too_large, which says that nobody
// scanned it.
const (
	TooLargeRefuse = "refuse"
	TooLargeVideo  = "accept_video_not_scanned"
)

// LargeVideo tells whether the field takes a video that is larger than its scan provider checks.
func (f Field) LargeVideo() bool { return f.Scan != nil && f.Scan.TooLarge == TooLargeVideo }

// LargeFiles tells whether a file field of entities takes a file that goes straight to object storage.
func LargeFiles(entities []Entity) bool {
	return slices.ContainsFunc(entities, func(e Entity) bool {
		return slices.ContainsFunc(e.FileFields(), func(f Field) bool { return f.FileBytes() > LargeFileBytes })
	})
}

// LargeTypes gives the media types of the field that are videos, or each video type for the word any: only these may be
// larger than the scan provider checks.
func (f Field) LargeTypes() []string {
	var out []string
	for _, name := range FileMediaTypes {
		if strings.HasPrefix(name, "video/") && (f.MediaTypes.Any() || slices.Contains(f.MediaTypes, name)) {
			out = append(out, name)
		}
	}
	return out
}

// Keep gives how long the bytes of a refused file stay, and zero for the time of the runtime.
func (s *FileScan) Keep() (time.Duration, error) {
	if s.KeepRefused == "" {
		return 0, nil
	}
	return time.ParseDuration(s.KeepRefused)
}

// FileMediaTypes are the media types that a file field may name: those that the file runtime checks by the first bytes
// of a file. The order is the one of the file runtime.
var FileMediaTypes = []string{"image/jpeg", "image/png", "image/webp", "image/heic", "video/mp4", "video/quicktime", "application/pdf", "audio/flac", "audio/wav"}

// ByteSize is a number of bytes as the declaration writes it: a whole number, or one with the unit KiB, MiB, GiB or
// TiB, such as 5MiB. It keeps the text, so that checking can name a value that is no size.
type ByteSize struct {
	Text string `json:"Text"`
	// Bytes is the number when Whole is true.
	Bytes int64 `json:"Bytes"`
	Whole bool  `json:"Whole"`
}

// UnmarshalYAML reads one scalar.
func (b *ByteSize) UnmarshalYAML(node *yaml.Node) error {
	if node.Kind != yaml.ScalarNode {
		return fmt.Errorf("line %d: a size must be one number of bytes, such as 5MiB", node.Line)
	}
	*b = SizeOf(node.Value)
	return nil
}

// MarshalYAML writes the text that was read.
func (b ByteSize) MarshalYAML() (any, error) {
	return &yaml.Node{Kind: yaml.ScalarNode, Value: b.Text}, nil
}

// SizeOf reads the text of a size.
func SizeOf(text string) ByteSize {
	b := ByteSize{Text: text}
	number, factor := text, int64(1)
	for i, unit := range []string{"KiB", "MiB", "GiB", "TiB"} {
		if rest, ok := strings.CutSuffix(text, unit); ok {
			number, factor = strings.TrimSpace(rest), int64(1)<<(10*(i+1))
		}
	}
	if n, err := strconv.ParseInt(number, 10, 64); err == nil && n >= 0 && n <= math.MaxInt64/factor && !strings.HasPrefix(number, "+") {
		b.Bytes, b.Whole = n*factor, true
	}
	return b
}

// MediaTypes are the media types of a file field: a list, or the one word any.
type MediaTypes []string

// UnmarshalYAML reads one word or a list.
func (m *MediaTypes) UnmarshalYAML(node *yaml.Node) error {
	switch node.Kind {
	case yaml.ScalarNode:
		*m = MediaTypes{node.Value}
		return nil
	case yaml.SequenceNode:
		var names []string
		if err := node.Decode(&names); err != nil {
			return err
		}
		*m = names
		return nil
	}
	return fmt.Errorf("line %d: media_types must be a list of media types, or the word any", node.Line)
}

// MarshalYAML writes the word any as a scalar and types as a list.
func (m MediaTypes) MarshalYAML() (any, error) {
	if m.Any() {
		return MediaTypeAny, nil
	}
	return []string(m), nil
}

// Any tells whether the field takes each type of file.
func (m MediaTypes) Any() bool { return len(m) == 1 && m[0] == MediaTypeAny }

// ServiceFiles are the settings of the files of a service.
type ServiceFiles struct {
	// TenantBytes is the most bytes of all files of one tenant, 1 GiB when it is omitted. The deployment can set
	// another number (ST-SUP-RC20-OC65).
	TenantBytes *ByteSize `yaml:"tenant_bytes,omitempty"`
	// ObjectStorage keeps the files in a bucket of S3-compatible object storage, which the deployment names, in place of
	// the database (ST-SUP-RP31-LC04). A file may then have up to 5 GiB, an upload can continue and a download can
	// take a range (ST-SUP-RC20-OC67).
	ObjectStorage bool `yaml:"object_storage,omitempty"`
}

// CommandFiles states that a command takes files with its request (ST-SUP-RC20-OC66).
type CommandFiles struct {
	// Members are the string members of the request message that name the files, such as cover, or sounds.file for the
	// member file of each message of the list sounds.
	Members []string `yaml:"members"`
	// MaxCount is the most files and MaxBytes the most bytes of them together: 100 files and 4 MiB when omitted.
	MaxCount *float64  `yaml:"max_count,omitempty"`
	MaxBytes *ByteSize `yaml:"max_bytes,omitempty"`
}

// Count gives the most files of one request.
func (c *CommandFiles) Count() int {
	if c.MaxCount == nil {
		return DefaultCommandFiles
	}
	return int(*c.MaxCount)
}

// Bytes gives the most bytes of the files of one request.
func (c *CommandFiles) Bytes() int64 {
	if c.MaxBytes == nil {
		return DefaultCommandFileBytes
	}
	return c.MaxBytes.Bytes
}

// IsFile tells whether the field holds a file.
func (f Field) IsFile() bool { return f.Type == FieldTypeFile }

// KeepsVersions tells whether the field holds a file whose versions before the last one stay (ST-SUP-RC20-OC74).
func (f Field) KeepsVersions() bool { return f.IsFile() && f.Versions == VersionsKeep }

// Preview tells whether the field is a file field that states counts_as_view: false.
func (f Field) Preview() bool { return f.IsFile() && f.CountsAsView != nil && !*f.CountsAsView }

// FileBytes gives the most bytes of the file of the field.
func (f Field) FileBytes() int64 {
	if f.MaxBytes == nil {
		return DefaultFileBytes
	}
	return f.MaxBytes.Bytes
}

// FileFields gives the file fields of the entity.
func (e Entity) FileFields() []Field {
	var out []Field
	for _, f := range e.Fields {
		if f.IsFile() {
			out = append(out, f)
		}
	}
	return out
}

// HasFiles tells whether an entity of entities has a file field. A service with none gets no table, route, job,
// setting or permission of files.
func HasFiles(entities []Entity) bool {
	return slices.ContainsFunc(entities, func(e Entity) bool { return len(e.FileFields()) > 0 })
}

// PersonalFile tells whether a download of the file field f gives personal data: the file, or the name that the
// download carries (name_from), is pii.
func (e Entity) PersonalFile(f Field) bool {
	return !f.Public() || slices.ContainsFunc(e.Fields, func(n Field) bool { return n.Name == f.NameFrom && f.NameFrom != "" && !n.Public() })
}

// settleFiles gives each file field what the declaration means when it states nothing: it is pii (ST-DECL-EN03), and a
// row begins with no file, so its column takes NULL.
func (sd *ServiceDeclaration) settleFiles() {
	for i := range sd.Entities {
		for j := range sd.Entities[i].Fields {
			if f := &sd.Entities[i].Fields[j]; f.IsFile() {
				f.Optional, f.Outside = true, sd.Files != nil && sd.Files.ObjectStorage
				if f.Sensitivity == "" {
					f.Sensitivity, f.SensitivityOmitted = "pii", true
				}
			}
		}
	}
}

// WithFileValues gives the entity as the generated Go code sees it: a file field is a value and never a pointer, because
// the value of a row with no file is a file in the state empty. Its column takes NULL all the same.
func (e Entity) WithFileValues() Entity {
	if len(e.FileFields()) == 0 {
		return e
	}
	e.Fields = slices.Clone(e.Fields)
	for i := range e.Fields {
		if e.Fields[i].IsFile() {
			e.Fields[i].Optional = false
		}
	}
	return e
}
