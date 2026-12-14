// Package candidate is the delivery check of Delivering (ST-DLV-CMD05): it runs the five STEGO checks on a delivery
// candidate and unpacks the candidate image for the executable match. It is a package of its own, apart from the
// delivery package, because the delivery package writes files only and may unpack no image (ST-STD-TRUST-R05).
package candidate

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/910-software-solutions/stego/internal/appbuild"
	"github.com/910-software-solutions/stego/internal/delivery"
)

// The five STEGO checks that a delivery candidate must pass on every provider (ST-DLV-INV05), in the order that the
// check runs them.
const (
	CheckDrift      = "drift"
	CheckVet        = "vet"
	CheckTest       = "test"
	CheckBuild      = "build"
	CheckExecutable = "executable match"
)

// CandidateChecks are the names of the five STEGO checks, in their order.
var CandidateChecks = []string{CheckDrift, CheckVet, CheckTest, CheckBuild, CheckExecutable}

var (
	imageDigestPattern = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)
	recordDigest       = regexp.MustCompile(`^[0-9a-f]{64}$`)
	commitPattern      = regexp.MustCompile(`^[0-9a-f]{40}$`)
)

// Candidate is a delivery candidate (ST-DLV-EN06): the commit built, the image's digest, the digest of the stego
// build record that the image's executable must match, and the CI provider that built the image. It is a row of the
// check record delivery-check.json (ST-DLV-EN06-TB).
type Candidate struct {
	SourceRevision    string `json:"source_revision"`
	ImageDigest       string `json:"image_digest"`
	BuildRecordDigest string `json:"build_record_digest"`
	Provider          string `json:"provider"`
}

// validate refuses a candidate with a field that is missing or not of its kind, and names the field.
func (candidate Candidate) validate() error {
	switch {
	case !commitPattern.MatchString(candidate.SourceRevision):
		return fmt.Errorf("the source revision %q of the candidate is not a full 40-character commit", candidate.SourceRevision)
	case !imageDigestPattern.MatchString(candidate.ImageDigest):
		return fmt.Errorf("the image digest %q of the candidate is not a sha256 digest", candidate.ImageDigest)
	case !recordDigest.MatchString(candidate.BuildRecordDigest):
		return fmt.Errorf("the build record digest %q of the candidate is not a SHA-256 digest", candidate.BuildRecordDigest)
	case candidate.Provider != delivery.GitHubActions && candidate.Provider != delivery.Konflux:
		return fmt.Errorf("the provider %q of the candidate is not %s or %s", candidate.Provider, delivery.GitHubActions, delivery.Konflux)
	}
	return nil
}

// CandidateCheck runs one STEGO check on a candidate, and gives nil only when the check passed.
type CandidateCheck func(ctx context.Context, candidate Candidate) error

// CheckResult is the result of one STEGO check on a candidate (ST-DLV-EN07): the check, and whether it passed. A
// check that did not run did not pass.
type CheckResult struct {
	Check  string `json:"check"`
	Passed bool   `json:"passed"`
}

// CheckRecordFile is the name of the check record in the result folder of a delivery check (ST-DLV-EN06-TB).
const CheckRecordFile = "delivery-check.json"

// checkRecordLimit bounds the check record that LoadCheckRecord reads.
const checkRecordLimit = 64 << 10

// CheckRecord is the check record delivery-check.json (ST-DLV-EN06-TB): the candidate, the result of each of the five
// STEGO checks in their order, and whether the candidate passed.
type CheckRecord struct {
	Format    int           `json:"format"`
	Candidate Candidate     `json:"candidate"`
	Results   []CheckResult `json:"results"`
	Passed    bool          `json:"passed"`
}

// CandidatePassed is the event Delivery candidate passed (ST-DLV-EV05): the candidate passed every STEGO check and
// its provider may release it for delivery.
type CandidatePassed struct {
	Candidate Candidate
}

// CheckCandidate carries out Check a delivery candidate (ST-DLV-CMD05): it runs each of the five STEGO checks on the
// candidate, whichever provider built it, and gives the check record. A check that fails, or that the checks do not
// hold, so that it does not run, refuses the candidate, and the error names each such check. Only when all five
// passed does it raise Delivery candidate passed, once (ST-DLV-INV05).
func CheckCandidate(ctx context.Context, candidate Candidate, checks map[string]CandidateCheck) (CheckRecord, []CandidatePassed, error) {
	record := CheckRecord{Format: 1, Candidate: candidate}
	if ctx == nil {
		return record, nil, errors.New("the delivery check needs a context")
	}
	if err := candidate.validate(); err != nil {
		return record, nil, err
	}
	for name := range checks {
		if !containsCheck(name) {
			return record, nil, fmt.Errorf("%q is not one of the STEGO checks %s", name, strings.Join(CandidateChecks, ", "))
		}
	}
	var refused []string
	for _, name := range CandidateChecks {
		if err := ctx.Err(); err != nil {
			return record, nil, err
		}
		check := checks[name]
		if check == nil {
			record.Results = append(record.Results, CheckResult{Check: name})
			refused = append(refused, name+": the check did not run")
			continue
		}
		result := CheckResult{Check: name, Passed: true}
		if err := check(ctx, candidate); err != nil {
			result.Passed = false
			refused = append(refused, name+": "+err.Error())
		}
		record.Results = append(record.Results, result)
	}
	if len(refused) > 0 {
		return record, nil, fmt.Errorf("the candidate %s from %s is refused for delivery: %s", candidate.ImageDigest, candidate.Provider, strings.Join(refused, "; "))
	}
	record.Passed = true
	return record, []CandidatePassed{{Candidate: candidate}}, nil
}

// validate refuses a check record that is not of format 1, whose candidate is not valid, that does not hold the
// result of each of the five checks in their order, or whose verdict is not that every check passed.
func (record CheckRecord) validate() error {
	if record.Format != 1 {
		return fmt.Errorf("the check record is of format %d, not 1", record.Format)
	}
	if err := record.Candidate.validate(); err != nil {
		return err
	}
	if len(record.Results) != len(CandidateChecks) {
		return fmt.Errorf("the check record holds %d results, not one for each of the %d checks", len(record.Results), len(CandidateChecks))
	}
	passed := true
	for index, result := range record.Results {
		if result.Check != CandidateChecks[index] {
			return fmt.Errorf("result %d of the check record is of %q, not %q", index+1, result.Check, CandidateChecks[index])
		}
		passed = passed && result.Passed
	}
	if record.Passed != passed {
		return errors.New("the verdict of the check record is not that of its results")
	}
	return nil
}

// SaveCheckRecord writes the check record as delivery-check.json into the new result folder (ST-STORE03), which it
// creates, with an exclusive create, as appbuild.Build writes build.json, so a rerun never overwrites a result. It
// gives the SHA-256 digest of the file. The pipeline hands the file to the provider's signer as the attestation
// predicate; STEGO keeps no store of its own (ST-DLV-REPO05).
func SaveCheckRecord(folder string, record CheckRecord) (string, error) {
	if err := record.validate(); err != nil {
		return "", err
	}
	data, err := json.MarshalIndent(record, "", "  ")
	if err != nil {
		return "", err
	}
	data = append(data, '\n')
	if err := os.Mkdir(folder, 0700); err != nil {
		return "", fmt.Errorf("the result folder of the delivery check must be new: %w", err)
	}
	file, err := os.OpenFile(filepath.Join(folder, CheckRecordFile), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return "", err
	}
	_, writeErr := file.Write(data)
	closeErr := file.Close()
	if writeErr != nil {
		return "", writeErr
	}
	if closeErr != nil {
		return "", closeErr
	}
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:]), nil
}

// LoadCheckRecord reads a check record back, only when its bytes hash to the trusted digest, through the strict
// decoder: an unknown field, a second value or a record that is not valid is refused (ST-DLV-REPO05).
func LoadCheckRecord(name, expectedSHA256 string) (CheckRecord, error) {
	if !recordDigest.MatchString(expectedSHA256) {
		return CheckRecord{}, errors.New("reading the check record needs its trusted SHA-256 digest")
	}
	file, err := os.Open(name)
	if err != nil {
		return CheckRecord{}, err
	}
	defer file.Close()
	data, err := io.ReadAll(io.LimitReader(file, checkRecordLimit+1))
	if err != nil {
		return CheckRecord{}, err
	}
	if len(data) > checkRecordLimit {
		return CheckRecord{}, fmt.Errorf("the check record %s is larger than %d bytes", name, checkRecordLimit)
	}
	sum := sha256.Sum256(data)
	if found := hex.EncodeToString(sum[:]); found != expectedSHA256 {
		return CheckRecord{}, fmt.Errorf("the check record %s has the digest %s, not the trusted digest %s", name, found, expectedSHA256)
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	var record CheckRecord
	if err := decoder.Decode(&record); err != nil {
		return CheckRecord{}, fmt.Errorf("the check record %s does not decode: %w", name, err)
	}
	if decoder.More() {
		return CheckRecord{}, fmt.Errorf("the check record %s holds more than one value", name)
	}
	if err := record.validate(); err != nil {
		return CheckRecord{}, fmt.Errorf("the check record %s: %w", name, err)
	}
	return record, nil
}

func containsCheck(name string) bool {
	for _, known := range CandidateChecks {
		if known == name {
			return true
		}
	}
	return false
}

// Bounds of what the executable match reads from an image.
const (
	imageMetadataLimit = 4 << 20
	imageLayerLimit    = 2 << 30
	imageLayerCount    = 64
)

// ociManifest is the part of an OCI image manifest that the executable match reads.
type ociManifest struct {
	SchemaVersion int             `json:"schemaVersion"`
	MediaType     string          `json:"mediaType"`
	Config        ociDescriptor   `json:"config"`
	Layers        []ociDescriptor `json:"layers"`
}

type ociDescriptor struct {
	MediaType string `json:"mediaType"`
	Digest    string `json:"digest"`
	Size      int64  `json:"size"`
}

// ociConfig is the part of an image configuration that the executable match reads.
type ociConfig struct {
	Config struct {
		Entrypoint []string `json:"Entrypoint"`
	} `json:"config"`
}

// The manifest and layer media types that the executable match reads: the OCI and the Docker forms that stego image
// build and buildah write.
var (
	manifestTypes = map[string]bool{"application/vnd.oci.image.manifest.v1+json": true, "application/vnd.docker.distribution.manifest.v2+json": true}
	tarLayers     = map[string]bool{"application/vnd.oci.image.layer.v1.tar": true, "application/vnd.docker.image.rootfs.diff.tar": true}
	gzipLayers    = map[string]bool{"application/vnd.oci.image.layer.v1.tar+gzip": true, "application/vnd.docker.image.rootfs.diff.tar.gzip": true}
)

// ExecutableMatch gives the executable match of the candidate: the image is read from the OCI image folder layout at
// the candidate's image digest, the executable that its entrypoint names is taken from its layers, and it must be
// byte-identical to the executable that the build record names, at the record's trusted digest (ST-DLV-INV06). It
// reads the image the same way whichever provider built it. Each blob is checked against the digest and the size
// that name it before any of its bytes is read as content (ST-STD-TRUST-R04).
func ExecutableMatch(layout, buildRecord string) CandidateCheck {
	return func(ctx context.Context, candidate Candidate) error {
		if err := candidate.validate(); err != nil {
			return err
		}
		work, err := os.MkdirTemp("", "stego-delivery-check-")
		if err != nil {
			return err
		}
		defer os.RemoveAll(work)
		executable := filepath.Join(work, "executable")
		if err := extractEntrypoint(ctx, layout, candidate.ImageDigest, executable, work); err != nil {
			return err
		}
		if _, err := appbuild.Verify(buildRecord, executable, candidate.BuildRecordDigest); err != nil {
			return fmt.Errorf("the executable of the image %s differs from its build record: %w", candidate.ImageDigest, err)
		}
		return nil
	}
}

// extractEntrypoint writes to target the executable that the entrypoint of the image at digest names, from the
// image's layers in their order, with the whiteouts of later layers applied.
func extractEntrypoint(ctx context.Context, layout, digest, target, work string) error {
	manifestData, err := readBlob(layout, ociDescriptor{Digest: digest}, imageMetadataLimit)
	if err != nil {
		return fmt.Errorf("the manifest of the image: %w", err)
	}
	var manifest ociManifest
	if err := json.Unmarshal(manifestData, &manifest); err != nil || manifest.SchemaVersion != 2 || !manifestTypes[manifest.MediaType] {
		return fmt.Errorf("the image %s is not one OCI or Docker image manifest", digest)
	}
	if len(manifest.Layers) == 0 || len(manifest.Layers) > imageLayerCount {
		return fmt.Errorf("the image %s has %d layers, not 1 to %d", digest, len(manifest.Layers), imageLayerCount)
	}
	configData, err := readBlob(layout, manifest.Config, imageMetadataLimit)
	if err != nil {
		return fmt.Errorf("the configuration of the image: %w", err)
	}
	var config ociConfig
	if err := json.Unmarshal(configData, &config); err != nil {
		return fmt.Errorf("the configuration of the image %s does not decode", digest)
	}
	entry := config.Config.Entrypoint
	if len(entry) != 1 || !strings.HasPrefix(entry[0], "/") || path.Clean(entry[0]) != entry[0] || entry[0] == "/" {
		return fmt.Errorf("the entrypoint of the image %s is %q, not one absolute path to the executable", digest, entry)
	}
	name := strings.TrimPrefix(entry[0], "/")
	found := false
	for _, layer := range manifest.Layers {
		present, err := applyLayer(ctx, layout, layer, name, target, work)
		if err != nil {
			return err
		}
		switch present {
		case layerWrites:
			found = true
		case layerRemoves:
			found = false
		}
	}
	if !found {
		return fmt.Errorf("the image %s holds no executable at its entrypoint %s", digest, entry[0])
	}
	return nil
}

const (
	layerKeeps = iota
	layerWrites
	layerRemoves
)

// applyLayer checks the layer against its digest and size, then reads it, and writes to target the regular file at
// name when the layer holds one. It says whether the layer wrote the file, removed it with a whiteout, or left it.
func applyLayer(ctx context.Context, layout string, layer ociDescriptor, name, target, work string) (int, error) {
	if layer.Size < 0 || layer.Size > imageLayerLimit {
		return layerKeeps, fmt.Errorf("the layer %s is larger than %d bytes", layer.Digest, imageLayerLimit)
	}
	file, err := openVerifiedBlob(layout, layer, imageLayerLimit, work)
	if err != nil {
		return layerKeeps, fmt.Errorf("the layer of the image: %w", err)
	}
	defer os.Remove(file.Name())
	defer file.Close()
	var stream io.Reader = file
	switch {
	case tarLayers[layer.MediaType]:
	case gzipLayers[layer.MediaType]:
		unzipped, err := gzip.NewReader(file)
		if err != nil {
			return layerKeeps, fmt.Errorf("the layer %s is not gzip: %w", layer.Digest, err)
		}
		defer unzipped.Close()
		stream = unzipped
	default:
		return layerKeeps, fmt.Errorf("the layer %s has the media type %q, which the check does not read", layer.Digest, layer.MediaType)
	}
	// A whiteout of the file, or an opaque whiteout of its folder, removes the file of a lower layer; a file in
	// the same layer stays (the OCI image layer rules).
	whiteout := path.Join(path.Dir(name), ".wh."+path.Base(name))
	opaque := path.Join(path.Dir(name), ".wh..wh..opq")
	wrote, removed := false, false
	reader := tar.NewReader(stream)
	for {
		if err := ctx.Err(); err != nil {
			return layerKeeps, err
		}
		header, err := reader.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return layerKeeps, fmt.Errorf("the layer %s does not read as tar: %w", layer.Digest, err)
		}
		entry := strings.TrimPrefix(path.Clean("/"+header.Name), "/")
		switch {
		case entry == whiteout || entry == opaque:
			removed = true
		case entry == name && header.Typeflag == tar.TypeReg:
			if err := writeEntry(reader, header.Size, target); err != nil {
				return layerKeeps, err
			}
			wrote = true
		case entry == name:
			return layerKeeps, fmt.Errorf("the entrypoint %s in the layer %s is not a regular file", name, layer.Digest)
		}
	}
	switch {
	case wrote:
		return layerWrites, nil
	case removed:
		return layerRemoves, nil
	}
	return layerKeeps, nil
}

func writeEntry(reader io.Reader, size int64, target string) error {
	if size < 0 || size > imageLayerLimit {
		return fmt.Errorf("the executable is larger than %d bytes", imageLayerLimit)
	}
	file, err := os.OpenFile(target, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	_, copyErr := io.CopyN(file, reader, size)
	closeErr := file.Close()
	if copyErr != nil {
		return fmt.Errorf("the executable does not read from its layer: %w", copyErr)
	}
	return closeErr
}

// blobPath gives the path of the blob that the digest names in the OCI image folder layout.
func blobPath(layout, digest string) (string, error) {
	if !imageDigestPattern.MatchString(digest) {
		return "", fmt.Errorf("the blob digest %q is not a sha256 digest", digest)
	}
	return filepath.Join(layout, "blobs", "sha256", strings.TrimPrefix(digest, "sha256:")), nil
}

// openVerifiedBlob copies the blob into a private file in work while it hashes it, and gives the private copy for
// reading only when its bytes hash to the digest, and have the size, that the descriptor states. So no byte is read
// as content before the check, and a later change of the image folder cannot reach the reader. It refuses a blob
// that is not a regular file, or is larger than limit, and a blob whose digest differs, naming the digest asked for
// and the digest found.
func openVerifiedBlob(layout string, descriptor ociDescriptor, limit int64, work string) (*os.File, error) {
	name, err := blobPath(layout, descriptor.Digest)
	if err != nil {
		return nil, err
	}
	source, err := os.Open(name)
	if err != nil {
		return nil, fmt.Errorf("the blob %s is not in the image: %w", descriptor.Digest, err)
	}
	defer source.Close()
	info, err := source.Stat()
	if err != nil || !info.Mode().IsRegular() {
		return nil, fmt.Errorf("the blob %s is not a regular file", descriptor.Digest)
	}
	copied, err := os.CreateTemp(work, "blob-")
	if err != nil {
		return nil, err
	}
	fail := func(err error) (*os.File, error) {
		copied.Close()
		os.Remove(copied.Name())
		return nil, err
	}
	hash := sha256.New()
	size, err := io.Copy(io.MultiWriter(copied, hash), io.LimitReader(source, limit+1))
	if err != nil {
		return fail(err)
	}
	if size > limit {
		return fail(fmt.Errorf("the blob %s is larger than %d bytes", descriptor.Digest, limit))
	}
	if found := "sha256:" + hex.EncodeToString(hash.Sum(nil)); found != descriptor.Digest {
		return fail(fmt.Errorf("the blob asked for as %s has the digest %s", descriptor.Digest, found))
	}
	if descriptor.Size != 0 && size != descriptor.Size {
		return fail(fmt.Errorf("the blob %s has %d bytes, not the %d that its descriptor states", descriptor.Digest, size, descriptor.Size))
	}
	if _, err := copied.Seek(0, io.SeekStart); err != nil {
		return fail(err)
	}
	return copied, nil
}

// readBlob gives the bytes of the blob of at most limit bytes, only when they hash to its digest and have the size
// that its descriptor states.
func readBlob(layout string, descriptor ociDescriptor, limit int64) ([]byte, error) {
	name, err := blobPath(layout, descriptor.Digest)
	if err != nil {
		return nil, err
	}
	file, err := os.Open(name)
	if err != nil {
		return nil, fmt.Errorf("the blob %s is not in the image: %w", descriptor.Digest, err)
	}
	defer file.Close()
	var buffer bytes.Buffer
	if _, err := io.Copy(&buffer, io.LimitReader(file, limit+1)); err != nil {
		return nil, err
	}
	data := buffer.Bytes()
	if int64(len(data)) > limit {
		return nil, fmt.Errorf("the blob %s is larger than %d bytes", descriptor.Digest, limit)
	}
	sum := sha256.Sum256(data)
	if found := "sha256:" + hex.EncodeToString(sum[:]); found != descriptor.Digest {
		return nil, fmt.Errorf("the blob asked for as %s has the digest %s", descriptor.Digest, found)
	}
	if descriptor.Size != 0 && int64(len(data)) != descriptor.Size {
		return nil, fmt.Errorf("the blob %s has %d bytes, not the %d that its descriptor states", descriptor.Digest, len(data), descriptor.Size)
	}
	return data, nil
}
