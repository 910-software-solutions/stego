package candidate

import (
	"archive/tar"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/910-software-solutions/stego/internal/delivery"
)

// candidateOf gives a candidate of one revision that the provider built.
func candidateOf(provider string) Candidate {
	return Candidate{SourceRevision: strings.Repeat("1", 40), ImageDigest: "sha256:" + strings.Repeat("2", 64),
		BuildRecordDigest: strings.Repeat("3", 64), Provider: provider}
}

// fakeChecks gives a fake of each of the five STEGO checks that passes, with the check failing named in failing
// failed, and records each check that ran.
func fakeChecks(failing string, ran *[]string) map[string]CandidateCheck {
	checks := map[string]CandidateCheck{}
	for _, name := range CandidateChecks {
		name := name
		checks[name] = func(ctx context.Context, candidate Candidate) error {
			*ran = append(*ran, name)
			if name == failing {
				return errors.New("the fake " + name + " failed")
			}
			return nil
		}
	}
	return checks
}

func TestCheckCandidate(t *testing.T) {
	t.Run("ST-DLV-INV05-T A candidate from either provider passes only when each of the five STEGO checks passed", func(t *testing.T) {
		for _, provider := range []string{delivery.GitHubActions, delivery.Konflux} {
			candidate := candidateOf(provider)
			var ran []string
			record, events, err := CheckCandidate(context.Background(), candidate, fakeChecks("", &ran))
			if err != nil || !record.Passed {
				t.Fatalf("%s: the candidate with five passing checks gave %v, passed %v", provider, err, record.Passed)
			}
			if strings.Join(ran, ",") != strings.Join(CandidateChecks, ",") {
				t.Errorf("%s: the checks that ran are %v, want %v", provider, ran, CandidateChecks)
			}
			if len(events) != 1 || events[0].Candidate != candidate {
				t.Errorf("%s: Delivery candidate passed is raised %d times (%v), want once for the candidate", provider, len(events), events)
			}
			if len(record.Results) != 5 {
				t.Errorf("%s: the record holds %d results, want 5", provider, len(record.Results))
			}
			// The check record reads back, at its digest, as the record that the check gave.
			folder := filepath.Join(t.TempDir(), "result")
			digest, err := SaveCheckRecord(folder, record)
			if err != nil {
				t.Fatalf("%s: saving the check record gave %v", provider, err)
			}
			loaded, err := LoadCheckRecord(filepath.Join(folder, CheckRecordFile), digest)
			if err != nil || loaded.Candidate != record.Candidate || !loaded.Passed || len(loaded.Results) != 5 {
				t.Errorf("%s: the check record read back as %+v, %v", provider, loaded, err)
			}
			if _, err := SaveCheckRecord(folder, record); err == nil {
				t.Errorf("%s: a second check record was saved into the same result folder", provider)
			}
			if _, err := LoadCheckRecord(filepath.Join(folder, CheckRecordFile), strings.Repeat("0", 64)); err == nil || !strings.Contains(err.Error(), digest) {
				t.Errorf("%s: a check record at another digest gave %v, want a refusal that names its digest %s", provider, err, digest)
			}
			for _, failing := range CandidateChecks {
				ran = nil
				record, events, err := CheckCandidate(context.Background(), candidate, fakeChecks(failing, &ran))
				if err == nil || record.Passed || len(events) != 0 {
					t.Errorf("%s: a failing %s gave %v, passed %v, %d events; want a refusal and no event", provider, failing, err, record.Passed, len(events))
					continue
				}
				if !strings.Contains(err.Error(), failing+": the fake "+failing+" failed") {
					t.Errorf("%s: the refusal %q does not name the failing check %s", provider, err, failing)
				}
				for _, result := range record.Results {
					if result.Passed == (result.Check == failing) {
						t.Errorf("%s: with %s failing, the result of %s is passed %v", provider, failing, result.Check, result.Passed)
					}
				}
			}
			// A provider whose checks leave the executable match out: its result is missing.
			ran = nil
			checks := fakeChecks("", &ran)
			delete(checks, CheckExecutable)
			record, events, err = CheckCandidate(context.Background(), candidate, checks)
			if err == nil || record.Passed || len(events) != 0 {
				t.Fatalf("%s: a missing executable match gave %v, passed %v, %d events; want a refusal and no event", provider, err, record.Passed, len(events))
			}
			if !strings.Contains(err.Error(), CheckExecutable+": the check did not run") {
				t.Errorf("%s: the refusal %q does not name the executable match that did not run", provider, err)
			}
			last := record.Results[len(record.Results)-1]
			if last.Check != CheckExecutable || last.Passed {
				t.Errorf("%s: the result of the missing executable match is %+v", provider, last)
			}
		}
	})
}

// layoutFile is one file of a test image layer.
type layoutFile struct {
	name string
	data []byte
}

// writeBlob puts the blob in the layout folder and gives its descriptor.
func writeBlob(t *testing.T, layout, mediaType string, data []byte) ociDescriptor {
	t.Helper()
	sum := sha256.Sum256(data)
	digest := "sha256:" + hex.EncodeToString(sum[:])
	folder := filepath.Join(layout, "blobs", "sha256")
	if err := os.MkdirAll(folder, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(folder, hex.EncodeToString(sum[:])), data, 0600); err != nil {
		t.Fatal(err)
	}
	return ociDescriptor{MediaType: mediaType, Digest: digest, Size: int64(len(data))}
}

// tarLayer gives an uncompressed layer with the files.
func tarLayer(t *testing.T, files ...layoutFile) []byte {
	t.Helper()
	var buffer bytes.Buffer
	writer := tar.NewWriter(&buffer)
	for _, file := range files {
		if err := writer.WriteHeader(&tar.Header{Name: file.name, Typeflag: tar.TypeReg, Mode: 0555, Size: int64(len(file.data))}); err != nil {
			t.Fatal(err)
		}
		if _, err := writer.Write(file.data); err != nil {
			t.Fatal(err)
		}
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	return buffer.Bytes()
}

// testImage writes an image of the layers with the entrypoint to a new layout folder, and gives the folder and the
// image digest.
func testImage(t *testing.T, entrypoint string, layers ...[]byte) (string, string) {
	t.Helper()
	layout := t.TempDir()
	var config ociConfig
	config.Config.Entrypoint = []string{entrypoint}
	configData, _ := json.Marshal(config)
	manifest := ociManifest{SchemaVersion: 2, MediaType: "application/vnd.oci.image.manifest.v1+json",
		Config: writeBlob(t, layout, "application/vnd.oci.image.config.v1+json", configData)}
	for _, layer := range layers {
		manifest.Layers = append(manifest.Layers, writeBlob(t, layout, "application/vnd.oci.image.layer.v1.tar", layer))
	}
	data, _ := json.Marshal(manifest)
	return layout, writeBlob(t, layout, manifest.MediaType, data).Digest
}

func TestImageBlobsAreVerifiedBeforeUse(t *testing.T) {
	t.Run("ST-STD-TRUST-R04-T01 The delivery check reads a blob of an image only after its bytes match the digest that names it, and refuses one that differs", func(t *testing.T) {
		executable := []byte("the recorded executable")
		layout, digest := testImage(t, "/service", tarLayer(t, layoutFile{"service", executable}))
		target := filepath.Join(t.TempDir(), "executable")
		if err := extractEntrypoint(context.Background(), layout, digest, target, t.TempDir()); err != nil {
			t.Fatalf("the image gave %v", err)
		}
		if got, _ := os.ReadFile(target); !bytes.Equal(got, executable) {
			t.Fatalf("the executable taken from the image is %q", got)
		}
		// Change one byte of each blob in turn: the manifest, the configuration and the layer.
		blobs, err := filepath.Glob(filepath.Join(layout, "blobs", "sha256", "*"))
		if err != nil || len(blobs) != 3 {
			t.Fatalf("the image has blobs %v, %v", blobs, err)
		}
		for _, blob := range blobs {
			original, err := os.ReadFile(blob)
			if err != nil {
				t.Fatal(err)
			}
			changed := append([]byte(nil), original...)
			changed[len(changed)/2] ^= 0x01
			if err := os.WriteFile(blob, changed, 0600); err != nil {
				t.Fatal(err)
			}
			sum := sha256.Sum256(changed)
			found := "sha256:" + hex.EncodeToString(sum[:])
			asked := "sha256:" + filepath.Base(blob)
			os.Remove(target)
			err = extractEntrypoint(context.Background(), layout, digest, target, t.TempDir())
			if err == nil || !strings.Contains(err.Error(), asked) || !strings.Contains(err.Error(), found) {
				t.Errorf("a changed blob %s gave %v, want a refusal that names %s and %s", asked, err, asked, found)
			}
			if _, statErr := os.Stat(target); statErr == nil {
				t.Errorf("a changed blob %s still gave an executable", asked)
			}
			if err := os.WriteFile(blob, original, 0600); err != nil {
				t.Fatal(err)
			}
		}
		// A layer larger than its descriptor states is refused even when its digest is what the manifest names.
		other := []byte("another executable")
		layout, digest = testImage(t, "/service", tarLayer(t, layoutFile{"service", other}))
		var manifest ociManifest
		data, _ := readBlob(layout, ociDescriptor{Digest: digest}, imageMetadataLimit)
		_ = json.Unmarshal(data, &manifest)
		manifest.Layers[0].Size--
		data, _ = json.Marshal(manifest)
		digest = writeBlob(t, layout, manifest.MediaType, data).Digest
		if err := extractEntrypoint(context.Background(), layout, digest, target, t.TempDir()); err == nil || !strings.Contains(err.Error(), "not the") {
			t.Errorf("a layer whose size differs from its descriptor gave %v, want a refusal", err)
		}
	})
	t.Run("ST-DLV-INV06-T The executable match takes the executable of the last layer, with whiteouts applied", func(t *testing.T) {
		first, second := []byte("first"), []byte("second")
		layout, digest := testImage(t, "/service", tarLayer(t, layoutFile{"service", first}), tarLayer(t, layoutFile{"etc/x", []byte("x")}), tarLayer(t, layoutFile{"service", second}))
		target := filepath.Join(t.TempDir(), "executable")
		if err := extractEntrypoint(context.Background(), layout, digest, target, t.TempDir()); err != nil {
			t.Fatal(err)
		}
		if got, _ := os.ReadFile(target); !bytes.Equal(got, second) {
			t.Errorf("the executable is %q, want the one of the last layer", got)
		}
		layout, digest = testImage(t, "/service", tarLayer(t, layoutFile{"service", first}), tarLayer(t, layoutFile{".wh.service", nil}))
		if err := extractEntrypoint(context.Background(), layout, digest, target, t.TempDir()); err == nil || !strings.Contains(err.Error(), "no executable at its entrypoint /service") {
			t.Errorf("an executable that a later whiteout removes gave %v, want a refusal", err)
		}
	})
}
