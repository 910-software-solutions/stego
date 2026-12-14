package main

import (
	"archive/tar"
	"bytes"
	"context"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/google/go-containerregistry/pkg/v1/empty"
	"github.com/google/go-containerregistry/pkg/v1/layout"
	"github.com/google/go-containerregistry/pkg/v1/mutate"
	"github.com/google/go-containerregistry/pkg/v1/tarball"
	"github.com/google/go-containerregistry/pkg/v1/types"

	"github.com/910-software-solutions/stego/internal/delivery"
	"github.com/910-software-solutions/stego/internal/delivery/candidate"
)

// layerFile is one regular file of an image layer.
type layerFile struct {
	name string
	mode int64
	data []byte
}

// imageLayer gives a gzip layer that holds the files.
func imageLayer(t *testing.T, files ...layerFile) v1.Layer {
	t.Helper()
	var buffer bytes.Buffer
	writer := tar.NewWriter(&buffer)
	for _, file := range files {
		if err := writer.WriteHeader(&tar.Header{Name: file.name, Typeflag: tar.TypeReg, Mode: file.mode, Size: int64(len(file.data)), Format: tar.FormatPAX}); err != nil {
			t.Fatal(err)
		}
		if _, err := writer.Write(file.data); err != nil {
			t.Fatal(err)
		}
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	data := buffer.Bytes()
	layer, err := tarball.LayerFromOpener(func() (io.ReadCloser, error) { return io.NopCloser(bytes.NewReader(data)), nil })
	if err != nil {
		t.Fatal(err)
	}
	return layer
}

// writeImageLayout writes the image of the layers, with the configuration, to a new OCI image folder layout, and
// gives the folder and the image digest.
func writeImageLayout(t *testing.T, config v1.Config, layers ...v1.Layer) (string, string) {
	t.Helper()
	image, err := mutate.AppendLayers(mutate.MediaType(empty.Image, types.OCIManifestSchema1), layers...)
	if err == nil {
		image, err = mutate.Config(image, config)
	}
	if err != nil {
		t.Fatal(err)
	}
	folder := filepath.Join(t.TempDir(), "oci")
	path, err := layout.Write(folder, empty.Index)
	if err == nil {
		err = path.AppendImage(image)
	}
	if err != nil {
		t.Fatal(err)
	}
	digest, err := image.Digest()
	if err != nil {
		t.Fatal(err)
	}
	return folder, digest.String()
}

// konfluxImage writes an image in the shape that buildah gives from the generated Containerfile: on scratch, one
// layer for each COPY of the final stage (the CA bundle, then the executable at delivery.ImageExecutable), as the
// user delivery.ImageUser with the executable as its entrypoint.
func konfluxImage(t *testing.T, ca, executable []byte) (string, string) {
	t.Helper()
	return writeImageLayout(t, v1.Config{User: delivery.ImageUser, Entrypoint: []string{delivery.ImageExecutable}},
		imageLayer(t, layerFile{"etc/ssl/certs/ca-certificates.crt", 0644, ca}),
		imageLayer(t, layerFile{strings.TrimPrefix(delivery.ImageExecutable, "/"), 0555, executable}))
}

// changedExecutable gives the bytes of the executable with one byte changed.
func changedExecutable(t *testing.T, name string) []byte {
	t.Helper()
	data, err := os.ReadFile(name)
	if err != nil {
		t.Fatal(err)
	}
	data[len(data)/2] ^= 0x01
	return data
}

func TestDeliveryCandidateExecutableMatch(t *testing.T) {
	t.Parallel()
	t.Run("ST-DLV-INV06-T A candidate passes only when its executable is byte-identical to the one its build record names, from either provider", func(t *testing.T) {
		app := builtApplication(t)
		hosted := builtImage(t)
		record := filepath.Join(app.result, "build.json")
		executable := filepath.Join(app.result, "application")
		recorded, err := os.ReadFile(executable)
		if err != nil {
			t.Fatal(err)
		}
		ca, _ := imageCA(t)
		caBytes, err := os.ReadFile(ca)
		if err != nil {
			t.Fatal(err)
		}
		candidateOf := func(provider, digest string) candidate.Candidate {
			return candidate.Candidate{SourceRevision: app.revision, ImageDigest: digest, BuildRecordDigest: app.recordSHA256, Provider: provider}
		}
		konfluxFolder, konfluxDigest := konfluxImage(t, caBytes, recorded)
		for _, image := range []struct {
			provider, folder, digest string
		}{
			{delivery.GitHubActions, filepath.Join(hosted.folder, "oci"), "sha256:" + hosted.manifest},
			{delivery.Konflux, konfluxFolder, konfluxDigest},
		} {
			if err := candidate.ExecutableMatch(image.folder, record)(context.Background(), candidateOf(image.provider, image.digest)); err != nil {
				t.Errorf("the %s image gave %v, want a pass", image.provider, err)
			}
		}
		// A copy of each image, in which one byte of the executable is changed.
		changed := changedExecutable(t, executable)
		recordedDigest := fileSHA256(t, executable)
		changedFile := filepath.Join(t.TempDir(), "changed")
		if err := os.WriteFile(changedFile, changed, 0600); err != nil {
			t.Fatal(err)
		}
		foundDigest := fileSHA256(t, changedFile)
		hostedCopy, hostedCopyDigest := writeImageLayout(t, v1.Config{User: "65532:65532", Entrypoint: []string{"/service"}},
			imageLayer(t, layerFile{"etc/ssl/certs/ca-certificates.crt", 0444, caBytes}, layerFile{"service", 0555, changed}))
		konfluxCopy, konfluxCopyDigest := konfluxImage(t, caBytes, changed)
		for _, image := range []struct {
			provider, folder, digest string
		}{
			{delivery.GitHubActions, hostedCopy, hostedCopyDigest},
			{delivery.Konflux, konfluxCopy, konfluxCopyDigest},
		} {
			err := candidate.ExecutableMatch(image.folder, record)(context.Background(), candidateOf(image.provider, image.digest))
			if err == nil || !strings.Contains(err.Error(), "recorded "+recordedDigest) || !strings.Contains(err.Error(), "found "+foundDigest) {
				t.Errorf("the changed copy of the %s image gave %v, want a refusal that names the recorded digest %s and the found digest %s", image.provider, err, recordedDigest, foundDigest)
			}
		}
	})
}
