package objecttest

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/910-software-solutions/stego/registry/runtime/internal/pgtest"
)

// Image is the pinned S3-compatible server of the tests: chrislusf/seaweedfs:4.59, by the digest of its multi-platform
// index. It answers each call that the package objectstore uses, with old versions, their end by a rule, object lock
// and conditional writes.
const Image = "docker.io/chrislusf/seaweedfs:4.59@sha256:99e4fa17c0e5e449e75faa67957a6216b4c342f9c5ab868474c25d5f028c3aef"

// realStart is the time that the container has to pull its image and become ready.
const realStart = 3 * time.Minute

// Real is a running server of Image: its address with no bucket, and what a client needs to reach it.
type Real struct{ URL, CAFile, CredentialFile string }

// StartReal gives a server of Image for one test, which the cleanup of the test removes. The container runs with podman
// when podman can start it, else with docker, with no privilege and no capability, as a user that is not root, with a
// read-only root file system, 1 GiB of memory, one CPU and 256 processes, its data on a tmpfs and its port on
// 127.0.0.1 only. The TestMain of the package calls pgtest.Main, which removes the container also when the test binary
// is killed.
func StartReal(t *testing.T) *Real {
	t.Helper()
	dir := t.TempDir()
	r := &Real{CAFile: filepath.Join(dir, "cert.pem"), CredentialFile: filepath.Join(dir, "credential")}
	cert, key := certificate(t)
	config := `{"identities":[{"name":"test","credentials":[{"accessKey":"` + KeyID + `","secretKey":"` + Secret + `"}],"actions":["Admin","Read","Write","List"]}]}`
	for name, file := range map[string]struct {
		text string
		mode os.FileMode
	}{"cert.pem": {cert, 0o644}, "key.pem": {key, 0o644}, "s3.json": {config, 0o644}, "credential": {KeyID + ":" + Secret, 0o600}} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(file.text), file.mode); err != nil {
			t.Fatal(err)
		}
	}
	var failed []string
	for _, tool := range []string{"podman", "docker"} {
		path, err := exec.LookPath(tool)
		if err != nil {
			continue
		}
		if err := r.run(t, path, dir); err == nil {
			return r
		} else {
			failed = append(failed, err.Error())
		}
	}
	if len(failed) == 0 {
		if os.Getenv(pgtest.NoContainersVariable) == "1" {
			t.Skip("objecttest: neither podman nor docker is on PATH (" + pgtest.NoContainersVariable + "=1)")
		}
		failed = []string{"neither podman nor docker is on PATH"}
	}
	t.Fatal("objecttest: start the object store: " + strings.Join(failed, "; then: "))
	return nil
}

func (r *Real) run(t *testing.T, tool, dir string) error {
	ctx, cancel := context.WithTimeout(context.Background(), realStart)
	defer cancel()
	name := "stego-objecttest-" + pgtest.Suffix()
	pgtest.Reap(tool, name)
	out, err := exec.CommandContext(ctx, tool, "run", "--detach", "--name", name, // #nosec G204 -- a test starts its own container.
		"--memory", "1g", "--cpus", "1", "--pids-limit", "256", "--security-opt", "no-new-privileges", "--cap-drop", "ALL", "--read-only", "--user", "1000:1000",
		"--tmpfs", "/data:rw,size=256m,mode=1777", "--tmpfs", "/tmp:rw,size=64m,mode=1777", "--env", "HOME=/tmp", "--volume", dir+":/etc/objecttest:ro,z", "--publish", "127.0.0.1::8333",
		"--entrypoint", "weed", Image, "server", "-dir=/data", "-ip=127.0.0.1", "-ip.bind=0.0.0.0", "-master.volumeSizeLimitMB=32", "-volume.max=8", "-s3",
		"-s3.config=/etc/objecttest/s3.json", "-s3.cert.file=/etc/objecttest/cert.pem", "-s3.key.file=/etc/objecttest/key.pem").CombinedOutput()
	if err != nil {
		return fmt.Errorf("%w: %s", err, out)
	}
	t.Cleanup(func() { _ = exec.Command(tool, "rm", "--force", name).Run() })      // #nosec G204 -- as above.
	port, err := exec.CommandContext(ctx, tool, "port", name, "8333/tcp").Output() // #nosec G204 -- as above.
	if err != nil {
		return fmt.Errorf("read the port: %w", err)
	}
	address, _, _ := strings.Cut(strings.TrimSpace(string(port)), "\n")
	r.URL = "https://" + address
	roots := x509.NewCertPool()
	pemText, err := os.ReadFile(r.CAFile)
	if err != nil {
		return err
	}
	roots.AppendCertsFromPEM(pemText)
	client := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS13}}}
	defer client.CloseIdleConnections()
	for {
		// A request with no signature is refused as soon as the server and its store of names answer.
		if answer, err := client.Get(r.URL + "/"); err == nil {
			answer.Body.Close()
			if answer.StatusCode == http.StatusForbidden {
				return nil
			}
		}
		select {
		case <-ctx.Done():
			logs, _ := exec.Command(tool, "logs", "--tail", "20", name).CombinedOutput() // #nosec G204 -- as above.
			return fmt.Errorf("the server did not answer: %s", logs)
		case <-time.After(200 * time.Millisecond):
		}
	}
}

// certificate gives a certificate of 127.0.0.1 that signs itself, and its key.
func certificate(t *testing.T) (cert, key string) {
	t.Helper()
	private, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "objecttest"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour),
		IPAddresses: []net.IP{net.IPv4(127, 0, 0, 1)}, IsCA: true, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &private.PublicKey, private)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(private)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})), string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}))
}
