package compiler

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/910-software-solutions/stego/internal/localtest"
	"github.com/910-software-solutions/stego/internal/registry"
	"github.com/910-software-solutions/stego/internal/types"
)

// The proof that jwt-auth serves a provider with a fixed key and no discovery document (ST-SUP-RC11-OC32): the stego
// binary of this commit generates the test service of testdata/runtime_wiring/project twice on the runtime data
// path, once with the key file that the declaration states (public_key_file) and once with no key setting, whose
// operator gives the key URL of a local key server (STEGO_AUTHN_KEYS_URL). Both are built with the pinned Go, and
// the check of testdata/jwt_keys/check runs both binaries in turn against the local PostgreSQL server of
// localtest, a local SpiceDB container and a key server of the check at the address of the declared issuer, so a
// discovery request of either service would reach it.

// jwtKeysCheck is the check of the two generated services, which the test runs and reads back.
const jwtKeysCheck = "ST-SUP-RC11-OC32-T01 jwt-auth verifies with a fixed key file or key URL and fetches no discovery document"

// jwtKeysWiring is the part of the same test that reads the generated wiring of the two services.
const jwtKeysWiring = "ST-SUP-RC11-OC32-T01 The runtime wiring of both services states no discovery and only the declared key file"

// jwtKeysProject is the test service with the declared issuer at the address given, and the key file given when it
// is not empty.
func jwtKeysProject(t *testing.T, stego, address, keyFile string) *wiringProject {
	t.Helper()
	p := newWiringProject(t, stego, runtimeArchetype)
	stated := "  jwt-auth:\n    issuer: https://issuer.wiring.test/realms/r1\n    audience: wiring-shop\n"
	declaration := p.read("service.yaml")
	if !strings.Contains(declaration, stated) {
		t.Fatalf("the fixture declaration holds no %q", stated)
	}
	settings := "  jwt-auth:\n    issuer: https://" + address + "/realms/r1\n    audience: wiring-shop\n"
	if keyFile != "" {
		settings += "    public_key_file: " + keyFile + "\n"
	}
	p.write("service.yaml", strings.Replace(declaration, stated, settings, 1))
	return p
}

// jwtSigningKey writes a new RSA key of the test to dir: the private key, which the check signs its tokens with, and
// the public key, which the key file service names in its declaration. It gives both file names.
func jwtSigningKey(t *testing.T, dir string) (private, public string) {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	privateDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	publicDER, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	private, public = filepath.Join(dir, "signing.pem"), filepath.Join(dir, "public.pem")
	for name, block := range map[string]*pem.Block{private: {Type: "PRIVATE KEY", Bytes: privateDER}, public: {Type: "PUBLIC KEY", Bytes: publicDER}} {
		if err := os.WriteFile(name, pem.EncodeToMemory(block), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return private, public
}

func TestJWTKeySources(t *testing.T) {
	if testing.Short() {
		t.Skip("builds and runs generated services")
	}
	t.Parallel()
	postgres := "STEGO_TEST_POSTGRES_DSN=" + localtest.PostgresDSN(t)
	stego := stegoBinary(t)
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	address := fmt.Sprint(listener.Addr())
	listener.Close()
	private, public := jwtSigningKey(t, t.TempDir())

	// The key file service and the key URL service are generated and built side by side.
	file := jwtKeysProject(t, stego, address, public)
	file.qualifyFills()
	fileBinary := filepath.Join(file.dir, "bin", "service")
	fileBuilt := buildBeside(t, func() error { return file.release(fileBinary) })
	url := jwtKeysProject(t, stego, address, "")
	url.qualifyFills()
	urlBinary := filepath.Join(url.dir, "bin", "service")
	if err := url.release(urlBinary); err != nil {
		t.Fatal(err)
	}
	if err := fileBuilt(); err != nil {
		t.Fatalf("the key file service: %v", err)
	}
	t.Run(jwtKeysWiring, func(t *testing.T) {
		for name, p := range map[string]*wiringProject{"key file": file, "key URL": url} {
			wiring := p.read("out/" + RuntimeWiringNamespace + "/runtime.go")
			if strings.Contains(wiring, "Discovery: true") {
				t.Errorf("the runtime wiring of the %s service states discovery", name)
			}
			if _, err := os.Stat(filepath.Join(p.dir, "out", "internal", "auth")); !os.IsNotExist(err) {
				t.Errorf("the %s service has the jwt-auth package out/internal/auth: %v", name, err)
			}
		}
		if want := "declaredKeyFile   = " + fmt.Sprintf("%q", public); !strings.Contains(file.read("out/"+RuntimeWiringNamespace+"/runtime.go"), want) {
			t.Errorf("the runtime wiring of the key file service does not state %s", want)
		}
		if !strings.Contains(url.read("out/"+RuntimeWiringNamespace+"/runtime.go"), `declaredKeyFile   = ""`) {
			t.Error("the runtime wiring of the key URL service states a key file")
		}
	})
	// The check runs in the module of the key URL service; the two services differ only in the declared key file.
	check, err := os.ReadFile(filepath.Join("testdata", "jwt_keys", "check", "keys_test.go"))
	if err != nil {
		t.Fatal(err)
	}
	url.write("out/keyscheck/keys_test.go", string(check))
	url.goCommand("mod", "tidy")
	endpoint, key := startWiringSpiceDB(t)
	output, runErr := runTLSCheck(url.dir, "./out/keyscheck", localtest.GoEnv(wiringPath(), postgres, "STEGO_TEST_SPICEDB="+endpoint, "STEGO_TEST_SPICEDB_KEY="+key,
		"STEGO_KEYS_FILE_BINARY="+fileBinary, "STEGO_KEYS_URL_BINARY="+urlBinary, "STEGO_KEYS_ADDRESS="+address, "STEGO_KEYS_SIGNING_KEY="+private),
		"-test.count=1", "-test.timeout=240s", "-test.v", "-test.run", "^TestKeys$")
	t.Run(jwtKeysCheck, func(t *testing.T) {
		if !strings.Contains(string(output), "--- PASS: TestKeys/"+strings.ReplaceAll(jwtKeysCheck, " ", "_")+" ") {
			t.Fatalf("the check ST-SUP-RC11-OC32-T01 of the generated services did not run and pass (go test: %v):\n%s", runErr, output)
		}
	})
}

func TestJWTKeyIDWiring(t *testing.T) {
	t.Run("ST-SUP-RP13-LC19-T04 The runtime wiring passes the declared key_id of jwt-auth, and refuses it with no public key file", func(t *testing.T) {
		declare := func(settings map[string]any) (runtimeWiringData, error) {
			component := &registry.Component{Name: jwtAuthComponent, Provides: []registry.Port{{Name: "auth-provider"}}}
			in := runtimeWiringInput{Names: []string{jwtAuthComponent}, Components: map[string]*registry.Component{jwtAuthComponent: component},
				Service: &types.ServiceDeclaration{Overrides: map[string]any{jwtAuthComponent: settings}}}
			var data runtimeWiringData
			err := declaredAuthentication(in, &data)
			return data, err
		}
		data, err := declare(map[string]any{"public_key_file": "/etc/keys/public.pem", "key_id": "declared-k7"})
		if err != nil || data.KeyFile != "/etc/keys/public.pem" || data.KeyID != "declared-k7" {
			t.Fatalf("the declared key file and key ID give %q, %q, %v", data.KeyFile, data.KeyID, err)
		}
		source, err := renderRuntimeWiring(data)
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(string(source), `KeyFile: declaredKeyFile, KeyID: "declared-k7",`) {
			t.Errorf("the runtime wiring does not pass the declared key ID to service.Auth:\n%s", source)
		}
		plain, err := renderRuntimeWiring(runtimeWiringData{KeyFile: "/etc/keys/public.pem"})
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(plain), "KeyID") {
			t.Error("the runtime wiring of a service with no key_id states a key ID")
		}
		for name, settings := range map[string]map[string]any{
			"a key_id with no public key file": {"key_id": "declared-k7"},
			"a key_id that is not text":        {"public_key_file": "/etc/keys/public.pem", "key_id": 7},
		} {
			if _, err := declare(settings); err == nil {
				t.Errorf("%s was accepted", name)
			}
		}
	})
}
