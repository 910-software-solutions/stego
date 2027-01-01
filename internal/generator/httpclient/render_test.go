package httpclient

import (
	"bytes"
	"context"
	_ "embed"
	"fmt"
	"github.com/910-software-solutions/stego/internal/gen"
	"github.com/910-software-solutions/stego/internal/localtest"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"
)

//go:embed testdata/isolation_test.go
var isolationTests []byte

//go:embed testdata/options_test.go
var optionTests []byte

//go:embed testdata/key_test.go
var keyTests []byte

//go:embed testdata/trust_test.go
var trustTests []byte

//go:embed testdata/cause_test.go
var causeTests []byte

func TestStreamRequestIsolation(t *testing.T) { testStreams(t, false) }
func TestStreamLimitOptions(t *testing.T)     { testStreams(t, true) }

func testStreams(t *testing.T, options bool) {
	t.Helper()
	file, err := Render("client", "", FollowLinks)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	files := map[string][]byte{"go.mod": []byte("module example.com/stream-test\ngo 1.26.12\n"), "client.go": file.Bytes(), "isolation_test.go": isolationTests}
	pattern := "^(TestStreamRequestIsolation|TestStreamCallbackOwnsItsSlot)$"
	if options {
		files["options_test.go"] = optionTests
		pattern = "^(TestStreamLimitOptions|TestConfiguredStreamLimitEnforced)$"
	}
	for name, data := range files {
		if err := os.WriteFile(filepath.Join(dir, name), data, 0644); err != nil {
			t.Fatal(err)
		}
	}
	// The module cache is filled once, before the time limit of the command starts.
	localtest.RequireModules(t)
	// The test binaries compile before the time limit of the run starts.
	localtest.CompileTests(t, dir, localtest.GoEnv(), "-race", "-mod=readonly")
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "go", "test", "-v", "-race", "-count=1", "-mod=readonly", "-timeout=30s", "-run="+pattern, "./...")
	cmd.Dir = dir
	cmd.Env = localtest.GoEnv()
	output, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("generated stream limits: %v\n%s", err, output)
	}
	t.Logf("%s", output)
}

func TestIdempotencyKeyClients(t *testing.T) {
	t.Run("ST-SUP-RC02-OC07-T02 Only the clients of the API proxy, of the CLI and of the Go SDK send Idempotency-Key; the other HTTPS clients refuse it", func(t *testing.T) {
		for _, kind := range []string{"other", "proxy", "cli", "sdk"} {
			var file gen.File
			var err error
			switch kind {
			case "other":
				file, err = Render("client", "", FollowLinks)
			case "proxy":
				file, err = RenderProxy("client", "", 0, FollowLinks)
			case "cli":
				file, err = RenderCLI("client", "")
			case "sdk":
				file, err = RenderSDK("client", "")
			}
			if err != nil {
				t.Fatal(err)
			}
			dir := t.TempDir()
			files := map[string][]byte{"go.mod": []byte("module example.com/key-test\ngo 1.26.12\n"), "client.go": file.Bytes(), "isolation_test.go": isolationTests,
				"key_test.go": keyTests, "mode_test.go": []byte(fmt.Sprintf("package client\nconst keyClient = %t\nconst keyWritesOnly = %t\n", kind != "other", kind == "cli" || kind == "sdk"))}
			for name, data := range files {
				if err := os.WriteFile(filepath.Join(dir, name), data, 0644); err != nil {
					t.Fatal(err)
				}
			}
			cmd := exec.Command("go", "test", "-count=1", "-mod=readonly", "-run=^TestIdempotencyKeyHeader$", "./...")
			cmd.Dir = dir
			cmd.Env = localtest.GoEnv()
			if output, err := cmd.CombinedOutput(); err != nil {
				t.Fatalf("the %s client: %v\n%s", kind, err, output)
			}
		}
	})
}

func TestUntrustedServiceCertificate(t *testing.T) {
	t.Run("ST-SUP-RC04-OC31-T03 A refused service certificate is ErrUntrusted and not a transport failure, so the CLI does not send a write again", func(t *testing.T) {
		runTrustTest(t, "TestUntrustedServiceCertificate")
	})
}

func TestServiceTLSAlert(t *testing.T) {
	t.Run("ST-SUP-RC04-OC31-T04 A TLS alert from the service is ErrUntrusted and not a transport failure, so the CLI does not send a write again", func(t *testing.T) {
		runTrustTest(t, "TestServiceTLSAlert")
	})
}

func TestServiceTLSAlertReused(t *testing.T) {
	t.Run("ST-SUP-RC04-OC31-T05 A TLS alert on a reused connection, or one that is not a handshake or certificate alert, is ErrTransport, so the CLI does not tell a write not done", func(t *testing.T) {
		runTrustTest(t, "TestServiceTLSAlertReused")
	})
}

func TestNotSent(t *testing.T) {
	t.Run("ST-SUP-RC02-OC64-T04 Only a request that got no place and no connection is ErrNotSent", func(t *testing.T) {
		runTrustTest(t, "TestNotSent")
	})
}

func TestRequestCause(t *testing.T) {
	t.Run("ST-SUP-RP14-LC26-T17 Only the client of the browser backend keeps the cause of a failed request, and its text stays fixed", func(t *testing.T) {
		file, err := RenderProxy("client", "", 0, FollowLinks)
		if err != nil {
			t.Fatal(err)
		}
		runClientTest(t, file, "cause_test.go", causeTests, "TestRequestCause")
		for name, render := range map[string]func(string, string) (gen.File, error){"CLI": RenderCLI, "SDK": RenderSDK,
			"service": func(namespace, tracing string) (gen.File, error) { return Render(namespace, tracing, FollowLinks) }} {
			other, err := render("client", "")
			if err != nil {
				t.Fatal(err)
			}
			if bytes.Contains(other.Bytes(), []byte("requestError")) {
				t.Errorf("the client of the %s keeps causes too, so its component needs a new version", name)
			}
		}
	})
}

// runTrustTest runs the test name of testdata/trust_test.go in a module that holds the client of RenderCLI.
func runTrustTest(t *testing.T, name string) {
	t.Helper()
	file, err := RenderCLI("client", "")
	if err != nil {
		t.Fatal(err)
	}
	runClientTest(t, file, "trust_test.go", trustTests, name)
}

// runClientTest runs the test name of the file source, with the helpers of isolation_test.go, in a module that holds
// the client file.
func runClientTest(t *testing.T, file gen.File, source string, tests []byte, name string) {
	t.Helper()
	dir := t.TempDir()
	files := map[string][]byte{"go.mod": []byte("module example.com/trust-test\ngo 1.26.12\n"), "client.go": file.Bytes(),
		"isolation_test.go": isolationTests, source: tests}
	for name, data := range files {
		if err := os.WriteFile(filepath.Join(dir, name), data, 0644); err != nil {
			t.Fatal(err)
		}
	}
	cmd := exec.Command("go", "test", "-count=1", "-mod=readonly", "-run=^"+name+"$", "./...")
	cmd.Dir = dir
	cmd.Env = localtest.GoEnv()
	if output, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("the generated client: %v\n%s", err, output)
	}
}

func TestCredentialLinkPolicy(t *testing.T) {
	t.Run("ST-SUP-RC10-OC27-T01 The client follows a credential link by default and refuses one on request", func(t *testing.T) {
		follow, err := Render("follow", "", FollowLinks)
		if err != nil {
			t.Fatal(err)
		}
		refuse, err := Render("refuse", "", RefuseLinks)
		if err != nil {
			t.Fatal(err)
		}
		fixture := `package policy
import("os";"path/filepath";"testing";"example.com/link-test/follow";"example.com/link-test/refuse")
func TestLeafSymbolicLink(t *testing.T){
 directory:=t.TempDir()
 secret:=filepath.Join(directory,"secret")
 if err:=os.WriteFile(secret,[]byte("value"),0600);err!=nil{t.Fatal(err)}
 // A Kubernetes projected Secret mount is a leaf symbolic link into "..data".
 link:=filepath.Join(directory,"projected")
 if err:=os.Symlink(secret,link);err!=nil{t.Fatal(err)}
 if data,err:=follow.ReadPrivateFile(link);err!=nil||string(data)!="value"{t.Fatal("the default refused a projected credential file",err)}
 if _,err:=refuse.ReadPrivateFile(link);err==nil{t.Fatal("the refusing client read a symbolic link")}
 if data,err:=refuse.ReadPrivateFile(secret);err!=nil||string(data)!="value"{t.Fatal("the refusing client rejected a regular file",err)}
}
`
		dir := t.TempDir()
		files := map[string][]byte{
			"go.mod":           []byte("module example.com/link-test\ngo 1.26.12\n"),
			"follow/client.go": follow.Bytes(),
			"refuse/client.go": refuse.Bytes(),
			"policy_test.go":   []byte(fixture),
		}
		for name, data := range files {
			target := filepath.Join(dir, name)
			if err := os.MkdirAll(filepath.Dir(target), 0700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(target, data, 0644); err != nil {
				t.Fatal(err)
			}
		}
		// The module cache is filled once, before the time limit of the command starts.
		localtest.RequireModules(t)
		// The test binaries compile before the time limit of the run starts.
		localtest.CompileTests(t, dir, localtest.GoEnv(), "-mod=readonly")
		ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
		defer cancel()
		cmd := exec.CommandContext(ctx, "go", "test", "-count=1", "-mod=readonly", "-timeout=30s", "./...")
		cmd.Dir = dir
		cmd.Env = localtest.GoEnv()
		if output, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("generated credential link policy: %v\n%s", err, output)
		}
	})
}

func TestCacheResponse(t *testing.T) {
	file, err := Render("client", "", FollowLinks)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	fixture := `package client
import("context";"encoding/pem";"net/http";"net/http/httptest";"os";"path/filepath";"strconv";"sync/atomic";"testing")
func TestCacheResponse(t *testing.T){
 var followed atomic.Int32
 server:=httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter,r *http.Request){
 if r.URL.Path=="/redirect-target"{followed.Add(1);return}
 code,_:=strconv.Atoi(r.URL.Path[1:]);w.Header().Set("ETag", "record-tag");w.Header().Set("Location","/redirect-target");w.WriteHeader(code)
 }));defer server.Close()
 ca:=filepath.Join(t.TempDir(),"ca.pem");if err:=os.WriteFile(ca,pem.EncodeToMemory(&pem.Block{Type:"CERTIFICATE",Bytes:server.Certificate().Raw}),0600);err!=nil{t.Fatal(err)}
 client,err:=New(Options{BaseURL:server.URL,CAFile:ca});if err!=nil{t.Fatal(err)};defer client.Close()
 for _,method:=range []string{"GET","HEAD"}{result,err:=client.Do(context.Background(),method,"/304",http.Header{"If-None-Match":{"record-tag"}},nil);if err!=nil||result.StatusCode!=304||len(result.Body)!=0||result.Header.Get("ETag")!="record-tag"{t.Fatal("cache response changed",err)}}
 for _,code:=range []string{"300","301","302","303","305","307","308"}{if _,err:=client.Do(context.Background(),"GET","/"+code,nil,nil);err==nil{t.Fatal("redirect accepted",code)}}
 if _,err:=client.Do(context.Background(),"POST","/304",nil,nil);err==nil{t.Fatal("304 accepted for a mutation")}
 if followed.Load()!=0{t.Fatal("redirect was followed")}
}
`
	for name, data := range map[string][]byte{"go.mod": []byte("module example.com/cache-test\ngo 1.26.12\n"), "client.go": file.Bytes(), "client_test.go": []byte(fixture)} {
		if err := os.WriteFile(filepath.Join(dir, name), data, 0644); err != nil {
			t.Fatal(err)
		}
	}
	// The module cache is filled once, before the time limit of the command starts.
	localtest.RequireModules(t)
	// The test binaries compile before the time limit of the run starts.
	localtest.CompileTests(t, dir, localtest.GoEnv(), "-race", "-mod=readonly")
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "go", "test", "-race", "-count=1", "-mod=readonly", "-timeout=30s", "./...")
	cmd.Dir = dir
	cmd.Env = localtest.GoEnv()
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("generated cache response: %v\n%s", err, out)
	}
}
