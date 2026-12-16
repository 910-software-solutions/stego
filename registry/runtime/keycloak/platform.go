package keycloak

import (
	"context"
	"net/http"

	"github.com/910-software-solutions/stego/registry/runtime/httpclient"
	"github.com/910-software-solutions/stego/registry/runtime/jwtauth"
)

// HTTPSPlatform is the Platform of a service: the HTTPS client of the runtime library (registry/runtime/httpclient)
// to the Keycloak server, with the policy of a service (a CA file that may be a symbolic link, no Idempotency-Key
// header, no redirect), its private credential file read, and the JWT verifier of the runtime library
// (registry/runtime/jwtauth) for a service-account token. Trace, when it is not nil, observes each provider request,
// such as TraceClientHTTP of the telemetry runtime (registry/runtime/tracing); the zero value observes nothing. It is
// the platform that the client.go of keycloak-provider gave before 2.0.0.
type HTTPSPlatform struct {
	Trace httpclient.Tracer
}

// Connect opens the HTTPS client of the server URL, trusting the certificates of the CA file.
func (p HTTPSPlatform) Connect(serverURL, caFile string) (Transport, error) {
	client, err := httpclient.New(httpclient.Options{BaseURL: serverURL, CAFile: caFile, Trace: p.Trace})
	if err != nil {
		return nil, err
	}
	return httpsTransport{client}, nil
}

// ReadPrivateFile reads a bounded regular credential file that only its owner can read and write, through a symbolic
// link too, as a Kubernetes projected Secret mount is one.
func (HTTPSPlatform) ReadPrivateFile(name string) ([]byte, error) {
	return httpclient.ReadPrivateFile(name)
}

// VerifyToken checks a signed token with the JWKS document keys through the JWT verifier of the runtime library.
func (HTTPSPlatform) VerifyToken(issuer, audience, token string, keys []byte) error {
	_, err := jwtauth.VerifyWithJWKS(jwtauth.Config{Issuer: issuer, Audience: audience}, token, keys)
	return err
}

// httpsTransport is the Transport of the HTTPS client.
type httpsTransport struct{ client *httpclient.Client }

func (t httpsTransport) Do(ctx context.Context, method, relative string, headers http.Header, body []byte) (Response, error) {
	response, err := t.client.Do(ctx, method, relative, headers, body)
	return Response{StatusCode: response.StatusCode, Body: response.Body}, err
}

func (t httpsTransport) Close() { t.client.Close() }
