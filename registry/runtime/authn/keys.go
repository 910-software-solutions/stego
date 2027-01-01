package authn

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/codes"
	"go.opentelemetry.io/otel/trace"
	"go.opentelemetry.io/otel/trace/noop"

	"github.com/910-software-solutions/stego/registry/runtime/health"
)

// The bounds of the key set (ST-SUP-RP13-LC04, LC07, LC09, LC10).
const (
	// MaxDocumentBytes is the largest key document that the key set reads.
	MaxDocumentBytes = 64 << 10
	// MaxKeys is the most keys that a key document may hold.
	MaxKeys = 32
	// ECCoordinateBytes is the size of each coordinate of a P-256 key of ES256 (ST-SUP-RP13-LC22).
	ECCoordinateBytes = 32
	// MinKeyBits and MaxKeyBits bound the size of an RSA key.
	MinKeyBits = 2048
	MaxKeyBits = 8192
	// Cooldown is the least time between two key loads.
	Cooldown = 30 * time.Second
	// MaxAge is the longest refresh age of a key document: the age of the last load at which a token of a known key
	// ID waits for a load of the key set (ST-SUP-RP13-LC23). A response with no max-age, and a file, have it.
	MaxAge = 5 * time.Minute
	// MinAge is the shortest refresh age, which a response with no-store, no-cache or a lower max-age gets.
	MinAge = time.Minute
	// OutageWindow is the time after the last successful load after which the key set denies every token.
	OutageWindow = 15 * time.Minute
	// LoadTimeout is the deadline of one key load.
	LoadTimeout = 5 * time.Second
)

// ErrKeys is the error of a key document or a key source that the key set refuses. The text of each refusal is
// fixed and holds no key ID, key document, source URL, file path or provider text (ST-SUP-RP13-LC12).
var ErrKeys = errors.New("authn: keys refused")

// ErrDiscovery is the error of a discovery document that the key set refuses at start; errors.Is(err, ErrKeys)
// holds for it too (ST-SUP-RP13-LC21).
var ErrDiscovery = errors.New("authn: discovery document refused")

type keyFault string

func (k keyFault) Error() string        { return "authn: keys refused: " + string(k) }
func (k keyFault) Is(target error) bool { return target == ErrKeys }

// The fault classes of a key source that the key set refuses at start, which the failure record of the process names
// with the object and a fixed remedy, texts with no key, URL, path or provider text (ST-SUP-RP14-LC05; walkthrough 23).
const (
	KeysLoadFault      = "authn.keys.load"
	KeysFileFault      = "authn.keys.file"
	KeysPEMFault       = "authn.keys.pem"
	KeysDocumentFault  = "authn.keys.document"
	KeysDiscoveryFault = "authn.discovery"
)

// FaultClass gives the fault class of the refusal: the load of the key document from its URL, the file of the key
// document, the PEM file of the key, or the key document itself.
func (k keyFault) FaultClass() string {
	switch k {
	case errLoad:
		return KeysLoadFault
	case errFile:
		return KeysFileFault
	case errPEM:
		return KeysPEMFault
	}
	return KeysDocumentFault
}

// FaultObject gives the object of the refusal, a fixed name.
func (k keyFault) FaultObject() string {
	switch k {
	case errLoad:
		return "key_document_url"
	case errFile:
		return "key_document_file"
	case errPEM:
		return "key_pem_file"
	}
	return "key_document"
}

// FaultRemedy gives what to do, a fixed text for each fault class.
func (k keyFault) FaultRemedy() string {
	switch k {
	case errLoad:
		return "the service cannot load the key document from STEGO_AUTHN_KEYS_URL or from the jwks_uri of the issuer: check that the URL answers 200 over verified TLS with no redirect, and that STEGO_AUTHN_CA_FILE holds its certificate authority when it is not a public one; then start the service again"
	case errFile:
		return "the service cannot read the key document file of STEGO_AUTHN_KEYS_FILE: check that the file is mounted, is a regular file and that the service may read it; then start the service again"
	case errPEM:
		return "the PEM file of the key holds no single RSA public key of 2048 bits or more: write the public key of the issuer in PEM form to the file, then start the service again"
	}
	return "the key document is refused, such as one that is not a JSON key set, has no RSA or EC signing key, or has a key ID twice: give the key set of the issuer, then start the service again"
}

// loadError is a load of a key document or of a discovery document that got no usable answer: its fault is errLoad or
// errDiscovery, whose text, fault class, object and remedy it gives. transient tells an outage that ends by itself:
// a network error, a time limit, or an answer 429 or 5xx (health.Transient, retryStatus). A start waits for it and
// stops for each other cause, such as a refused certificate or an answer 404. It holds no text of the provider.
type loadError struct {
	error
	transient bool
	cause     string
}

func (e *loadError) Unwrap() error { return e.error }

// Transient tells whether the outage ends by itself.
func (e *loadError) Transient() bool { return e.transient }

// CauseClass gives the fixed class of the cause: unavailable for an outage, certificate_refused, or refused for an
// answer of the provider that is no key document.
func (e *loadError) CauseClass() string { return e.cause }

// FaultRemedy gives what to do: for an outage a fixed text that tells that the service waits, and else the remedy of
// the fault class.
func (e *loadError) FaultRemedy() string {
	if e.transient {
		return "the provider of the keys is away; the service waits, not ready, and tries again. When it does not pass, check that STEGO_AUTHN_KEYS_URL or the discovery document of STEGO_AUTHN_ISSUER answers over verified TLS"
	}
	var remedied interface{ FaultRemedy() string }
	if errors.As(e.error, &remedied) {
		return remedied.FaultRemedy()
	}
	return ""
}

// loadFailure gives the loadError of a request that got no answer.
func loadFailure(err error) error {
	var certificate *tls.CertificateVerificationError
	switch {
	case errors.As(err, &certificate):
		return &loadError{error: errLoad, cause: "certificate_refused"}
	case health.Transient(err):
		return &loadError{error: errLoad, transient: true, cause: "unavailable"}
	}
	return &loadError{error: errLoad, cause: "refused"}
}

// retryStatus tells whether the status of an answer is one of a provider that cannot serve now: 429 and each 5xx but
// 501, which tells that the server does not know the call.
func retryStatus(status int) bool {
	return status == http.StatusTooManyRequests || status >= 500 && status != http.StatusNotImplemented
}

type discoveryFault string

func (d discoveryFault) Error() string        { return "authn: keys refused: " + string(d) }
func (d discoveryFault) Is(target error) bool { return target == ErrKeys || target == ErrDiscovery }

// FaultClass gives the fault class of a refused discovery document.
func (d discoveryFault) FaultClass() string { return KeysDiscoveryFault }

// FaultObject gives the object of a refused discovery document.
func (d discoveryFault) FaultObject() string { return "discovery_document" }

// FaultRemedy gives what to do with a refused discovery document, a fixed text.
func (d discoveryFault) FaultRemedy() string {
	return "the discovery document of the sign-in provider is refused or cannot be loaded: check that <issuer>/.well-known/openid-configuration answers over verified TLS, that its issuer is the one of STEGO_AUTHN_ISSUER or of the entry in STEGO_SIGN_IN_PROVIDERS_FILE, byte for byte, and that its jwks_uri is an HTTPS URL; then start the service again"
}

const (
	errDocumentSize = keyFault("document size")
	errDocumentJSON = keyFault("document JSON")
	errKeyCount     = keyFault("key count")
	errDocumentKID  = keyFault("key ID")
	errKeySize      = keyFault("key size")
	errExponent     = keyFault("key exponent")
	errNoKey        = keyFault("no signing key")
	errECKey        = keyFault("EC key")
	errLoad         = keyFault("load")
	errFile         = keyFault("file")
	errPEM          = keyFault("PEM key")
	// The refusals of a discovery document name it and hold no URL or provider text (ST-SUP-RP13-LC21).
	errDiscovery       = discoveryFault("discovery document")
	errDiscoveryIssuer = discoveryFault("discovery document issuer")
	errDiscoveryKeys   = discoveryFault("discovery document key set URL")

	errOutage    = refusal("the key set is out of date")
	errNoKeysYet = refusal("the key set has no keys yet")
)

// KeySource names where the key set loads its keys: exactly one of Issuer, URL, File and PEMFile. Generated code
// passes it from the declaration (ST-STD-RUNTIME-R05).
type KeySource struct {
	// Issuer is the HTTPS issuer URL of an OpenID Connect provider. The key set loads the discovery document
	// <issuer>/.well-known/openid-configuration once at start, under the rules of URL, refuses a document whose issuer
	// is not exactly Issuer or whose jwks_uri is not an HTTPS URL, and then loads the key document from that jwks_uri
	// as it loads URL. It never loads the discovery document again (ST-SUP-RP13-LC21).
	Issuer string
	// URL is the HTTPS URL of the key document, loaded over verified TLS 1.2 or later with no redirect and no proxy.
	URL string
	// CAFile is the path of a PEM file of certificate authorities that the key set adds to the system roots for the
	// URL, or for the discovery document and the key document of the Issuer; it never replaces them
	// (ST-SUP-RP13-LC08).
	CAFile string
	// File is the path of a regular file that holds the key document.
	File string
	// PEMFile is the path of a PEM file that holds one RSA public key, read once at start. With it, Verify accepts
	// a token whatever its kid, unless KeyID is set (ST-SUP-RP13-LC19).
	PEMFile string
	// KeyID is the key ID of the one key of PEMFile, and is only for a PEMFile. Empty: the kid of a token is not
	// compared. Set: Verify accepts only a token whose kid is KeyID, byte for byte, and refuses a token with another
	// kid or with no kid with a refusal that names the key ID (ST-SUP-RP13-LC19, security review sec-86 N5).
	KeyID string
	// Late lets NewKeySet give a key set that could not load yet, for one provider of several: its failure must not stop
	// the others (ST-SUP-RP13-LC29). The first token that asks for a key loads it, under the bounds of every load, and
	// until then each token is refused with ErrKeysAway. Missing tells why there are no keys. A source that is wrong in
	// itself, such as a CA file that holds no certificate, is refused as without Late. It is only for an Issuer, a URL
	// and a File.
	Late bool
	// Tracer records one span for each key load. Nil: no telemetry.
	Tracer trace.Tracer
	// Timed, when it is not nil, gets the duration of each load of NewKeySet that passed: LoadDiscovery for the
	// discovery document of the Issuer and LoadKeyDocument for the first key document of the URL, the File or the
	// jwks_uri of the Issuer. The start of a service logs each as a stage of its own.
	Timed func(load string, took time.Duration)
}

// The loads of NewKeySet that KeySource.Timed names.
const (
	LoadDiscovery   = "discovery"
	LoadKeyDocument = "key_document"
)

// timed gives the duration since began to the Timed function of the source, when it has one.
func (k KeySource) timed(load string, began time.Time) {
	if k.Timed != nil {
		k.Timed(load, time.Since(began))
	}
}

// publicKey is one verification key and the one algorithm that it verifies: RS256 for an RSA key and ES256 for a
// P-256 key (ST-SUP-RP13-LC03, LC22).
type publicKey struct {
	alg string
	rsa *rsa.PublicKey
	ec  *ecdsa.PublicKey
}

// KeySet holds the verification keys of one key document and selects a key by its exact key ID. A key set of a
// source refreshes its cache when a token names an unknown key ID, at most one load at a time and at least Cooldown
// apart. It is safe for concurrent use. A zero KeySet denies every token.
type KeySet struct {
	mu     sync.Mutex
	ready  bool
	keys   map[string]publicKey
	single *publicKey
	// keyID is the key ID that a token must name to use single; empty compares no kid (ST-SUP-RP13-LC19).
	keyID string
	load  func(context.Context) ([]byte, time.Duration, error)
	// fresh is the refresh age of the last loaded key document (ST-SUP-RP13-LC23).
	fresh     time.Duration
	source    string
	tracer    trace.Tracer
	now       func() time.Time
	loaded    time.Time
	attempted time.Time
	// missing is the error of the last load while no load has passed.
	missing   error
	flight    chan struct{}
	closed    bool
	stop      context.Context
	cancel    context.CancelFunc
	transport *http.Transport
}

// keyOptions are the test seams of a key set: the clock, the dialer and the system roots.
type keyOptions struct {
	now   func() time.Time
	dial  func(ctx context.Context, network, address string) (net.Conn, error)
	roots func() (*x509.CertPool, error)
}

// ParseKeys gives a fixed key set of the key document, which it never refreshes (ST-SUP-RP13-LC04, LC07).
func ParseKeys(document []byte) (*KeySet, error) {
	keys, err := parseDocument(document)
	if err != nil {
		return nil, err
	}
	return &KeySet{ready: true, keys: keys, now: time.Now}, nil
}

// NewKeySet checks the source, loads the key document once and gives the key set. It refuses a URL that is not
// HTTPS (ST-SUP-RP13-LC08). Stop releases it.
func NewKeySet(ctx context.Context, source KeySource) (*KeySet, error) {
	return newKeySet(ctx, source, keyOptions{now: time.Now, roots: x509.SystemCertPool})
}

// Check refuses a source that NewKeySet refuses before it reads a file or the network: more than one source or none, a
// CA file with no URL and no issuer, and a key ID that it does not take or that has no PEM file.
func (k KeySource) Check() error {
	sources := 0
	for _, name := range []string{k.Issuer, k.URL, k.File, k.PEMFile} {
		if name != "" {
			sources++
		}
	}
	if sources != 1 {
		return setting("the key source needs exactly one of an issuer, a URL, a key document file and a PEM file")
	}
	if k.CAFile != "" && k.URL == "" && k.Issuer == "" {
		return setting("a CA file is only for a URL or an issuer")
	}
	if k.Late && k.PEMFile != "" {
		return setting("a late load is not for a PEM file")
	}
	if k.KeyID != "" && k.PEMFile == "" {
		return setting("a key ID is only for a PEM file")
	}
	if len(k.KeyID) > maxKeyIDBytes || !clean(k.KeyID) {
		return setting("the key ID is longer than 255 bytes, holds a control character or starts or ends with a space")
	}
	return nil
}

func newKeySet(ctx context.Context, source KeySource, options keyOptions) (*KeySet, error) {
	if ctx == nil {
		return nil, setting("the context is missing")
	}
	if err := source.Check(); err != nil {
		return nil, err
	}
	if source.PEMFile != "" {
		data, err := readFile(source.PEMFile)
		if err != nil {
			return nil, errPEM
		}
		key, err := parsePEM(data)
		if err != nil {
			return nil, err
		}
		return &KeySet{ready: true, single: &publicKey{alg: AlgorithmRS256, rsa: key}, keyID: source.KeyID, now: options.now}, nil
	}
	s := &KeySet{ready: true, now: options.now, tracer: source.Tracer}
	if s.tracer == nil {
		s.tracer = noop.NewTracerProvider().Tracer("")
	}
	s.stop, s.cancel = context.WithCancel(context.Background())
	if source.File != "" {
		file := source.File
		s.source = "file"
		s.load = func(context.Context) ([]byte, time.Duration, error) {
			data, err := readFile(file)
			return data, MaxAge, err
		}
	} else {
		target := source.URL
		if source.Issuer != "" {
			if issuer, err := url.Parse(source.Issuer); err != nil || issuer.RawQuery != "" || issuer.ForceQuery {
				return nil, setting("the key source is not an HTTPS URL")
			}
			target = discoveryURL(source.Issuer)
		}
		if !httpsURL(target) {
			return nil, setting("the key source is not an HTTPS URL")
		}
		client, err := s.remoteClient(source.CAFile, options)
		if err != nil {
			return nil, err
		}
		s.source = "https"
		if source.Issuer != "" {
			// The discovery document names the key document once, at start (ST-SUP-RP13-LC21).
			s.source = "discovery"
			began := time.Now()
			switch target, err = s.discover(ctx, client, source.Issuer); {
			case err == nil:
				source.timed(LoadDiscovery, began)
			case source.Late && ctx.Err() == nil:
				s.missing = err
			default:
				s.Stop()
				return nil, err
			}
		}
		s.load = func(ctx context.Context) ([]byte, time.Duration, error) {
			if target == "" {
				// The discovery document did not load at the start (Late). At most one load runs at a time, so target has
				// one writer, and the lock of refresh orders the loads.
				location, err := s.discover(ctx, client, source.Issuer)
				if err != nil {
					return nil, 0, err
				}
				target = location
			}
			return fetch(ctx, client, target)
		}
	}
	s.mu.Lock()
	s.attempted = s.now()
	s.mu.Unlock()
	if s.missing != nil {
		return s, nil
	}
	began := time.Now()
	if err := s.refresh(ctx, true); err != nil {
		if source.Late && ctx.Err() == nil {
			return s, nil
		}
		s.Stop()
		return nil, err
	}
	source.timed(LoadKeyDocument, began)
	return s, nil
}

// Missing is the error of the last load when no load has passed yet, and nil when the key set has had keys. Only a key set
// of a source with Late can have one.
func (s *KeySet) Missing() error {
	if s == nil {
		return errNotReady
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.missing
}

// without is the refusal of a token when no key with its key ID is in the cache. A cache that is empty or too old cannot
// tell that the provider has no such key. The caller holds the lock.
func (s *KeySet) without(now time.Time) error {
	switch {
	case s.loaded.IsZero():
		return errNoKeysYet
	case now.Sub(s.loaded) >= OutageWindow:
		return errOutage
	}
	return errUnknownKey
}

// httpsURL reports whether the text is an absolute HTTPS URL with a host and no user, fragment or opaque part.
func httpsURL(text string) bool {
	location, err := url.Parse(text)
	return err == nil && location.Scheme == "https" && location.Hostname() != "" && location.User == nil &&
		location.Fragment == "" && location.Opaque == "" && clean(text)
}

// remoteClient makes the HTTP client of a remote source: verified TLS 1.2 or later with the system roots and the
// certificates of the CA file added, no proxy, no redirect and bounded time and size (ST-SUP-RP13-LC08).
func (s *KeySet) remoteClient(caFile string, options keyOptions) (*http.Client, error) {
	system := options.roots
	if system == nil {
		system = x509.SystemCertPool
	}
	roots, err := system()
	if err != nil || roots == nil {
		return nil, setting("the system roots are missing")
	}
	if caFile != "" {
		data, err := readFile(caFile)
		roots = roots.Clone()
		if err != nil || !roots.AppendCertsFromPEM(data) {
			return nil, setting("the CA file is not valid")
		}
	}
	dial := (&net.Dialer{Timeout: 3 * time.Second, KeepAlive: 30 * time.Second}).DialContext
	if options.dial != nil {
		dial = options.dial
	}
	s.transport = &http.Transport{
		Proxy:                  nil,
		DialContext:            dial,
		TLSClientConfig:        &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: roots},
		TLSHandshakeTimeout:    3 * time.Second,
		ResponseHeaderTimeout:  3 * time.Second,
		MaxResponseHeaderBytes: 8 << 10,
		MaxConnsPerHost:        1,
		MaxIdleConns:           1,
		MaxIdleConnsPerHost:    1,
		IdleConnTimeout:        30 * time.Second,
		DisableCompression:     true,
	}
	return &http.Client{Transport: s.transport, Timeout: LoadTimeout,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}, nil
}

// Stop denies every later token, drops the keys and cancels a key load that runs (ST-SUP-RP13-LC11). A repeat Stop
// and a Stop of a zero KeySet are safe.
func (s *KeySet) Stop() {
	if s == nil {
		return
	}
	s.mu.Lock()
	s.closed = true
	s.keys = nil
	if s.cancel != nil {
		s.cancel()
	}
	transport := s.transport
	s.mu.Unlock()
	if transport != nil {
		transport.CloseIdleConnections()
	}
}

// lookup gives the key of the exact key ID, with no fallback to another key (ST-SUP-RP13-LC07). A key set of a PEM
// file gives its one key to a token whatever its key ID, or, with a declared key ID, only to a token that names
// that key ID (ST-SUP-RP13-LC19); a key document needs a key ID.
// A known key ID of a cache younger than half its refresh age needs no load. From half the refresh age, a known key
// ID is answered at once and starts one load unless one runs or the last attempt is less than Cooldown ago. From the
// refresh age, a known key ID waits for the one load that runs or starts, and is decided on its key document, so a
// key that the issuer removed is denied; when the load fails, or the cooldown holds it back, the cached key answers
// within OutageWindow. An unknown key ID waits for the one load that runs or starts it, under the same cooldown
// (ST-SUP-RP13-LC09, LC10, LC15, LC23).
func (s *KeySet) lookup(ctx context.Context, kid string, hasKid bool) (publicKey, error) {
	if s == nil {
		return publicKey{}, errNotReady
	}
	s.mu.Lock()
	if !s.ready || s.now == nil {
		s.mu.Unlock()
		return publicKey{}, errNotReady
	}
	if s.closed {
		s.mu.Unlock()
		return publicKey{}, errStopped
	}
	if s.single != nil {
		key, keyID := *s.single, s.keyID
		s.mu.Unlock()
		if keyID != "" && (!hasKid || kid != keyID) {
			// The key comes with the refusal: Verify checks the signature first (ST-SUP-RP13-LC19).
			return key, errDeclaredKeyID
		}
		return key, nil
	}
	if !hasKid {
		s.mu.Unlock()
		return publicKey{}, errKeyID
	}
	key, known := s.keys[kid]
	if s.load == nil {
		s.mu.Unlock()
		if !known {
			return publicKey{}, errUnknownKey
		}
		return key, nil
	}
	now := s.now()
	age := now.Sub(s.loaded)
	fresh := s.fresh
	if fresh <= 0 {
		fresh = MaxAge
	}
	if known && age < fresh/2 {
		s.mu.Unlock()
		return key, nil
	}
	cooling := now.Sub(s.attempted) < Cooldown
	if known && age < fresh {
		// From half the refresh age, the cache answers at once and one load runs beside the request.
		if s.flight == nil && !cooling {
			s.start(ctx, now)
		}
		s.mu.Unlock()
		return key, nil
	}
	if known && age < OutageWindow && s.flight == nil && cooling {
		// At the refresh age a known key ID waits for a load; when the cooldown holds the load back, as after a load
		// that failed, the cache answers within the outage window (ST-SUP-RP13-LC10, LC23).
		s.mu.Unlock()
		return key, nil
	}
	flight := s.flight
	if flight == nil {
		if cooling {
			s.mu.Unlock()
			// A known key ID is here only past the outage window.
			return publicKey{}, s.without(now)
		}
		flight = s.start(ctx, now)
	}
	s.mu.Unlock()
	select {
	case <-flight:
	case <-ctx.Done():
		return publicKey{}, errContext
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return publicKey{}, errStopped
	}
	key, known = s.keys[kid]
	if !known {
		return publicKey{}, s.without(s.now())
	}
	if s.now().Sub(s.loaded) >= OutageWindow {
		return publicKey{}, errOutage
	}
	return key, nil
}

// start starts the one load of a refresh. The caller holds the lock.
func (s *KeySet) start(ctx context.Context, now time.Time) chan struct{} {
	flight := make(chan struct{})
	s.flight = flight
	s.attempted = now
	go s.run(ctx, flight)
	return flight
}

// run is the one load of a refresh. Its deadline and cancellation come from the key set, not from the request that
// started it, so the requests that wait for it share one result.
func (s *KeySet) run(parent context.Context, flight chan struct{}) {
	_ = s.refresh(parent, false)
	s.mu.Lock()
	s.flight = nil
	s.mu.Unlock()
	close(flight)
}

// refresh loads and checks the key document and replaces the keys when it is valid. The span it records holds the
// source kind and the outcome only. The first load is also cancelled with the context of its caller.
func (s *KeySet) refresh(parent context.Context, first bool) error {
	ctx, cancel := context.WithTimeout(s.stop, LoadTimeout)
	defer cancel()
	if first {
		defer context.AfterFunc(parent, cancel)()
	}
	ctx = trace.ContextWithSpanContext(ctx, trace.SpanContextFromContext(parent))
	ctx, span := s.tracer.Start(ctx, "authn.keys.refresh", trace.WithSpanKind(trace.SpanKindClient),
		trace.WithAttributes(attribute.String("authn.keys.source", s.source)))
	data, fresh, err := s.load(ctx)
	var keys map[string]publicKey
	if err == nil {
		keys, err = parseDocument(data)
	}
	s.mu.Lock()
	switch {
	case s.closed || errors.Is(ctx.Err(), context.Canceled):
		err = errLoad
		span.SetAttributes(attribute.String("authn.keys.outcome", "canceled"))
	case errors.Is(ctx.Err(), context.DeadlineExceeded):
		err = &loadError{error: errLoad, transient: true, cause: "timeout"}
		span.SetAttributes(attribute.String("authn.keys.outcome", "deadline"))
	case err != nil:
		span.SetAttributes(attribute.String("authn.keys.outcome", "failure"))
	default:
		s.keys = keys
		s.loaded = s.now()
		s.missing = nil
		s.fresh = fresh
		span.SetAttributes(attribute.String("authn.keys.outcome", "success"))
	}
	if err != nil && s.loaded.IsZero() {
		s.missing = err
	}
	s.mu.Unlock()
	if err != nil {
		span.SetStatus(codes.Error, "")
	}
	span.End()
	return err
}

// fetch loads the key document from the URL. Every error is errLoad or a key document refusal, with no URL and no
// response text.
func fetch(ctx context.Context, client *http.Client, target string) ([]byte, time.Duration, error) {
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
	if err != nil {
		return nil, 0, errLoad
	}
	request.Header.Set("Accept", "application/json")
	response, err := client.Do(request)
	if err != nil {
		return nil, 0, loadFailure(err)
	}
	defer response.Body.Close()
	if retryStatus(response.StatusCode) {
		return nil, 0, &loadError{error: errLoad, transient: true, cause: "unavailable"}
	}
	if response.StatusCode != http.StatusOK || response.ContentLength > MaxDocumentBytes {
		return nil, 0, errLoad
	}
	data, err := io.ReadAll(io.LimitReader(response.Body, MaxDocumentBytes+1))
	if err != nil {
		return nil, 0, loadFailure(err)
	}
	if len(data) > MaxDocumentBytes {
		return nil, 0, errDocumentSize
	}
	return data, RefreshAge(response.Header.Values("Cache-Control")), nil
}

// RefreshAge gives the refresh age of a key document from the values of its Cache-Control header (ST-SUP-RP13-LC23):
// its max-age, bounded to MinAge and MaxAge; MinAge for no-store, no-cache or a max-age of 0; and MaxAge with no
// max-age or a max-age that is not a whole number.
func RefreshAge(values []string) time.Duration {
	age, found := MaxAge, false
	for _, value := range values {
		for _, directive := range strings.Split(value, ",") {
			name, argument, _ := strings.Cut(strings.TrimSpace(directive), "=")
			switch strings.ToLower(strings.TrimSpace(name)) {
			case "no-store", "no-cache":
				return MinAge
			case "max-age":
				seconds, err := strconv.ParseInt(strings.Trim(strings.TrimSpace(argument), `"`), 10, 64)
				if err == nil && seconds >= 0 && !found {
					age, found = time.Duration(min(seconds, int64(MaxAge/time.Second)))*time.Second, true
				}
			}
		}
	}
	return min(max(age, MinAge), MaxAge)
}

// readFile reads the key document from a regular file of at most MaxDocumentBytes.
func readFile(name string) ([]byte, error) {
	file, err := os.Open(name)
	if err != nil {
		return nil, errFile
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil || !info.Mode().IsRegular() {
		return nil, errFile
	}
	data, err := io.ReadAll(io.LimitReader(file, MaxDocumentBytes+1))
	if err != nil {
		return nil, errFile
	}
	if len(data) > MaxDocumentBytes {
		return nil, errDocumentSize
	}
	return data, nil
}

// parseDocument reads a key document by its exact member names, with no folding of case: at most MaxDocumentBytes,
// at most MaxKeys keys, each key ID once, each RSA signing key of MinKeyBits to MaxKeyBits with the exponent 65537,
// and each P-256 signing key a point of the curve. A key of another type, curve or use is skipped
// (ST-SUP-RP13-LC04, LC07, LC22).
func parseDocument(document []byte) (map[string]publicKey, error) {
	if len(document) == 0 || len(document) > MaxDocumentBytes {
		return nil, errDocumentSize
	}
	if checkJSON(document) != nil {
		return nil, errDocumentJSON
	}
	top, err := members(document)
	if err != nil {
		return nil, errDocumentJSON
	}
	var set []json.RawMessage
	if raw, ok := top["keys"]; !ok || len(raw) == 0 || raw[0] != '[' || json.Unmarshal(raw, &set) != nil {
		return nil, errDocumentJSON
	}
	if len(set) == 0 || len(set) > MaxKeys {
		return nil, errKeyCount
	}
	seen := make(map[string]bool, len(set))
	keys := make(map[string]publicKey, len(set))
	for _, raw := range set {
		key, err := members(raw)
		if err != nil {
			return nil, errDocumentJSON
		}
		kid, hasKid := stringMember(key, "kid")
		if _, present := key["kid"]; present {
			if !hasKid || kid == "" || len(kid) > maxKeyIDBytes || seen[kid] {
				return nil, errDocumentKID
			}
			seen[kid] = true
		}
		alg := signingKey(key)
		if alg == "" {
			continue
		}
		if !hasKid {
			return nil, errDocumentKID
		}
		public := publicKey{alg: alg}
		if alg == AlgorithmES256 {
			public.ec, err = ecKey(key)
		} else {
			public.rsa, err = rsaKey(key)
		}
		if err != nil {
			return nil, err
		}
		keys[kid] = public
	}
	if len(keys) == 0 {
		return nil, errNoKey
	}
	return keys, nil
}

// signingKey gives the one algorithm of a signing key, or empty for a key that the key set skips: RS256 for kty RSA
// and ES256 for kty EC with crv P-256, each with alg absent or that same algorithm, use sig or absent, and key_ops
// absent or exactly verify (ST-SUP-RP13-LC22).
func signingKey(key map[string]json.RawMessage) string {
	kty, ok := stringMember(key, "kty")
	if !ok {
		return ""
	}
	var alg string
	switch kty {
	case "RSA":
		alg = AlgorithmRS256
	case "EC":
		if crv, ok := stringMember(key, "crv"); !ok || crv != "P-256" {
			return ""
		}
		alg = AlgorithmES256
	default:
		return ""
	}
	if raw, present := key["alg"]; present {
		if named, ok := stringMember(key, "alg"); !ok || named != alg || len(raw) == 0 {
			return ""
		}
	}
	if _, present := key["use"]; present {
		if use, ok := stringMember(key, "use"); !ok || use != "sig" {
			return ""
		}
	}
	if raw, present := key["key_ops"]; present {
		var ops []string
		if json.Unmarshal(raw, &ops) != nil || len(ops) != 1 || ops[0] != "verify" {
			return ""
		}
	}
	return alg
}

// ecKey reads the x and y members of a P-256 key: each exactly ECCoordinateBytes of base64url, and together a point
// of the curve (ST-SUP-RP13-LC22).
func ecKey(key map[string]json.RawMessage) (*ecdsa.PublicKey, error) {
	x64, _ := stringMember(key, "x")
	y64, _ := stringMember(key, "y")
	x, errX := base64.RawURLEncoding.Strict().DecodeString(x64)
	y, errY := base64.RawURLEncoding.Strict().DecodeString(y64)
	if errX != nil || errY != nil || len(x) != ECCoordinateBytes || len(y) != ECCoordinateBytes {
		return nil, errECKey
	}
	point := append(append([]byte{4}, x...), y...)
	public, err := ecdsa.ParseUncompressedPublicKey(elliptic.P256(), point)
	if err != nil {
		return nil, errECKey
	}
	return public, nil
}

// rsaKey reads the n and e members of an RSA key within the bounds.
func rsaKey(key map[string]json.RawMessage) (*rsa.PublicKey, error) {
	e64, _ := stringMember(key, "e")
	e, err := base64.RawURLEncoding.Strict().DecodeString(e64)
	if err != nil || string(e) != "\x01\x00\x01" {
		return nil, errExponent
	}
	n64, _ := stringMember(key, "n")
	n, err := base64.RawURLEncoding.Strict().DecodeString(n64)
	if err != nil || len(n) == 0 || n[0] == 0 {
		return nil, errKeySize
	}
	return boundedKey(new(big.Int).SetBytes(n), 65537)
}

// boundedKey refuses a modulus outside MinKeyBits to MaxKeyBits, an even modulus, and an exponent other than 65537.
func boundedKey(modulus *big.Int, exponent int) (*rsa.PublicKey, error) {
	if exponent != 65537 {
		return nil, errExponent
	}
	if bits := modulus.BitLen(); bits < MinKeyBits || bits > MaxKeyBits || modulus.Bit(0) == 0 {
		return nil, errKeySize
	}
	return &rsa.PublicKey{N: modulus, E: exponent}, nil
}

// parsePEM reads one PEM block of an RSA public key, PUBLIC KEY or RSA PUBLIC KEY, with nothing after it.
func parsePEM(data []byte) (*rsa.PublicKey, error) {
	block, rest := pem.Decode(data)
	if block == nil || len(block.Headers) != 0 || len(bytes.TrimSpace(rest)) != 0 {
		return nil, errPEM
	}
	var public *rsa.PublicKey
	switch block.Type {
	case "PUBLIC KEY":
		key, err := x509.ParsePKIXPublicKey(block.Bytes)
		if err != nil {
			return nil, errPEM
		}
		rsaKey, ok := key.(*rsa.PublicKey)
		if !ok {
			return nil, errPEM
		}
		public = rsaKey
	case "RSA PUBLIC KEY":
		key, err := x509.ParsePKCS1PublicKey(block.Bytes)
		if err != nil {
			return nil, errPEM
		}
		public = key
	default:
		return nil, errPEM
	}
	return boundedKey(new(big.Int).Set(public.N), public.E)
}
