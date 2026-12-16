package jwtauth

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"sync"
	"time"
)

// JWKSConfig fixes trust and an operator-selected key source. File takes
// precedence over URL. CAFile adds a private CA to the system trust roots.
// Trace, when it is not nil, observes each key refresh with its source class
// (file or https) and its fixed outcome, such as TraceAuthKeyRefresh of the
// telemetry runtime; nil observes nothing.
type JWKSConfig struct {
	Trust  Config
	URL    string
	File   string
	CAFile string
	Trace  KeyTrace
}

// KeyTrace observes one key refresh: it gives the context of the refresh and a
// function that ends the observation with the outcome success, failure,
// deadline, canceled or aborted. It gets no address, key, token or error text.
type KeyTrace func(ctx context.Context, source string) (context.Context, func(outcome string))

func (v *JWKSVerifier) beginKeyRefresh(ctx context.Context, source string) (context.Context, func(string)) {
	if v.config.Trace == nil {
		return ctx, func(string) {}
	}
	return v.config.Trace(ctx, source)
}

// JWKSVerifier caches verified keys. Requests refresh the cache after five
// minutes or on an unknown key, at most once per thirty seconds. A failed
// refresh can retain known keys for at most fifteen minutes after the last
// successful load. No background refresh task or global client is installed.
type JWKSVerifier struct {
	config     JWKSConfig
	client     *http.Client
	transport  *http.Transport
	mu         sync.RWMutex
	keys       map[string]*Verifier
	loaded     time.Time
	attempted  time.Time
	refreshing bool
	closed     bool
	stop       context.Context
	cancel     context.CancelFunc
	now        func() time.Time
}

func NewJWKSVerifier(ctx context.Context, config JWKSConfig) (*JWKSVerifier, error) {
	if ctx == nil {
		return nil, errors.New("authentication requires a context")
	}
	if _, err := validateTrust(config.Trust); err != nil {
		return nil, err
	}
	if config.File == "" {
		u, err := url.Parse(config.URL)
		if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.Fragment != "" || u.RawQuery != "" {
			return nil, errors.New("authentication key source must be an HTTPS URL")
		}
	}
	roots, err := x509.SystemCertPool()
	if err != nil {
		return nil, errors.New("cannot load authentication trust roots")
	}
	if config.CAFile != "" {
		data, err := readKeySourceFile(config.CAFile)
		if err != nil || !roots.AppendCertsFromPEM(data) {
			return nil, errors.New("invalid authentication trust roots")
		}
	}
	transport := &http.Transport{
		Proxy:               nil,
		DialContext:         (&net.Dialer{Timeout: 3 * time.Second, KeepAlive: 30 * time.Second}).DialContext,
		TLSClientConfig:     &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: roots},
		TLSHandshakeTimeout: 3 * time.Second, ResponseHeaderTimeout: 3 * time.Second,
		MaxResponseHeaderBytes: 8192, MaxConnsPerHost: 1, MaxIdleConns: 1, MaxIdleConnsPerHost: 1,
		IdleConnTimeout: 30 * time.Second, DisableCompression: true,
	}
	stop, cancel := context.WithCancel(context.Background())
	v := &JWKSVerifier{config: config, transport: transport, stop: stop, cancel: cancel, now: time.Now}
	v.client = &http.Client{Transport: transport, Timeout: 5 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error {
		return errors.New("authentication key redirects are not allowed")
	}}
	if err := v.refresh(ctx, true); err != nil {
		v.Stop()
		return nil, err
	}
	return v, nil
}

func readKeySourceFile(name string) ([]byte, error) {
	failure := errors.New("cannot read authentication key file")
	info, err := os.Stat(name)
	if err != nil || !info.Mode().IsRegular() || info.Size() > maxKeyFileBytes {
		return nil, failure
	}
	f, err := os.Open(name)
	if err != nil {
		return nil, failure
	}
	defer f.Close()
	info, err = f.Stat()
	if err != nil || !info.Mode().IsRegular() {
		return nil, failure
	}
	data, err := io.ReadAll(io.LimitReader(f, maxKeyFileBytes+1))
	if err != nil || len(data) > maxKeyFileBytes {
		return nil, failure
	}
	return data, nil
}

func (v *JWKSVerifier) read(ctx context.Context) ([]byte, error) {
	if v.config.File != "" {
		return readKeySourceFile(v.config.File)
	}
	failure := errors.New("cannot load authentication keys")
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, v.config.URL, nil)
	if err != nil {
		return nil, failure
	}
	req.Header.Set("Accept", "application/json")
	response, err := v.client.Do(req)
	if err != nil {
		return nil, failure
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK || response.ContentLength > maxKeyFileBytes {
		return nil, failure
	}
	data, err := io.ReadAll(io.LimitReader(response.Body, maxKeyFileBytes+1))
	if err != nil || len(data) > maxKeyFileBytes {
		return nil, failure
	}
	return data, nil
}

func (v *JWKSVerifier) refresh(ctx context.Context, initial bool) error {
	failure := errors.New("cannot refresh authentication keys")
	v.mu.Lock()
	if v.closed || v.refreshing || (!initial && v.now().Sub(v.attempted) < 30*time.Second) {
		v.mu.Unlock()
		return failure
	}
	v.refreshing = true
	v.attempted = v.now()
	v.mu.Unlock()
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	stop := context.AfterFunc(v.stop, cancel)
	defer func() { stop(); cancel() }()
	source := "https"
	if v.config.File != "" {
		source = "file"
	}
	ctx, finish := v.beginKeyRefresh(ctx, source)
	outcome := "aborted"
	defer func() { finish(outcome) }()
	data, err := v.read(ctx)
	var keys map[string]*Verifier
	if err == nil {
		keys, err = compileJWKS(v.config.Trust, data)
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	v.refreshing = false
	if err != nil || ctx.Err() != nil || v.closed {
		outcome = "failure"
		if errors.Is(ctx.Err(), context.DeadlineExceeded) {
			outcome = "deadline"
		} else if errors.Is(ctx.Err(), context.Canceled) {
			outcome = "canceled"
		}
		return failure
	}
	outcome = "success"
	v.keys = keys
	v.loaded = v.now()
	return nil
}

func (v *JWKSVerifier) Verify(ctx context.Context, raw string) (Identity, error) {
	failure := errors.New("invalid authentication token")
	if v == nil || v.now == nil || ctx == nil || ctx.Err() != nil {
		return Identity{}, failure
	}
	id, err := tokenKeyID(raw)
	if err != nil {
		return Identity{}, failure
	}
	v.mu.RLock()
	if v.closed {
		v.mu.RUnlock()
		return Identity{}, failure
	}
	stale := v.now().Sub(v.loaded) >= 5*time.Minute
	unknown := v.keys[id] == nil
	v.mu.RUnlock()
	if stale || unknown {
		_ = v.refresh(ctx, false)
	}
	v.mu.RLock()
	key := v.keys[id]
	valid := !v.closed && v.now().Sub(v.loaded) < 15*time.Minute
	v.mu.RUnlock()
	if !valid || key == nil || ctx.Err() != nil {
		return Identity{}, failure
	}
	return key.Verify(raw)
}

// Stop cancels key retrieval and rejects later verification. Repeat calls are safe.
func (v *JWKSVerifier) Stop() {
	if v == nil {
		return
	}
	v.mu.Lock()
	v.closed = true
	v.keys = nil
	if v.cancel != nil {
		v.cancel()
	}
	v.mu.Unlock()
	if v.transport != nil {
		v.transport.CloseIdleConnections()
	}
}
