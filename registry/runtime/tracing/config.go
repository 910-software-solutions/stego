package tracing

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"io"
	"math"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/910-software-solutions/stego/registry/runtime/internal/badsetting"
)

const telemetryTokenSetting = "STEGO_OTEL_TOKEN_FILE"

type exportSettings struct {
	origin                                *url.URL
	service, endpoint, certificate, token string
	ratio                                 float64
	interval                              time.Duration
	metrics, logs                         bool
}

// validServiceName tells if name is a service name of the telemetry: 1 to 128 bytes, each a letter, a digit, '.',
// '_' or '-'.
func validServiceName(name string) bool {
	return name != "" && len(name) <= 128 && strings.Trim(name, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._-") == ""
}

// readExportSettings reads the export settings of the environment. service, when it is not empty, is the service
// name; else OTEL_SERVICE_NAME, else declared, the declared name of the service that the caller passes.
func readExportSettings(service, declared string) (exportSettings, error) {
	var settings exportSettings
	values := map[string]string{}
	allowed := map[string]bool{"OTEL_EXPORTER_OTLP_ENDPOINT": true, "OTEL_EXPORTER_OTLP_PROTOCOL": true, "OTEL_EXPORTER_OTLP_CERTIFICATE": true, "OTEL_SERVICE_NAME": true, "OTEL_TRACES_SAMPLER_ARG": true, "OTEL_METRICS_EXPORTER": true, "OTEL_LOGS_EXPORTER": true, "OTEL_METRIC_EXPORT_INTERVAL": true, telemetryTokenSetting: true}
	for _, entry := range os.Environ() {
		name, value, _ := strings.Cut(entry, "=")
		if value == "" {
			continue
		}
		if strings.HasPrefix(name, "OTEL_") || name == telemetryTokenSetting {
			if !allowed[name] || len(value) > 4096 {
				return settings, badsetting.New(name, "is not one that the service takes, or is longer than 4096 bytes", "unsupported telemetry setting")
			}
			values[name] = value
		}
	}
	if service == "" {
		service = values["OTEL_SERVICE_NAME"]
	}
	if service == "" {
		service = declared
	}
	if !validServiceName(service) {
		return settings, badsetting.New("OTEL_SERVICE_NAME", "must hold 1 to 128 letters, digits, dots, underscores or hyphens", "invalid telemetry service name")
	}
	settings.service = service
	settings.endpoint = values["OTEL_EXPORTER_OTLP_ENDPOINT"]
	settings.certificate = values["OTEL_EXPORTER_OTLP_CERTIFICATE"]
	settings.token = values[telemetryTokenSetting]
	if settings.endpoint != "" {
		u, err := url.Parse(settings.endpoint)
		if len(settings.endpoint) > 2048 || err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || u.Path != "" || u.Opaque != "" {
			return settings, badsetting.New("OTEL_EXPORTER_OTLP_ENDPOINT", "must be an https URL with a host, an optional port and nothing after them", "telemetry collector requires an HTTPS origin")
		}
		if strings.HasSuffix(u.Host, ":") || strings.Contains(u.Host, "%") {
			return settings, badsetting.New("OTEL_EXPORTER_OTLP_ENDPOINT", "must be an https URL with a host, an optional port and nothing after them", "invalid telemetry collector address")
		}
		if value := u.Port(); value != "" {
			port, err := strconv.Atoi(value)
			if err != nil || port < 1 || port > 65535 || strconv.Itoa(port) != value {
				return settings, badsetting.New("OTEL_EXPORTER_OTLP_ENDPOINT", "must name a port from 1 to 65535", "invalid telemetry collector port")
			}
		}
		settings.origin = u
	} else if settings.certificate != "" || settings.token != "" {
		return settings, badsetting.New("OTEL_EXPORTER_OTLP_ENDPOINT", "must be set when a certificate or a token file of the collector is set", "telemetry credentials require a collector endpoint")
	}
	if protocol := values["OTEL_EXPORTER_OTLP_PROTOCOL"]; protocol != "" && protocol != "grpc" {
		return settings, badsetting.New("OTEL_EXPORTER_OTLP_PROTOCOL", "must be grpc or have no value", "telemetry requires the grpc protocol")
	}
	settings.ratio = 0.1
	if value := values["OTEL_TRACES_SAMPLER_ARG"]; value != "" {
		ratio, err := strconv.ParseFloat(value, 64)
		if err != nil || math.IsNaN(ratio) || math.IsInf(ratio, 0) || ratio < 0 || ratio > 1 {
			return settings, badsetting.New("OTEL_TRACES_SAMPLER_ARG", "must be a number from 0 to 1", "invalid trace sampling ratio")
		}
		settings.ratio = ratio
	}
	settings.interval = 10 * time.Second
	if value := values["OTEL_METRIC_EXPORT_INTERVAL"]; value != "" {
		ms, err := strconv.Atoi(value)
		if err != nil || ms < 1000 || ms > 60000 || strconv.Itoa(ms) != value {
			return settings, badsetting.New("OTEL_METRIC_EXPORT_INTERVAL", "must be a whole number of milliseconds from 1000 to 60000", "invalid metric export interval")
		}
		settings.interval = time.Duration(ms) * time.Millisecond
	}
	for _, name := range []string{"OTEL_METRICS_EXPORTER", "OTEL_LOGS_EXPORTER"} {
		value := values[name]
		if value != "" && value != "otlp" && value != "none" {
			return settings, badsetting.New(name, "must be otlp or none", "unsupported telemetry exporter")
		}
	}
	settings.metrics = values["OTEL_METRICS_EXPORTER"] != "none"
	settings.logs = values["OTEL_LOGS_EXPORTER"] != "none"
	return settings, nil
}

func readTelemetryFile(name string, limit int64, private bool) ([]byte, error) {
	invalid := errors.New("telemetry file is unavailable or invalid")
	if name == "" || len(name) > 4096 || !filepath.IsAbs(name) {
		return nil, invalid
	}
	file, err := os.OpenFile(name, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, invalid
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Size() > limit || (private && info.Mode().Perm()&0137 != 0) {
		return nil, invalid
	}
	data, err := io.ReadAll(io.LimitReader(file, limit+1))
	if err != nil || len(data) == 0 || int64(len(data)) > limit {
		clear(data)
		return nil, invalid
	}
	return data, nil
}
func telemetryCertificate(data []byte) (*x509.CertPool, error) {
	invalid := errors.New("telemetry trust requires certificate PEM only")
	roots := x509.NewCertPool()
	count := 0
	for rest := bytes.TrimSpace(data); len(rest) > 0; {
		if !bytes.HasPrefix(rest, []byte("-----BEGIN CERTIFICATE-----")) {
			return nil, invalid
		}
		block, tail := pem.Decode(rest)
		if block == nil || block.Type != "CERTIFICATE" || len(block.Headers) != 0 {
			return nil, invalid
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, invalid
		}
		roots.AddCert(cert)
		count++
		if count > 128 {
			return nil, invalid
		}
		rest = bytes.TrimSpace(tail)
	}
	if count == 0 {
		return nil, invalid
	}
	return roots, nil
}
func traceRoots(name string) (*x509.CertPool, error) {
	if name == "" {
		roots, err := x509.SystemCertPool()
		if err != nil || roots == nil {
			return nil, errors.New("cannot read telemetry trust roots")
		}
		return roots, nil
	}
	data, err := readTelemetryFile(name, 65536, false)
	if err != nil {
		return nil, err
	}
	defer clear(data)
	return telemetryCertificate(data)
}
func readTelemetryToken(name string) ([]byte, error) {
	data, err := readTelemetryFile(name, 4096, true)
	if err != nil {
		return nil, err
	}
	value := bytes.TrimSpace(data)
	if len(value) < 16 || bytes.IndexFunc(value, func(r rune) bool {
		return !strings.ContainsRune("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-._~+/=", r)
	}) >= 0 {
		clear(data)
		return nil, errors.New("invalid telemetry token")
	}
	token := bytes.Clone(value)
	clear(data)
	return token, nil
}

type telemetryTokenCredential struct{ file string }

func (telemetryTokenCredential) RequireTransportSecurity() bool { return true }
func (c telemetryTokenCredential) GetRequestMetadata(ctx context.Context, _ ...string) (map[string]string, error) {
	if ctx == nil {
		return nil, errors.New("telemetry credentials require a context")
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	token, err := readTelemetryToken(c.file)
	if err != nil {
		return nil, err
	}
	defer clear(token)
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return map[string]string{"authorization": "Bearer " + string(token)}, nil
}

// ExportEnvironment captures validated collector settings and files for a new
// generated process. The caller chooses its service name and private mount.
// Returned file names are fixed and relative. The values contain private data;
// place them only in the process's protected file mount, never in logs or UI.
// Each call reads current files so reconciliation can detect token rotation.
func ExportEnvironment(service, directory string) (map[string]string, map[string][]byte, error) {
	if service == "" || len(directory) > 512 || directory == "/" || !path.IsAbs(directory) || path.Clean(directory) != directory || strings.Trim(directory, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789/._-") != "" {
		return nil, nil, errors.New("invalid telemetry deployment target")
	}
	settings, err := readExportSettings(service, service)
	if err != nil {
		return nil, nil, err
	}
	environment := map[string]string{"OTEL_SERVICE_NAME": settings.service}
	files := map[string][]byte{}
	if settings.endpoint == "" {
		return environment, files, nil
	}
	environment["OTEL_EXPORTER_OTLP_ENDPOINT"] = settings.endpoint
	environment["OTEL_EXPORTER_OTLP_PROTOCOL"] = "grpc"
	environment["OTEL_TRACES_SAMPLER_ARG"] = strconv.FormatFloat(settings.ratio, 'g', -1, 64)
	environment["OTEL_METRIC_EXPORT_INTERVAL"] = strconv.FormatInt(settings.interval.Milliseconds(), 10)
	environment["OTEL_METRICS_EXPORTER"] = "otlp"
	if !settings.metrics {
		environment["OTEL_METRICS_EXPORTER"] = "none"
	}
	environment["OTEL_LOGS_EXPORTER"] = "otlp"
	if !settings.logs {
		environment["OTEL_LOGS_EXPORTER"] = "none"
	}
	if settings.certificate != "" {
		data, err := readTelemetryFile(settings.certificate, 65536, false)
		if err != nil {
			return nil, nil, err
		}
		if _, err := telemetryCertificate(data); err != nil {
			clear(data)
			return nil, nil, err
		}
		files["otel-ca.pem"] = data
		environment["OTEL_EXPORTER_OTLP_CERTIFICATE"] = path.Join(directory, "otel-ca.pem")
	}
	if settings.token != "" {
		token, err := readTelemetryToken(settings.token)
		if err != nil {
			return nil, nil, err
		}
		files["otel-token"] = token
		environment[telemetryTokenSetting] = path.Join(directory, "otel-token")
	}
	return environment, files, nil
}
