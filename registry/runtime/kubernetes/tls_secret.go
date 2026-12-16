package kubernetes

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
)

// TLSSecretTarget comes from trusted installation configuration.
// Roots must be explicit. A Secret cannot supply its own trust anchors.
type TLSSecretTarget struct {
	Namespace, Name, DNSName string
	Roots                    *x509.CertPool
}

// These aliases keep each public verifier's intended use explicit.
type ServerTLSSecretTarget = TLSSecretTarget
type ClientTLSSecretTarget = TLSSecretTarget

// ParseServerTLSRoots reads an explicit certificate-only trust bundle. It does
// not use system roots or certificate data from a workload Secret. The input
// is limited to 512 KiB and 256 certificates. The returned pool is private.
func ParseServerTLSRoots(input []byte) (*x509.CertPool, error) {
	certificates, err := serverTLSCertificates(input, 256)
	if err != nil {
		return nil, err
	}
	roots := x509.NewCertPool()
	for _, certificate := range certificates {
		roots.AddCert(certificate)
	}
	return roots, nil
}

func serverTLSCertificates(input []byte, limit int) ([]*x509.Certificate, error) {
	if len(input) == 0 || len(input) > 512<<10 {
		return nil, ErrResourceObservation
	}
	rest := bytes.TrimSpace(input)
	var certificates []*x509.Certificate
	for len(rest) > 0 {
		if !bytes.HasPrefix(rest, []byte("-----BEGIN CERTIFICATE-----")) || len(certificates) >= limit {
			return nil, ErrResourceObservation
		}
		block, next := pem.Decode(rest)
		if block == nil || block.Type != "CERTIFICATE" || len(block.Headers) != 0 {
			return nil, ErrResourceObservation
		}
		// pem.Decode can skip a malformed block before a valid one.
		if bytes.Count(rest[:len(rest)-len(next)], []byte("-----BEGIN ")) != 1 {
			return nil, ErrResourceObservation
		}
		certificate, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, ErrResourceObservation
		}
		certificates = append(certificates, certificate)
		rest = bytes.TrimSpace(next)
	}
	if len(certificates) == 0 {
		return nil, ErrResourceObservation
	}
	return certificates, nil
}

// VerifyServerTLSSecret verifies an active, owned TLS Secret before a workload
// uses it. It returns the certificate bytes only after all checks pass. It does
// not make API or network calls, check revocation, or prove live connectivity.
// The caller must not change the trust pool while this function uses it.
func VerifyServerTLSSecret(current Object, owner Owner, target ServerTLSSecretTarget) ([]byte, error) {
	return verifyTLSSecret(current, owner, target, x509.ExtKeyUsageServerAuth)
}

// VerifyClientTLSSecret checks the same ownership, key, and trust boundary for
// a client certificate. DNSName is the required SAN identity, not a socket
// destination. A server-only certificate cannot satisfy this check.
func VerifyClientTLSSecret(current Object, owner Owner, target ClientTLSSecretTarget) ([]byte, error) {
	return verifyTLSSecret(current, owner, target, x509.ExtKeyUsageClientAuth)
}
func verifyTLSSecret(current Object, owner Owner, target TLSSecretTarget, usage x509.ExtKeyUsage) ([]byte, error) {
	if target.Roots == nil || !routeLabel(target.Namespace) || !routeDNS(target.Name) || !routeDNS(target.DNSName) ||
		!owner.Matches(current) || !identity(current) || String(current, "apiVersion") != "v1" || String(current, "kind") != "Secret" ||
		String(current, "type") != "kubernetes.io/tls" || String(current, "metadata", "namespace") != target.Namespace || String(current, "metadata", "name") != target.Name {
		return nil, ErrResourceObservation
	}
	if value := Nested(current, "metadata", "deletionTimestamp"); value != nil && value != "" {
		return nil, ErrResourceObservation
	}
	read := func(name string, limit int) ([]byte, error) {
		encoded := String(current, "data", name)
		if len(encoded) == 0 || len(encoded) > base64.StdEncoding.EncodedLen(limit) {
			return nil, ErrResourceObservation
		}
		value, err := base64.StdEncoding.Strict().DecodeString(encoded)
		if err != nil || len(value) == 0 || len(value) > limit || base64.StdEncoding.EncodeToString(value) != encoded {
			return nil, ErrResourceObservation
		}
		return value, nil
	}
	certificate, err := read("tls.crt", 512<<10)
	if err != nil {
		return nil, err
	}
	key, err := read("tls.key", 64<<10)
	if err != nil {
		return nil, err
	}
	// A private key must be one complete block. Do not copy unrelated PEM data
	// to a workload when tls.X509KeyPair would ignore it.
	trimmed := bytes.TrimSpace(key)
	block, rest := pem.Decode(trimmed)
	if block == nil || len(block.Headers) != 0 || len(bytes.TrimSpace(rest)) != 0 ||
		(block.Type != "PRIVATE KEY" && block.Type != "RSA PRIVATE KEY" && block.Type != "EC PRIVATE KEY") ||
		!bytes.HasPrefix(trimmed, []byte("-----BEGIN "+block.Type+"-----")) || bytes.Count(trimmed, []byte("-----BEGIN ")) != 1 {
		return nil, ErrResourceObservation
	}
	// tls.X509KeyPair skips non-certificate PEM blocks. Do not return such
	// blocks to callers that can publish the certificate data.
	certificates, err := serverTLSCertificates(certificate, 16)
	if err != nil {
		return nil, err
	}
	pair, err := tls.X509KeyPair(certificate, key)
	if err != nil || len(pair.Certificate) == 0 || len(pair.Certificate) > 16 {
		return nil, ErrResourceObservation
	}
	leaf := certificates[0]
	intermediates := x509.NewCertPool()
	for _, cert := range certificates[1:] {
		intermediates.AddCert(cert)
	}
	if _, err := leaf.Verify(x509.VerifyOptions{Roots: target.Roots, Intermediates: intermediates, DNSName: target.DNSName, KeyUsages: []x509.ExtKeyUsage{usage}}); err != nil {
		return nil, ErrResourceObservation
	}
	return certificate, nil
}
