package objectstore

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"
)

// unsignedPayload is the content hash of a request whose body is not part of the signature, such as a stream: TLS
// protects it, and the file runtime reads each object back (ST-SUP-RP31-LC04).
const unsignedPayload = "UNSIGNED-PAYLOAD"

// credential is an access key of the store.
type credential struct{ id, secret string }

// sign adds the headers of an AWS Signature Version 4 of the service s3 to headers, for the method, the host, the
// escaped path and the query of the request, and the SHA-256 of its body in hexadecimal or unsignedPayload.
func (c credential) sign(headers http.Header, method, host, path string, query url.Values, bodyHash, region string, now time.Time) {
	stamp := now.UTC().Format("20060102T150405Z")
	day := stamp[:8]
	headers.Set("X-Amz-Date", stamp)
	headers.Set("X-Amz-Content-Sha256", bodyHash)

	names := []string{"host"}
	values := map[string]string{"host": host}
	for name, value := range headers {
		lower := strings.ToLower(name)
		names = append(names, lower)
		trimmed := make([]string, len(value))
		for i, v := range value {
			trimmed[i] = strings.Join(strings.Fields(v), " ")
		}
		values[lower] = strings.Join(trimmed, ",")
	}
	slices.Sort(names)
	var canonical strings.Builder
	canonical.WriteString(method + "\n" + path + "\n" + encodeQuery(query) + "\n")
	for _, name := range names {
		canonical.WriteString(name + ":" + values[name] + "\n")
	}
	signed := strings.Join(names, ";")
	canonical.WriteString("\n" + signed + "\n" + bodyHash)

	scope := day + "/" + region + "/s3/aws4_request"
	sum := sha256.Sum256([]byte(canonical.String()))
	text := "AWS4-HMAC-SHA256\n" + stamp + "\n" + scope + "\n" + hex.EncodeToString(sum[:])
	key := []byte("AWS4" + c.secret)
	for _, part := range []string{day, region, "s3", "aws4_request", text} {
		mac := hmac.New(sha256.New, key)
		mac.Write([]byte(part))
		key = mac.Sum(nil)
	}
	headers.Set("Authorization", "AWS4-HMAC-SHA256 Credential="+c.id+"/"+scope+",SignedHeaders="+signed+",Signature="+hex.EncodeToString(key))
}

// encodeQuery gives the query in the canonical form of the signature: sorted, with each byte but the unreserved ones of
// RFC 3986 percent-encoded. The request sends the same text.
func encodeQuery(query url.Values) string { return strings.ReplaceAll(query.Encode(), "+", "%20") }
