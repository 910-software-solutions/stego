package kubernetes

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"regexp"
)

var secretDataKey = regexp.MustCompile(`^[A-Za-z0-9._-]{1,253}$`)

// OpaqueSecretSetDigest checks an ordered set of active, owned Secrets and
// returns a SHA-256 digest of their names, namespace, and data. It excludes
// metadata changes so a resource version update alone does not cause a rollout.
// The caller supplies trusted names and must not change the inputs during use.
// This checks stored data, not application settings or an atomic API snapshot.
// It accepts 1..16 Secrets, 1..64 entries per Secret, at most 128 KiB per encoded
// entry, and at most 512 KiB of canonical JSON. Errors never include Secret data.
func OpaqueSecretSetDigest(namespace string, names []string, owner Owner, secrets []Object) (string, error) {
	return opaqueSecretSetDigest(namespace, names, owner, secrets, true)
}

func opaqueSecretSetDigest(namespace string, names []string, owner Owner, secrets []Object, observed bool) (string, error) {
	if !routeLabel(namespace) || !owner.valid() || len(names) == 0 || len(names) > 16 || len(secrets) != len(names) {
		return "", ErrResourceObservation
	}
	type content struct {
		Namespace, Name string
		Data            map[string]any
	}
	values := make([]content, len(names))
	seen := map[string]bool{}
	total := 0
	for i, name := range names {
		if !routeDNS(name) || seen[name] {
			return "", ErrResourceObservation
		}
		seen[name] = true
		secret := secrets[i]
		if !owner.Matches(secret) || (observed && !identity(secret)) || String(secret, "apiVersion") != "v1" || String(secret, "kind") != "Secret" || String(secret, "type") != "Opaque" || String(secret, "metadata", "name") != name || String(secret, "metadata", "namespace") != namespace {
			return "", ErrResourceObservation
		}
		if deletion := Nested(secret, "metadata", "deletionTimestamp"); deletion != nil && deletion != "" {
			return "", ErrResourceObservation
		}
		if !observed {
			for _, field := range []string{"uid", "resourceVersion", "deletionTimestamp"} {
				if Nested(secret, "metadata", field) != nil {
					return "", ErrResourceObservation
				}
			}
			for field := range secret {
				switch field {
				case "apiVersion", "kind", "type", "metadata", "data":
				default:
					return "", ErrResourceObservation
				}
			}
		}
		data, size, err := opaqueSecretData(secret["data"])
		if err != nil {
			return "", err
		}
		total += size
		if total > 512<<10 {
			return "", ErrResourceObservation
		}
		values[i] = content{namespace, name, data}
	}
	encoded, err := json.Marshal(values)
	defer clear(encoded)
	if err != nil || len(encoded) > 512<<10 {
		return "", ErrResourceObservation
	}
	sum := sha256.Sum256(encoded)
	return hex.EncodeToString(sum[:]), nil
}

func opaqueSecretData(value any) (map[string]any, int, error) {
	var data map[string]any
	switch raw := value.(type) {
	case map[string]any:
		data = raw
	case Object:
		data = raw
	}
	if len(data) == 0 || len(data) > 64 {
		return nil, 0, ErrResourceObservation
	}
	total := 0
	for key, value := range data {
		encoded, ok := value.(string)
		if !ok || !secretDataKey.MatchString(key) || len(encoded) > 128<<10 {
			return nil, 0, ErrResourceObservation
		}
		total += len(key) + len(encoded)
		if total > 512<<10 {
			return nil, 0, ErrResourceObservation
		}
		decoded, err := base64.StdEncoding.Strict().DecodeString(encoded)
		valid := err == nil && base64.StdEncoding.EncodeToString(decoded) == encoded
		clear(decoded)
		if !valid {
			return nil, 0, ErrResourceObservation
		}
	}
	return data, total, nil
}

// EnsureOpaqueSecretSet creates or updates owned configuration Secrets. It
// validates the complete desired set before a write. A response must contain
// exactly the desired data; extra fields are not silently retained or removed.
// It reads every Secret again and requires the same UID, resource version, and
// data before it returns the rollout digest. A conflict requires a new call.
// This operation is bounded but is not an atomic transaction across Secrets.
// The caller must retain the desired values across retries and must not change
// the input objects during the call. Errors never include Secret contents.
func (c *Client) EnsureOpaqueSecretSet(ctx context.Context, namespace string, names []string, owner Owner, desired []Object) (string, error) {
	if ctx == nil || c == nil {
		return "", ErrResourceObservation
	}
	if err := ctx.Err(); err != nil {
		return "", err
	}
	expected, err := opaqueSecretSetDigest(namespace, names, owner, desired, false)
	if err != nil {
		return "", err
	}
	want := make([]Object, len(desired))
	for i, value := range desired {
		want[i], err = snapshot(value)
		if err != nil {
			return "", err
		}
	}
	collection := "/api/v1/namespaces/" + namespace + "/secrets"
	observed := make([]Object, len(want))
	for i, value := range want {
		current, err := c.Ensure(ctx, collection, value, owner)
		if err != nil {
			return "", err
		}
		got, err := OpaqueSecretSetDigest(namespace, []string{names[i]}, owner, []Object{current})
		if err != nil {
			return "", err
		}
		wanted, err := opaqueSecretSetDigest(namespace, []string{names[i]}, owner, []Object{value}, false)
		if err != nil || got != wanted {
			return "", ErrResourceObservation
		}
		observed[i] = current
	}
	for i, name := range names {
		current, code, err := c.Request(ctx, http.MethodGet, collection+"/"+name, nil)
		if err != nil {
			return "", err
		}
		if code != http.StatusOK || String(current, "metadata", "uid") != String(observed[i], "metadata", "uid") || String(current, "metadata", "resourceVersion") != String(observed[i], "metadata", "resourceVersion") {
			return "", ErrResourceObservation
		}
		observed[i] = current
	}
	got, err := OpaqueSecretSetDigest(namespace, names, owner, observed)
	if err != nil || got != expected {
		return "", ErrResourceObservation
	}
	if err := ctx.Err(); err != nil {
		return "", err
	}
	return got, nil
}
