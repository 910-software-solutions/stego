package kubernetes

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	transport "github.com/910-software-solutions/stego/registry/runtime/httpclient"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

var ErrImagePullSecret = errors.New("image pull credentials or target identity are invalid")

// ImagePullSecretTarget comes from trusted installation settings and a current
// namespace allocation. NamespaceUID pins that observation. Owners can differ
// for the namespace and Secret. Registries must be exact DNS hosts with an
// optional port. Paths, schemes, wildcards, and credential helpers are rejected.
type ImagePullSecretTarget struct {
	Namespace, NamespaceUID, Name string
	NamespaceOwner, Owner         Owner
	Registries                    []string
}

// ValidateImagePullConfig accepts at most 16 KiB of Docker auth-only JSON for
// exactly the selected 1..8 registries. Each auth value is canonical base64 of
// a nonempty user:password pair. Unknown and repeated fields are errors.
// It does not contact the registry or prove credential scope or expiry.
func ValidateImagePullConfig(input []byte, registries []string) error {
	value, err := imagePullConfig(input, registries)
	clear(value)
	return err
}

func imagePullRegistry(value string) bool {
	host := value
	if strings.Contains(value, ":") {
		var port string
		var err error
		host, port, err = net.SplitHostPort(value)
		if err != nil {
			return false
		}
		number, err := strconv.Atoi(port)
		if err != nil || number < 1 || number > 65535 || strconv.Itoa(number) != port {
			return false
		}
	}
	return routeDNS(host)
}

// Read fixed-depth objects without accepting duplicate JSON member names.
func imagePullObject(input []byte) (map[string]json.RawMessage, error) {
	d := json.NewDecoder(bytes.NewReader(input))
	token, err := d.Token()
	if err != nil || token != json.Delim('{') {
		return nil, ErrImagePullSecret
	}
	result := map[string]json.RawMessage{}
	for d.More() {
		token, err = d.Token()
		if err != nil {
			return nil, ErrImagePullSecret
		}
		key, ok := token.(string)
		if !ok {
			return nil, ErrImagePullSecret
		}
		if _, exists := result[key]; exists {
			return nil, ErrImagePullSecret
		}
		var raw json.RawMessage
		if err = d.Decode(&raw); err != nil {
			return nil, ErrImagePullSecret
		}
		result[key] = raw
	}
	token, err = d.Token()
	if err != nil || token != json.Delim('}') {
		return nil, ErrImagePullSecret
	}
	if _, err = d.Token(); err != io.EOF {
		return nil, ErrImagePullSecret
	}
	return result, nil
}

func imagePullConfig(input []byte, registries []string) ([]byte, error) {
	if len(input) == 0 || len(input) > 16<<10 || !utf8.Valid(input) || len(registries) == 0 || len(registries) > 8 {
		return nil, ErrImagePullSecret
	}
	approved := map[string]bool{}
	for _, registry := range registries {
		if !imagePullRegistry(registry) || approved[registry] {
			return nil, ErrImagePullSecret
		}
		approved[registry] = true
	}
	root, err := imagePullObject(input)
	if err != nil || len(root) != 1 {
		return nil, ErrImagePullSecret
	}
	auths, err := imagePullObject(root["auths"])
	if err != nil || len(auths) != len(approved) {
		return nil, ErrImagePullSecret
	}
	output := map[string]map[string]string{}
	for registry, raw := range auths {
		if !approved[registry] {
			return nil, ErrImagePullSecret
		}
		fields, err := imagePullObject(raw)
		if err != nil || len(fields) != 1 {
			return nil, ErrImagePullSecret
		}
		var auth string
		if json.Unmarshal(fields["auth"], &auth) != nil || len(auth) == 0 || len(auth) > 8<<10 {
			return nil, ErrImagePullSecret
		}
		decoded, err := base64.StdEncoding.Strict().DecodeString(auth)
		valid := err == nil && base64.StdEncoding.EncodeToString(decoded) == auth
		colon := bytes.IndexByte(decoded, ':')
		valid = valid && colon > 0 && colon < len(decoded)-1
		for _, ch := range decoded {
			if ch < 33 || ch > 126 {
				valid = false
			}
		}
		clear(decoded)
		if !valid {
			return nil, ErrImagePullSecret
		}
		output[registry] = map[string]string{"auth": auth}
	}
	return json.Marshal(map[string]any{"auths": output})
}

// EnsureImagePullSecretFile reads a private, bounded file on every call, so a
// later reconciliation can use an operator's rotated credentials. The file
// reader permits Kubernetes projected files. Errors do not contain its path.
func (c *Client) EnsureImagePullSecretFile(ctx context.Context, target ImagePullSecretTarget, file string) error {
	if ctx == nil || c == nil {
		return ErrImagePullSecret
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	input, err := transport.ReadPrivateFile(file)
	if err != nil {
		return ErrImagePullSecret
	}
	defer clear(input)
	return c.EnsureImagePullSecret(ctx, target, input)
}

// EnsureImagePullSecret creates or rotates one owned Docker config Secret.
// It checks namespace identity before and after the operation. Updates use
// the observed Secret UID and version. Conflicts require a new reconciliation.
// It does not grant registry rights, mount data, change ServiceAccounts, or
// restart Pods. Namespace admission must enforce the allocation during writes;
// separate API reads cannot make a namespace check and Secret write atomic.
// The caller must not change its inputs during this call.
func (c *Client) EnsureImagePullSecret(ctx context.Context, target ImagePullSecretTarget, input []byte) error {
	if c == nil || ctx == nil || !routeLabel(target.Namespace) || !routeDNS(target.Name) || target.NamespaceUID == "" || len(target.NamespaceUID) > 128 || !target.Owner.valid() || !target.NamespaceOwner.valid() {
		return ErrImagePullSecret
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	config, err := imagePullConfig(input, target.Registries)
	if err != nil {
		return err
	}
	defer clear(config)
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	encoded := base64.StdEncoding.EncodeToString(config)
	namespacePath := "/api/v1/namespaces/" + target.Namespace
	checkNamespace := func() error {
		current, code, err := c.Request(ctx, http.MethodGet, namespacePath, nil)
		if err != nil {
			return err
		}
		if code != 200 || !secretStateActive(current, target.NamespaceOwner, "Namespace", "", target.Namespace) || String(current, "metadata", "uid") != target.NamespaceUID {
			return ErrImagePullSecret
		}
		return nil
	}
	if err = checkNamespace(); err != nil {
		return err
	}
	collection := namespacePath + "/secrets"
	path := collection + "/" + target.Name
	current, code, err := c.Request(ctx, http.MethodGet, path, nil)
	if err != nil {
		return err
	}
	if code == 404 {
		desired := Object{"apiVersion": "v1", "kind": "Secret", "type": "kubernetes.io/dockerconfigjson", "metadata": Object{"name": target.Name, "namespace": target.Namespace, "labels": target.Owner}, "data": Object{".dockerconfigjson": encoded}}
		current, code, err = c.Request(ctx, http.MethodPost, collection, desired)
		if err != nil {
			return err
		}
		if code != 201 {
			return ErrImagePullSecret
		}
	} else {
		if code != 200 || !imagePullSecretActive(current, target) {
			return ErrImagePullSecret
		}
		if String(current, "data", ".dockerconfigjson") != encoded {
			uid := String(current, "metadata", "uid")
			current, err = c.PatchOwned(ctx, path, current, Object{"data": Object{".dockerconfigjson": encoded}}, target.Owner)
			if err != nil {
				return err
			}
			if String(current, "metadata", "uid") != uid {
				return ErrImagePullSecret
			}
		}
	}
	if !imagePullSecretActive(current, target) || String(current, "data", ".dockerconfigjson") != encoded {
		return ErrImagePullSecret
	}
	observed, code, err := c.Request(ctx, http.MethodGet, path, nil)
	if err != nil {
		return err
	}
	if code != 200 || !imagePullSecretActive(observed, target) || String(observed, "data", ".dockerconfigjson") != encoded || String(observed, "metadata", "uid") != String(current, "metadata", "uid") || String(observed, "metadata", "resourceVersion") != String(current, "metadata", "resourceVersion") {
		return ErrImagePullSecret
	}
	if err = checkNamespace(); err != nil {
		return err
	}
	return ctx.Err()
}

func imagePullSecretActive(current Object, target ImagePullSecretTarget) bool {
	if !secretStateActive(current, target.Owner, "Secret", target.Namespace, target.Name) || String(current, "type") != "kubernetes.io/dockerconfigjson" || Nested(current, "stringData") != nil {
		return false
	}
	if immutable := Nested(current, "immutable"); immutable != nil && immutable != false {
		return false
	}
	data, _, err := opaqueSecretData(current["data"])
	return err == nil && len(data) == 1 && String(current, "data", ".dockerconfigjson") != ""
}
