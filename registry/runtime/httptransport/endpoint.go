package httptransport

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

const MaxRequestBytes = 64 << 10
const MaxResponseBytes = 8 << 20
const RequestTimeout = 10 * time.Second

var ErrRequest = errors.New("invalid request")
var ErrUnauthenticated = errors.New("authentication is required")

// OrderByField is one term of an order: a declared column and its direction, asc or desc.
type OrderByField struct {
	Field     string
	Direction string
}

// ParseOrderBy maps public field names to declared storage columns.
func ParseOrderBy(value string, fields map[string]string) ([]OrderByField, error) {
	value = strings.TrimSpace(value)
	if value == "" {
		return nil, nil
	}
	if len(value) > 512 {
		return nil, ErrRequest
	}
	terms := strings.Split(value, ",")
	if len(terms) > 8 {
		return nil, ErrRequest
	}
	result := make([]OrderByField, 0, len(terms))
	seen := map[string]bool{}
	for _, term := range terms {
		words := strings.Fields(term)
		if len(words) < 1 || len(words) > 2 {
			return nil, ErrRequest
		}
		column, ok := fields[words[0]]
		if !ok || seen[column] {
			return nil, ErrRequest
		}
		seen[column] = true
		direction := "asc"
		if len(words) == 2 {
			direction = strings.ToLower(words[1])
		}
		if direction != "asc" && direction != "desc" {
			return nil, ErrRequest
		}
		result = append(result, OrderByField{Field: column, Direction: direction})
	}
	return result, nil
}

type Authenticate func(context.Context, string) (context.Context, error)
type ErrorHandler func(http.ResponseWriter, *http.Request, error)

// Prepare runs once after verification and decoding, before the domain call.
// It must honor cancellation. Its error goes to the application error handler.
type Prepare func(context.Context) error

// NoContent selects an empty HTTP 202, 204, or 205 response.
type NoContent struct{}

// Endpoint binds one typed domain operation. It verifies identity before
// decoding input and uses the same bounded context for the complete operation.
func Endpoint[Request, Response any](authenticate Authenticate, decode func(*http.Request) (Request, error), call func(context.Context, Request) (Response, error), success int, writeError ErrorHandler, prepare ...Prepare) (http.Handler, error) {
	empty := success == http.StatusNoContent || success == http.StatusResetContent || (success == http.StatusAccepted && isNoContent[Response]())
	if call == nil || success < 200 || success > 299 || empty && !isNoContent[Response]() {
		return nil, errors.New("invalid HTTP endpoint configuration")
	}
	return ReplyEndpoint(authenticate, decode, func(ctx context.Context, input Request) (Reply[Response], error) {
		result, err := call(ctx, input)
		if empty {
			return Reply[Response]{Status: success}, err
		}
		return Reply[Response]{Status: success, Value: &result}, err
	}, writeError, prepare...)
}

// Reply permits a typed response with a dynamic successful status. Empty
// responses require a nil Value; all other successful responses require a Value.
type Reply[T any] struct {
	Status int
	Value  *T
}

func ReplyEndpoint[Request, Response any](authenticate Authenticate, decode func(*http.Request) (Request, error), call func(context.Context, Request) (Reply[Response], error), writeError ErrorHandler, prepare ...Prepare) (http.Handler, error) {
	if authenticate == nil || decode == nil || call == nil || writeError == nil || len(prepare) > 1 || len(prepare) == 1 && prepare[0] == nil {
		return nil, errors.New("invalid HTTP endpoint configuration")
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		ctx, cancel := context.WithTimeout(r.Context(), RequestTimeout)
		defer cancel()
		controller := http.NewResponseController(w)
		if deadline, ok := ctx.Deadline(); ok {
			_ = controller.SetReadDeadline(deadline)
		}
		closed := make(chan struct{})
		stop := context.AfterFunc(ctx, func() {
			defer close(closed)
			_ = controller.SetReadDeadline(time.Now())
			if r.Body != nil {
				r.Body.Close()
			}
		})
		defer func() {
			if !stop() {
				<-closed
			}
			_ = controller.SetReadDeadline(time.Time{})
		}()
		values := r.Header.Values("Authorization")
		if len(values) != 1 || len(values[0]) > 16400 {
			w.Header().Set("WWW-Authenticate", "Bearer")
			writeError(w, r, ErrUnauthenticated)
			return
		}
		parts := strings.Fields(values[0])
		if len(parts) != 2 || !strings.EqualFold(parts[0], "Bearer") {
			w.Header().Set("WWW-Authenticate", "Bearer")
			writeError(w, r, ErrUnauthenticated)
			return
		}
		ctx, err := authenticate(ctx, parts[1])
		if err != nil || ctx == nil {
			w.Header().Set("WWW-Authenticate", `Bearer error="invalid_token"`)
			writeError(w, r, ErrUnauthenticated)
			return
		}
		request := r.WithContext(ctx)
		input, err := decode(request)
		if err != nil {
			if ctx.Err() != nil {
				err = ctx.Err()
			}
			writeError(w, request, err)
			return
		}
		if err := ctx.Err(); err != nil {
			writeError(w, request, err)
			return
		}
		if len(prepare) == 1 {
			if err := prepare[0](ctx); err != nil {
				writeError(w, request, err)
				return
			}
			if err := ctx.Err(); err != nil {
				writeError(w, request, err)
				return
			}
		}
		result, err := call(ctx, input)
		if err != nil {
			writeError(w, request, err)
			return
		}
		success := result.Status
		empty := success == http.StatusNoContent || success == http.StatusResetContent || (success == http.StatusAccepted && isNoContent[Response]())
		if success < 200 || success > 299 || empty && result.Value != nil || !empty && result.Value == nil {
			writeError(w, request, errors.New("invalid HTTP reply"))
			return
		}
		if empty {
			if err := ctx.Err(); err != nil {
				writeError(w, request, err)
				return
			}
			w.Header().Del("Content-Type")
			if success == http.StatusResetContent {
				w.Header().Set("Content-Length", "0")
			}
			w.WriteHeader(success)
			return
		}
		data, err := json.Marshal(result.Value)
		if err != nil || len(data) > MaxResponseBytes {
			writeError(w, request, errors.New("response encoding failed"))
			return
		}
		if err := ctx.Err(); err != nil {
			writeError(w, request, err)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(success)
		_, _ = w.Write(append(data, '\n'))
	}), nil
}

// isNoContent tells whether Response is NoContent, the type of an empty answer.
func isNoContent[Response any]() bool {
	var zero Response
	_, ok := any(zero).(NoContent)
	return ok
}

// ReadJSONObject reads the body of a request as one JSON object: the media type application/json with no parameter
// but charset=utf-8, no content encoding, at most MaxRequestBytes, valid UTF-8 with no unmatched surrogate escape, no
// duplicate member at any depth, at most 32 levels, and no trailing value. Each failure is ErrRequest. It does not
// map the object onto a Go type: the JSONBody that http-application emits checks the exact member names and the
// required members of the request type and decodes it, because that needs reflection, which the runtime library does
// not use (ST-STD-RUNTIME-R01, ST-STD-RUNTIME-R02).
func ReadJSONObject(r *http.Request) (json.RawMessage, error) {
	if r == nil || r.Body == nil {
		return nil, ErrRequest
	}
	media, parameters, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || media != "application/json" {
		return nil, ErrRequest
	}
	for name, value := range parameters {
		if name != "charset" || !strings.EqualFold(value, "utf-8") {
			return nil, ErrRequest
		}
	}
	if encoding := r.Header.Get("Content-Encoding"); encoding != "" && !strings.EqualFold(encoding, "identity") {
		return nil, ErrRequest
	}
	data, err := io.ReadAll(io.LimitReader(r.Body, MaxRequestBytes+1))
	if err != nil || len(data) > MaxRequestBytes || !utf8.Valid(data) || !json.Valid(data) || !validUnicodeEscapes(data) {
		return nil, ErrRequest
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.UseNumber()
	first, err := decoder.Token()
	if err != nil || first != json.Delim('{') {
		return nil, ErrRequest
	}
	if err := checkObject(decoder, '{', 1); err != nil {
		return nil, ErrRequest
	}
	if _, err := decoder.Token(); err != io.EOF {
		return nil, ErrRequest
	}
	return data, nil
}

func checkObject(decoder *json.Decoder, opener json.Delim, depth int) error {
	if depth > 32 {
		return ErrRequest
	}
	keys := map[string]bool{}
	for decoder.More() {
		if opener == '{' {
			token, err := decoder.Token()
			if err != nil {
				return err
			}
			key, ok := token.(string)
			if !ok || keys[key] {
				return ErrRequest
			}
			keys[key] = true
		}
		token, err := decoder.Token()
		if err != nil {
			return err
		}
		if delimiter, ok := token.(json.Delim); ok {
			if delimiter != '{' && delimiter != '[' {
				return ErrRequest
			}
			if err := checkObject(decoder, delimiter, depth+1); err != nil {
				return err
			}
		}
	}
	closing, err := decoder.Token()
	if err != nil {
		return err
	}
	if opener == '{' && closing != json.Delim('}') || opener == '[' && closing != json.Delim(']') {
		return ErrRequest
	}
	return nil
}

// encoding/json replaces unmatched UTF-16 surrogates. Reject these sequences
// before decoding so distinct invalid inputs cannot become one stored value.
func validUnicodeEscapes(data []byte) bool {
	for i := 0; i < len(data); i++ {
		if data[i] != '\\' {
			continue
		}
		i++
		if i >= len(data) {
			return false
		}
		if data[i] != 'u' {
			continue
		}
		if i+4 >= len(data) {
			return false
		}
		value, err := strconv.ParseUint(string(data[i+1:i+5]), 16, 16)
		if err != nil {
			return false
		}
		i += 4
		if value >= 0xDC00 && value <= 0xDFFF {
			return false
		}
		if value < 0xD800 || value > 0xDBFF {
			continue
		}
		if i+6 >= len(data) || data[i+1] != '\\' || data[i+2] != 'u' {
			return false
		}
		low, err := strconv.ParseUint(string(data[i+3:i+7]), 16, 16)
		if err != nil || low < 0xDC00 || low > 0xDFFF {
			return false
		}
		i += 6
	}
	return true
}
