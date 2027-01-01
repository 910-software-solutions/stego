package declaration

import (
	"encoding/hex"
	"encoding/json"
	"fmt"
	"maps"
	"net/url"
	"reflect"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/910-software-solutions/stego/internal/types"
)

// This file refuses what the database or the runtime of the service would refuse when the service starts
// (ST-DECL-INV135): each such value passed checking before, and stopped the migration job or the service.

const (
	// MaxLength is the largest length of a string field: the largest n of a varchar(n) of PostgreSQL.
	MaxLength = 10485760
	// MaxDestinations is the most outbox destinations that a declaration consumes and that its components declare. The
	// outbox worker holds 32 (outbox.MaxBatchSize), and stego keeps 8 of them for its own, such as authz and audit-sink.
	MaxDestinations = 24
)

// validateStartable gives a fault for each value of the declaration that the start would refuse: a NUL byte in a text, a
// length out of the range of a varchar, and a base of the problem types that the verifier does not take.
func validateStartable(service *types.ServiceDeclaration) []ValidationError {
	faults := nulFaults(service)
	for ei, e := range service.Entities {
		for fi, f := range e.Fields {
			for _, length := range []struct {
				key   string
				value *int
				least int
			}{{"min_length", f.MinLength, 0}, {"max_length", f.MaxLength, 1}} {
				if length.value == nil || *length.value >= length.least && *length.value <= MaxLength {
					continue
				}
				faults = append(faults, ValidationError{Category: "field-type", Rule: "length-bound", Path: fieldPath(ei, fi) + "." + length.key,
					Found: strconv.Itoa(*length.value), Allowed: []string{fmt.Sprintf("%d to %d", length.least, MaxLength)},
					Message: fmt.Sprintf("entity %q field %q has the %s %d; PostgreSQL takes a length from %d to %d, so give one in this range (ST-DECL-INV135)", e.Name, f.Name, length.key, *length.value, length.least, MaxLength)})
			}
		}
	}
	if base := service.ErrorTypeBase; base != "" && !problemBase(base) {
		faults = append(faults, ValidationError{Category: "service", Rule: "problem-base-form", Path: "error_type_base", Found: base,
			Message: "error_type_base is not an absolute URL with a host and with no user, query or fragment, such as https://errors.example.com/my-service/, so the service would not start (ST-DECL-INV135)"})
	}
	return faults
}

// problemBase tells whether the verifier of the runtime takes base as the base of its problem types: the test of authn.New.
func problemBase(base string) bool {
	u, err := url.Parse(base)
	if err != nil || !u.IsAbs() || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return false
	}
	if !utf8.ValidString(base) || strings.TrimSpace(base) != base {
		return false
	}
	for _, r := range base {
		if unicode.IsControl(r) || unicode.In(r, unicode.Cf, unicode.Zl, unicode.Zp) || r == utf8.RuneError {
			return false
		}
	}
	return true
}

// validateDestinationCount refuses more destinations than the outbox worker holds: those that the workers consume and those
// that the active components declare.
func validateDestinationCount(service *types.ServiceDeclaration, facts Facts) []ValidationError {
	names := maps.Clone(facts.Destinations)
	if names == nil {
		names = map[string]bool{}
	}
	for _, name := range consumedDestinations(service.Workers) {
		names[name] = true
	}
	if len(names) <= MaxDestinations {
		return nil
	}
	return []ValidationError{{Category: "worker", Rule: "destination-count", Path: "workers", Found: strconv.Itoa(len(names)), Allowed: []string{fmt.Sprintf("at most %d", MaxDestinations)},
		Message: fmt.Sprintf("the workers and the components of the service have %d outbox destinations, and the outbox worker holds at most %d of a declaration, so the service would not start; let one worker consume the work of several, by one destination with a field that tells the kind of work (ST-DECL-INV135)", len(names), MaxDestinations)}}
}

// nulFaults gives one fault for each text of the declaration that holds a NUL byte, which PostgreSQL takes in no text.
func nulFaults(service *types.ServiceDeclaration) []ValidationError {
	var faults []ValidationError
	seen := map[uintptr]bool{}
	var walk func(path string, v reflect.Value)
	walk = func(path string, v reflect.Value) {
		switch v.Kind() {
		case reflect.String:
			if strings.ContainsRune(v.String(), 0) {
				faults = append(faults, ValidationError{Category: "field", Rule: "nul-byte", Path: path, Found: strconv.Quote(v.String()),
					Message: fmt.Sprintf("the text at %s holds a NUL byte, which PostgreSQL takes in no text; remove it (ST-DECL-INV135)", path)})
			}
		case reflect.Pointer:
			if !v.IsNil() && !seen[v.Pointer()] {
				seen[v.Pointer()] = true
				walk(path, v.Elem())
			}
		case reflect.Interface:
			if !v.IsNil() {
				walk(path, v.Elem())
			}
		case reflect.Slice, reflect.Array:
			for i := range v.Len() {
				walk(fmt.Sprintf("%s[%d]", path, i), v.Index(i))
			}
		case reflect.Map:
			keys := v.MapKeys()
			slices.SortFunc(keys, func(a, b reflect.Value) int { return strings.Compare(fmt.Sprint(a), fmt.Sprint(b)) })
			for _, key := range keys {
				name := strings.Trim(path+"."+fmt.Sprint(key), ".")
				walk(name, key)
				walk(name, v.MapIndex(key))
			}
		case reflect.Struct:
			for i := range v.NumField() {
				field := v.Type().Field(i)
				name, _, _ := strings.Cut(field.Tag.Get("yaml"), ",")
				if !field.IsExported() || name == "-" {
					continue
				}
				// A collection keeps its name apart from its key in the YAML, and an embedded struct has no key.
				if name == "" {
					walk(path, v.Field(i))
					continue
				}
				walk(strings.Trim(path+"."+name, "."), v.Field(i))
			}
		}
	}
	walk("", reflect.ValueOf(service))
	return faults
}

// storedDefault tells whether PostgreSQL reads value as a default of a column of the type typ, whose default is a text: an
// RFC 3339 time for a timestamp, a JSON value for a jsonb, and \x with pairs of hexadecimal digits, or a text with no
// backslash, for bytes.
func storedDefault(typ types.FieldType, value any) bool {
	text, ok := value.(string)
	if !ok {
		return false
	}
	switch typ {
	case types.FieldTypeTimestamp:
		// PostgreSQL has no year 0.
		at, err := time.Parse(time.RFC3339, text)
		return err == nil && at.UTC().Year() >= 1 && at.UTC().Year() <= 9999
	case types.FieldTypeJsonb:
		return json.Valid([]byte(text)) && !unstoredEscape(text)
	case types.FieldTypeBytes:
		if digits, ok := strings.CutPrefix(text, `\x`); ok {
			_, err := hex.DecodeString(digits)
			return err == nil
		}
		return !strings.Contains(text, `\`)
	}
	return true
}

// jsonEscape is one escape of a JSON text.
var jsonEscape = regexp.MustCompile(`\\(?:u[0-9a-fA-F]{4}|.)`)

// unstoredEscape tells whether the JSON text holds an escape that is JSON and that jsonb does not take: \u0000, and one
// half of a surrogate pair with no other half beside it.
func unstoredEscape(text string) bool {
	high := -1 // the end of a high surrogate that waits for its low one
	for _, at := range jsonEscape.FindAllStringIndex(text, -1) {
		escape := text[at[0]:at[1]]
		code := int64(-1)
		if len(escape) == 6 {
			code, _ = strconv.ParseInt(escape[2:], 16, 32)
		}
		low := code >= 0xDC00 && code <= 0xDFFF
		if code == 0 || low != (high == at[0]) {
			return true
		}
		high = -1
		if code >= 0xD800 && code <= 0xDBFF {
			high = at[1]
		}
	}
	return high >= 0
}
