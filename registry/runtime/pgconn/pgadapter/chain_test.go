package pgadapter

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"reflect"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5/pgconn"
)

// privateMarker is the password, or a part of the connection settings that stands for one, that no output of the
// database code may hold (ST-SUP-RC01-OC13-T01).
const privateMarker = "pw-MARK-7f3"

func TestPrivateChainSearch(t *testing.T) {
	t.Run("ST-SUP-RC01-OC13-T01 No credential reaches a log, a metric or an error of the emitted database code", testPrivateChainSearch)
}

// testPrivateChainSearch proves the search of the other cases of the test: it finds the marker in a field that is not
// exported, behind a pointer and in each error of Unwrap() []error, and a *pgconn.ConnectError anywhere in the chain;
// and it finds nothing in an error without the marker. A search that finds nothing would let every case pass.
func testPrivateChainSearch(t *testing.T) {
	type hidden struct{ value *string }
	marker := "dial " + privateMarker
	for name, err := range map[string]error{
		"a field that is not exported": fmt.Errorf("outer: %w", &privateHolder{held: hidden{value: &marker}}),
		"an error of a joined chain":   errors.Join(errors.New("first"), fmt.Errorf("second: %w", errors.New(marker))),
		"the text of the error":        errors.New("text " + privateMarker),
		"a connect error of pgx":       fmt.Errorf("wrapped: %w", privateConnect{}),
	} {
		if len(privateChainFaults(err)) == 0 {
			t.Errorf("the search finds nothing in %s", name)
		}
	}
	if len(privateChainFaults(errors.New("x"), "a log line with "+privateMarker)) == 0 {
		t.Error("the search finds nothing in a log line")
	}
	if faults := privateChainFaults(errors.Join(errors.New("database connection failed"), &pgconn.PgError{Code: "28P01"})); len(faults) != 0 {
		t.Errorf("the search finds faults in an error without the marker: %v", faults)
	}
}

// privateHolder is an error that holds a value in a field that is not exported.
type privateHolder struct{ held any }

func (privateHolder) Error() string { return "holder" }

// privateConnect is an error that errors.As reads as a *pgconn.ConnectError, whose own Error needs a configuration
// and a cause that only pgx can set.
type privateConnect struct{}

func (privateConnect) Error() string { return "connect" }

func (privateConnect) As(target any) bool {
	if connect, ok := target.(**pgconn.ConnectError); ok {
		*connect = &pgconn.ConnectError{}
		return true
	}
	return false
}

// privateChainFaults gives a fault for each pgx error in the chain of err that keeps the connection settings, and for
// each text of the chain, each string that its values hold and each text of others that holds the marker.
func privateChainFaults(err error, others ...string) []string {
	var faults []string
	var connect *pgconn.ConnectError
	if errors.As(err, &connect) {
		faults = append(faults, fmt.Sprintf("the error chain holds a *pgconn.ConnectError, whose Config holds the password: %T", err))
	}
	var parse *pgconn.ParseConfigError
	if errors.As(err, &parse) {
		faults = append(faults, fmt.Sprintf("the error chain holds a *pgconn.ParseConfigError, whose ConnString holds the password: %T", err))
	}
	for _, text := range append(errorTexts(err), others...) {
		if strings.Contains(text, privateMarker) {
			faults = append(faults, fmt.Sprintf("the credential reached the output of the database code: %q", strings.ReplaceAll(text, privateMarker, "<marker>")))
		}
	}
	return faults
}

// privateServer listens on a loopback port for a stand-in of a PostgreSQL server and gives its address. answer gets
// each connection after the startup message, with the settings of that message, such as user and database. The
// listener closes when the test ends.
func privateServer(t *testing.T, answer func(conn net.Conn, settings map[string]string)) string {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = listener.Close() })
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				settings, err := privateStartup(conn)
				if err != nil {
					return
				}
				answer(conn, settings)
			}()
		}
	}()
	return listener.Addr().String()
}

// privateStartup reads the startup message of a client that sends no SSL request (sslmode=disable) and gives its
// settings.
func privateStartup(conn net.Conn) (map[string]string, error) {
	var head [8]byte
	if _, err := io.ReadFull(conn, head[:]); err != nil {
		return nil, err
	}
	size := binary.BigEndian.Uint32(head[:4])
	if size < 8 || size > 1<<16 || binary.BigEndian.Uint32(head[4:]) != 196608 {
		return nil, errors.New("not a startup message of protocol 3.0")
	}
	body := make([]byte, size-8)
	if _, err := io.ReadFull(conn, body); err != nil {
		return nil, err
	}
	settings := map[string]string{}
	fields := strings.Split(string(body), "\x00")
	for i := 0; i+1 < len(fields); i += 2 {
		settings[fields[i]] = fields[i+1]
	}
	return settings, nil
}

// privateRefusal writes the error response of a server that refuses the connection with code and message.
func privateRefusal(conn net.Conn, code, message string) {
	var fields []byte
	for _, field := range [][2]string{{"S", "FATAL"}, {"V", "FATAL"}, {"C", code}, {"M", message}} {
		fields = append(append(append(fields, field[0][0]), field[1]...), 0)
	}
	fields = append(fields, 0)
	response := binary.BigEndian.AppendUint32([]byte{'E'}, uint32(len(fields)+4))
	_, _ = conn.Write(append(response, fields...))
}

// privateClosedPort gives a loopback address on which nothing listens.
func privateClosedPort(t *testing.T) string {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	address := listener.Addr().String()
	_ = listener.Close()
	return address
}

// errorTexts gives the text of err and of each error that it wraps, with each string that their fields hold,
// exported or not.
func errorTexts(err error) []string {
	if err == nil {
		return nil
	}
	texts := []string{err.Error(), fmt.Sprintf("%+v", err)}
	texts = append(texts, valueStrings(reflect.ValueOf(err), map[uintptr]bool{}, 0)...)
	switch wrapped := err.(type) {
	case interface{ Unwrap() error }:
		texts = append(texts, errorTexts(wrapped.Unwrap())...)
	case interface{ Unwrap() []error }:
		for _, inner := range wrapped.Unwrap() {
			texts = append(texts, errorTexts(inner)...)
		}
	}
	return texts
}

// valueStrings gives each string that v holds, through pointers, interfaces, structs, slices and maps, to a depth
// of 8. It reads fields that are not exported too, and visits each pointer once.
func valueStrings(v reflect.Value, seen map[uintptr]bool, depth int) []string {
	if !v.IsValid() || depth > 8 {
		return nil
	}
	switch v.Kind() {
	case reflect.String:
		return []string{v.String()}
	case reflect.Pointer:
		if v.IsNil() || seen[v.Pointer()] {
			return nil
		}
		seen[v.Pointer()] = true
		return valueStrings(v.Elem(), seen, depth+1)
	case reflect.Interface:
		return valueStrings(v.Elem(), seen, depth+1)
	case reflect.Struct:
		var texts []string
		for i := range v.NumField() {
			texts = append(texts, valueStrings(v.Field(i), seen, depth+1)...)
		}
		return texts
	case reflect.Slice, reflect.Array:
		if v.Kind() == reflect.Slice && v.Type().Elem().Kind() == reflect.Uint8 {
			return []string{string(v.Bytes())}
		}
		var texts []string
		for i := range v.Len() {
			texts = append(texts, valueStrings(v.Index(i), seen, depth+1)...)
		}
		return texts
	case reflect.Map:
		var texts []string
		for _, key := range v.MapKeys() {
			texts = append(texts, valueStrings(key, seen, depth+1)...)
			texts = append(texts, valueStrings(v.MapIndex(key), seen, depth+1)...)
		}
		return texts
	}
	return nil
}
