package controller

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"unicode/utf8"
)

const MaxProtectedStateBytes = 65536
const stateHeaderSize = 1 + 16 + 32
const MaxStatePlaintextBytes = MaxProtectedStateBytes - stateHeaderSize - 28

var ErrStateProtection = errors.New("protected resource state is invalid")

// StateKey binds encrypted state to one instance, resource, and fixed scope.
// Values come from trusted application state. They are not authorization claims.
type StateKey struct{ Instance, Entity, ResourceID, Scope string }

// StateProtector owns one active key and at most three older read keys.
// Keys must be independent random 32-byte secrets, not passwords. Keep them
// outside the state database and retain read keys until records are re-encrypted.
// The object is immutable and permits concurrent use. It owns no database.
type StateProtector struct {
	active [16]byte
	keys   map[[16]byte][32]byte
}

func (StateProtector) String() string               { return "[protected state keys]" }
func (StateProtector) GoString() string             { return "[protected state keys]" }
func (StateProtector) Format(s fmt.State, _ rune)   { _, _ = s.Write([]byte("[protected state keys]")) }
func (StateProtector) MarshalJSON() ([]byte, error) { return nil, ErrStateProtection }

// ProtectedState prevents implicit formatting or JSON export of plaintext.
// Reveal returns a copy at an explicit application boundary.
type ProtectedState struct{ value []byte }

func (ProtectedState) String() string               { return "[protected state]" }
func (ProtectedState) GoString() string             { return "[protected state]" }
func (ProtectedState) Format(s fmt.State, _ rune)   { _, _ = s.Write([]byte("[protected state]")) }
func (ProtectedState) MarshalJSON() ([]byte, error) { return nil, ErrStateProtection }
func (p ProtectedState) Reveal() []byte             { return bytes.Clone(p.value) }

func NewStateProtector(keys [][]byte) (*StateProtector, error) {
	if len(keys) < 1 || len(keys) > 4 {
		return nil, ErrStateProtection
	}
	p := &StateProtector{keys: map[[16]byte][32]byte{}}
	for i, key := range keys {
		if len(key) != 32 || bytes.Equal(key, make([]byte, 32)) {
			return nil, ErrStateProtection
		}
		sum := sha256.Sum256(key)
		id := [16]byte(sum[:16])
		if _, exists := p.keys[id]; exists {
			return nil, ErrStateProtection
		}
		p.keys[id] = [32]byte(key)
		if i == 0 {
			p.active = id
		}
	}
	return p, nil
}

// NewStateProtectorFromJSON reads one active key and up to three older read keys.
// Use a JSON array of canonical padded base64 strings. Each key contains 32
// independent random bytes. Read the data through a bounded private-file reader;
// keep that file outside the state database. The caller owns and clears data.
func NewStateProtectorFromJSON(data []byte) (*StateProtector, error) {
	if len(data) == 0 || len(data) > 256 {
		return nil, ErrStateProtection
	}
	var values []string
	if json.Unmarshal(data, &values) != nil || len(values) < 1 || len(values) > 4 {
		return nil, ErrStateProtection
	}
	keys := make([][]byte, 0, len(values))
	defer func() {
		for _, key := range keys {
			clear(key)
		}
	}()
	for _, value := range values {
		decoded, err := base64.StdEncoding.Strict().DecodeString(value)
		if err != nil || len(decoded) != 32 || base64.StdEncoding.EncodeToString(decoded) != value {
			clear(decoded)
			return nil, ErrStateProtection
		}
		keys = append(keys, decoded)
	}
	return NewStateProtector(keys)
}
func stateAdditionalData(key StateKey, version int64) ([]byte, error) {
	if version < 1 {
		return nil, ErrStateProtection
	}
	data := []byte("stego.resource-state.v1\x00")
	for _, part := range []struct {
		value string
		limit int
	}{{key.Instance, 128}, {key.Entity, 256}, {key.ResourceID, 256}, {key.Scope, 128}} {
		if part.value == "" || len(part.value) > part.limit || !utf8.ValidString(part.value) || strings.IndexByte(part.value, 0) >= 0 {
			return nil, ErrStateProtection
		}
		data = binary.BigEndian.AppendUint16(data, uint16(len(part.value)))
		data = append(data, part.value...)
	}
	return binary.BigEndian.AppendUint64(data, uint64(version)), nil
}
func stateCipher(master [32]byte, salt, aad []byte) (cipher.AEAD, error) {
	// A fresh 256-bit salt derives a separate AES key for each sealed record.
	// The standard library owns nonce generation and authentication.
	derived, err := hkdf.Key(sha256.New, master[:], salt, string(aad), 32)
	if err != nil {
		return nil, ErrStateProtection
	}
	defer clear(derived)
	block, err := aes.NewCipher(derived)
	if err != nil {
		return nil, ErrStateProtection
	}
	value, err := cipher.NewGCMWithRandomNonce(block)
	if err != nil {
		return nil, ErrStateProtection
	}
	return value, nil
}

// Seal binds the data to the next record version before a compare-and-swap save.
// A failed save requires a new read; this method does not retry storage or effects.
func (p *StateProtector) Seal(key StateKey, version int64, plain []byte) ([]byte, error) {
	if p == nil || len(plain) > MaxStatePlaintextBytes {
		return nil, ErrStateProtection
	}
	master, ok := p.keys[p.active]
	if !ok {
		return nil, ErrStateProtection
	}
	aad, err := stateAdditionalData(key, version)
	if err != nil {
		return nil, err
	}
	header := make([]byte, stateHeaderSize)
	header[0] = 1
	copy(header[1:17], p.active[:])
	if _, err = rand.Read(header[17:]); err != nil {
		return nil, ErrStateProtection
	}
	aad = append(aad, header...)
	value, err := stateCipher(master, header[17:], aad)
	if err != nil {
		return nil, err
	}
	return value.Seal(header, nil, plain, aad), nil
}

// CheckStateEnvelope checks framing and bounds without a decryption key.
// It cannot prove authentication or that a writer encrypted the contents.
// Use Open before any protected contents are used.
func CheckStateEnvelope(sealed []byte) error {
	if len(sealed) < stateHeaderSize+28 || len(sealed) > MaxProtectedStateBytes || sealed[0] != 1 {
		return ErrStateProtection
	}
	return nil
}

// Open rejects changes to the record key, version, envelope, or ciphertext.
// The caller supplies the version from its trusted store. Encryption alone
// cannot detect restoration of an entire database to an older valid snapshot.
func (p *StateProtector) Open(key StateKey, version int64, sealed []byte) (ProtectedState, error) {
	empty := ProtectedState{}
	if p == nil || CheckStateEnvelope(sealed) != nil {
		return empty, ErrStateProtection
	}
	id := [16]byte(sealed[1:17])
	master, ok := p.keys[id]
	if !ok {
		return empty, ErrStateProtection
	}
	aad, err := stateAdditionalData(key, version)
	if err != nil {
		return empty, err
	}
	aad = append(aad, sealed[:stateHeaderSize]...)
	value, err := stateCipher(master, sealed[17:stateHeaderSize], aad)
	if err != nil {
		return empty, err
	}
	plain, err := value.Open(nil, nil, sealed[stateHeaderSize:], aad)
	if err != nil {
		return empty, ErrStateProtection
	}
	return ProtectedState{value: plain}, nil
}
