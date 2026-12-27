package files

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"

	"github.com/910-software-solutions/stego/registry/runtime/sealed"
)

// PieceBytes is the size of each piece of a file but the last, before the seal.
const PieceBytes = 256 << 10

// pieceOverhead is what the seal adds to a piece: its random nonce before it and its tag after it.
const pieceOverhead = sealed.NonceSize + sealed.TagSize

// keyBytes is the size of the key of one file.
const keyBytes = 32

// pieceLabel opens the associated data of each piece, so that no other use of a key gives the same associated data.
const pieceLabel = "stego-file-v1"

// ErrOpen is the class of a file or a piece that does not open: of another file, tenant or place, changed, or cut. Its
// text names the file and the number, never a byte of the file.
var ErrOpen = errors.New("files: the file does not open")

// fileKey is the key of one file, which seals and opens its pieces.
type fileKey struct {
	tenant, id string
	aead       cipher.AEAD
}

// keyPlace is the place of the sealed key of a file (ST-SUP-RP16-LC01): the tenant and the file ID.
func keyPlace(tenant, id string) sealed.Place {
	return sealed.Place{Tenant: tenant, Table: Table, Column: KeyColumn, Row: id}
}

// newKey makes the random key of the file id and gives it with its sealed form, the only form that is stored
// (ST-SUP-RP31-LC01).
func newKey(ring *sealed.Ring, tenant, id string) (*fileKey, []byte, error) {
	plain := make([]byte, keyBytes)
	defer clear(plain)
	if _, err := rand.Read(plain); err != nil {
		return nil, nil, fmt.Errorf("files: no random key: %w", err)
	}
	stored, err := ring.Seal(plain, keyPlace(tenant, id))
	if err != nil {
		return nil, nil, err
	}
	key, err := keyOf(tenant, id, plain)
	return key, stored, err
}

// openKey opens the stored key of the file id.
func openKey(ring *sealed.Ring, tenant, id string, stored []byte) (*fileKey, error) {
	plain, err := ring.Open(stored, keyPlace(tenant, id))
	if err != nil {
		return nil, fmt.Errorf("%w: the key of the file %s: %w", ErrOpen, id, err)
	}
	defer clear(plain)
	return keyOf(tenant, id, plain)
}

func keyOf(tenant, id string, plain []byte) (*fileKey, error) {
	if len(plain) != keyBytes {
		return nil, fmt.Errorf("%w: the key of the file %s has another size", ErrOpen, id)
	}
	block, err := aes.NewCipher(plain)
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	return &fileKey{tenant: tenant, id: id, aead: aead}, nil
}

// place gives the associated data of the piece number: the label, a zero byte, the tenant and the file ID each as a
// four-byte length and its bytes, the number, and whether the piece is the last. So a piece of another file or
// tenant, a changed order and a missing last piece do not open.
func (k *fileKey) place(number int, last bool) []byte {
	out := make([]byte, 0, len(pieceLabel)+1+8+len(k.tenant)+len(k.id)+5)
	out = append(out, pieceLabel...)
	out = append(out, 0)
	for _, part := range []string{k.tenant, k.id} {
		out = binary.BigEndian.AppendUint32(out, uint32(len(part)))
		out = append(out, part...)
	}
	out = binary.BigEndian.AppendUint32(out, uint32(number))
	if last {
		return append(out, 1)
	}
	return append(out, 0)
}

// seal seals one piece: a new random nonce, and then the AES-256-GCM ciphertext with its tag. The nonce is random and
// not the number, because a client that goes on with a broken upload can send a piece again with other bytes.
func (k *fileKey) seal(piece []byte, number int, last bool) ([]byte, error) {
	out := make([]byte, sealed.NonceSize, pieceOverhead+len(piece))
	if _, err := rand.Read(out); err != nil {
		return nil, fmt.Errorf("files: no random nonce: %w", err)
	}
	return k.aead.Seal(out, out, piece, k.place(number, last)), nil
}

// open opens the stored piece number.
func (k *fileKey) open(stored []byte, number int, last bool) ([]byte, error) {
	if len(stored) < pieceOverhead {
		return nil, fmt.Errorf("%w: the piece %d of the file %s is cut", ErrOpen, number, k.id)
	}
	plain, err := k.aead.Open(nil, stored[:sealed.NonceSize], stored[sealed.NonceSize:], k.place(number, last))
	if err != nil {
		return nil, fmt.Errorf("%w: the piece %d of the file %s does not match its place or its key", ErrOpen, number, k.id)
	}
	return plain, nil
}

// pieces is the number of pieces of a file of size bytes, and 1 for an empty file, so that each file has a last piece.
func pieces(size int64) int {
	if size <= 0 {
		return 1
	}
	return int((size + PieceBytes - 1) / PieceBytes)
}
