// Package crypto derives keys, encrypts and generates random bytes. It knows
// nothing about entries or files.
package crypto

import (
	"crypto/rand"
	"errors"
	"fmt"

	"golang.org/x/crypto/argon2"
	"golang.org/x/crypto/chacha20poly1305"
	"golang.org/x/text/unicode/norm"
)

const (
	KeySize   = chacha20poly1305.KeySize
	NonceSize = chacha20poly1305.NonceSizeX
	TagSize   = chacha20poly1305.Overhead
	SaltSize  = 16
)

// ErrAuthentication means the key is wrong or the data was changed. The two
// cases cannot be told apart.
var ErrAuthentication = errors.New("authentication failed")

// KDFParams are the Argon2id cost settings.
type KDFParams struct {
	MemoryKiB uint32
	Passes    uint32
	Threads   uint8
}

// DefaultKDF is the second option recommended by RFC 9106, section 4.
var DefaultKDF = KDFParams{MemoryKiB: 64 * 1024, Passes: 3, Threads: 4}

// Validate rejects settings that are too weak, or costly enough for a hostile
// file to exhaust the machine.
func (p KDFParams) Validate() error {
	if p.MemoryKiB < 19*1024 || p.MemoryKiB > 1024*1024 {
		return fmt.Errorf("Argon2id memory of %d KiB is outside 19 MiB to 1 GiB", p.MemoryKiB)
	}
	if p.Passes < 2 || p.Passes > 20 {
		return fmt.Errorf("Argon2id pass count %d is outside 2 to 20", p.Passes)
	}
	if p.Threads < 1 || p.Threads > 16 {
		return fmt.Errorf("Argon2id thread count %d is outside 1 to 16", p.Threads)
	}
	return nil
}

// NormalizePassword returns the password in Unicode NFC, always as a new slice
// that the caller should wipe.
func NormalizePassword(password []byte) []byte {
	// NFC grows UTF-8 text at most three times, so no discarded copy is left
	// behind by a reallocation.
	return norm.NFC.Append(make([]byte, 0, 3*len(password)), password...)
}

// DeriveKey turns a password into a KeySize key with Argon2id.
func DeriveKey(password, salt []byte, p KDFParams) ([]byte, error) {
	if err := p.Validate(); err != nil {
		return nil, err
	}
	if len(salt) != SaltSize {
		return nil, fmt.Errorf("salt is %d bytes, want %d", len(salt), SaltSize)
	}
	normalized := NormalizePassword(password)
	defer Wipe(normalized)
	return argon2.IDKey(normalized, salt, p.Passes, p.MemoryKiB, p.Threads, KeySize), nil
}

// Random returns n bytes from the system's secure generator.
func Random(n int) []byte {
	b := make([]byte, n)
	rand.Read(b) // documented to never return an error
	return b
}

// Seal encrypts plaintext with XChaCha20-Poly1305 under a fresh random nonce.
// additional is authenticated but not encrypted.
func Seal(key, plaintext, additional []byte) (nonce, ciphertext []byte, err error) {
	aead, err := chacha20poly1305.NewX(key)
	if err != nil {
		return nil, nil, err
	}
	nonce = Random(NonceSize)
	return nonce, aead.Seal(nil, nonce, plaintext, additional), nil
}

// Open decrypts what Seal produced, or returns ErrAuthentication.
func Open(key, nonce, ciphertext, additional []byte) ([]byte, error) {
	aead, err := chacha20poly1305.NewX(key)
	if err != nil {
		return nil, err
	}
	if len(nonce) != NonceSize {
		return nil, fmt.Errorf("nonce is %d bytes, want %d", len(nonce), NonceSize)
	}
	plaintext, err := aead.Open(nil, nonce, ciphertext, additional)
	if err != nil {
		return nil, ErrAuthentication
	}
	return plaintext, nil
}

// Wipe overwrites b with zeros. It reduces how long a secret stays in memory but
// guarantees nothing: the runtime, the libraries and swap may hold other copies.
func Wipe(b []byte) {
	clear(b)
}
