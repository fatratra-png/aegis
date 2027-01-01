package crypto

import (
	"bytes"
	"errors"
	"testing"
)

var testKDF = KDFParams{MemoryKiB: 19 * 1024, Passes: 2, Threads: 1}

func TestSealAndOpen(t *testing.T) {
	key, text, additional := Random(KeySize), []byte("fake secret"), []byte("header")
	nonce, sealed, err := Seal(key, text, additional)
	if err != nil {
		t.Fatal(err)
	}
	got, err := Open(key, nonce, sealed, additional)
	if err != nil || !bytes.Equal(got, text) {
		t.Fatalf("Open = %q, %v", got, err)
	}

	flip := func(b []byte) []byte {
		b = bytes.Clone(b)
		b[0] ^= 1
		return b
	}
	for name, open := range map[string]func() ([]byte, error){
		"key":        func() ([]byte, error) { return Open(flip(key), nonce, sealed, additional) },
		"nonce":      func() ([]byte, error) { return Open(key, flip(nonce), sealed, additional) },
		"ciphertext": func() ([]byte, error) { return Open(key, nonce, flip(sealed), additional) },
		"additional": func() ([]byte, error) { return Open(key, nonce, sealed, flip(additional)) },
		"too short":  func() ([]byte, error) { return Open(key, nonce, nil, additional) },
	} {
		if got, err := open(); !errors.Is(err, ErrAuthentication) || got != nil {
			t.Errorf("changed %s: got %q, %v", name, got, err)
		}
	}
}

func TestSealNeverReusesANonce(t *testing.T) {
	key := Random(KeySize)
	n1, c1, _ := Seal(key, []byte("same"), nil)
	n2, c2, _ := Seal(key, []byte("same"), nil)
	if bytes.Equal(n1, n2) || bytes.Equal(c1, c2) {
		t.Error("two encryptions of the same text are identical")
	}
}

func TestDeriveKeyNormalizesAccents(t *testing.T) {
	salt := Random(SaltSize)
	composed, err := DeriveKey([]byte("caf\u00e9 fake passphrase"), salt, testKDF)
	if err != nil {
		t.Fatal(err)
	}
	input := []byte("cafe\u0301 fake passphrase")
	before := bytes.Clone(input)
	decomposed, err := DeriveKey(input, salt, testKDF)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(composed, decomposed) {
		t.Error("the two spellings of é give different keys")
	}
	if !bytes.Equal(input, before) {
		t.Error("DeriveKey changed the caller's password")
	}
	other, _ := DeriveKey([]byte("caf\u00e9 fake passphrase"), Random(SaltSize), testKDF)
	if bytes.Equal(composed, other) {
		t.Error("a different salt gives the same key")
	}
}

func TestKDFLimits(t *testing.T) {
	const minMem, maxMem = 19 * 1024, 1024 * 1024
	for _, p := range []KDFParams{DefaultKDF, {minMem, 2, 1}, {maxMem, 20, 16}} {
		if err := p.Validate(); err != nil {
			t.Errorf("%+v: %v", p, err)
		}
	}
	for _, p := range []KDFParams{
		{minMem - 1, 2, 1}, {maxMem + 1, 2, 1},
		{minMem, 1, 1}, {minMem, 21, 1},
		{minMem, 2, 0}, {minMem, 2, 17},
	} {
		if p.Validate() == nil {
			t.Errorf("%+v was accepted", p)
		}
		if _, err := DeriveKey([]byte("fake"), Random(SaltSize), p); err == nil {
			t.Errorf("DeriveKey ran with %+v", p)
		}
	}
}

func TestWipe(t *testing.T) {
	b := []byte("fake secret")
	if Wipe(b); !bytes.Equal(b, make([]byte, len(b))) {
		t.Errorf("after Wipe: %q", b)
	}
}
