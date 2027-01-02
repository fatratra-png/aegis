package vault

import (
	"bytes"
	"encoding/binary"
	"testing"

	"github.com/fatratra-png/aegis/internal/crypto"
	"github.com/fatratra-png/aegis/internal/model"
)

// FuzzCheckFile covers everything done to a file before the key derivation, then
// decrypts with a fixed key. It skips Argon2id, which would slow it to a crawl.
func FuzzCheckFile(f *testing.F) {
	section, key, err := newKeySection(make([]byte, offKDF-offID), password, testKDF)
	if err != nil {
		f.Fatal(err)
	}
	raw, err := encode(section, key, model.Data{})
	if err != nil {
		f.Fatal(err)
	}
	f.Add(raw)
	f.Add(raw[:offContents])
	f.Add([]byte(magic))
	f.Add([]byte{})
	f.Fuzz(func(t *testing.T, raw []byte) {
		kdf, err := checkFile(raw)
		if err != nil {
			return
		}
		if kdf.Validate() != nil || len(raw) < minFileSize {
			t.Fatalf("accepted %d bytes with %+v", len(raw), kdf)
		}
		if _, err := crypto.Open(key, raw[offKeyNonce:offWrappedKey], raw[offWrappedKey:offContentsNonce], raw[:offKeyNonce]); err == nil {
			t.Fatal("the key section opened with an unrelated key")
		}
		_, _ = decryptContents(raw, key)
	})
}

// FuzzDecodeContents covers the parser behind the encryption.
func FuzzDecodeContents(f *testing.F) {
	good, err := encodeContents(model.Data{Entries: []model.Entry{{Name: "fake", CreatedAt: now}}})
	if err != nil {
		f.Fatal(err)
	}
	f.Add(bytes.TrimRight(good, "\x00"))
	f.Add([]byte{})
	f.Add(binary.LittleEndian.AppendUint32(nil, 1<<32-1))
	f.Fuzz(func(t *testing.T, plaintext []byte) {
		data, err := decodeContents(plaintext)
		if err != nil {
			return
		}
		again, err := encodeContents(data)
		if err != nil {
			return // such as a year that JSON cannot write
		}
		if _, err := decodeContents(again); err != nil {
			t.Fatalf("accepted contents cannot be read after a save: %v", err)
		}
	})
}
