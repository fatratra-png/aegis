package vault

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/fatratra-png/aegis/internal/crypto"
	"github.com/fatratra-png/aegis/internal/model"
)

// The layout is documented in docs/file-format.md. Changing it breaks existing
// vaults.
const (
	magic         = "AEGISVLT"
	formatVersion = 1
	maxFileSize   = 64 << 20
	paddingBlock  = 4096

	offVersion       = 8
	offID            = offVersion + 2
	offKDF           = offID + 16
	offSalt          = offKDF + 4 + 4 + 1
	offKeyNonce      = offSalt + crypto.SaltSize
	offWrappedKey    = offKeyNonce + crypto.NonceSize
	offContentsNonce = offWrappedKey + crypto.KeySize + crypto.TagSize
	offContents      = offContentsNonce + crypto.NonceSize
	minFileSize      = offContents + paddingBlock + crypto.TagSize
)

var (
	ErrNotVault     = errors.New("this is not an Aegis vault")
	ErrNewerVersion = errors.New("this vault was created by a newer version of Aegis: update Aegis to open it")
	ErrDamaged      = errors.New("the vault is damaged or was modified")
	ErrTooLarge     = errors.New("the vault is over the 64 MiB limit")
	// ErrWrongPassword covers both cases on purpose: they cannot be told apart.
	//lint:ignore ST1005 the specification fixes this text
	ErrWrongPassword = errors.New("Wrong password or damaged vault")
)

// checkFile validates everything that can be checked without a key, so a hostile
// file is rejected before the expensive key derivation. After it succeeds, every
// offset above is within raw.
func checkFile(raw []byte) (crypto.KDFParams, error) {
	var kdf crypto.KDFParams
	if len(raw) > maxFileSize {
		return kdf, ErrTooLarge
	}
	if !bytes.HasPrefix(raw, []byte(magic)) {
		return kdf, ErrNotVault
	}
	if len(raw) < offID {
		return kdf, ErrDamaged
	}
	switch version := binary.LittleEndian.Uint16(raw[offVersion:]); {
	case version > formatVersion:
		return kdf, ErrNewerVersion
	case version != formatVersion:
		return kdf, ErrDamaged
	}
	if len(raw) < minFileSize || (len(raw)-minFileSize)%paddingBlock != 0 {
		return kdf, ErrDamaged
	}
	kdf.MemoryKiB = binary.LittleEndian.Uint32(raw[offKDF:])
	kdf.Passes = binary.LittleEndian.Uint32(raw[offKDF+4:])
	kdf.Threads = raw[offKDF+8]
	if err := kdf.Validate(); err != nil {
		return kdf, fmt.Errorf("%w: %w", ErrDamaged, err)
	}
	return kdf, nil
}

// newKeySection builds the file's first part, up to and including the encrypted
// vault key, around a new random salt and a new random vault key.
func newKeySection(id, password []byte, kdf crypto.KDFParams) (section, vaultKey []byte, err error) {
	section = append(section, magic...)
	section = binary.LittleEndian.AppendUint16(section, formatVersion)
	section = append(section, id...)
	section = binary.LittleEndian.AppendUint32(section, kdf.MemoryKiB)
	section = binary.LittleEndian.AppendUint32(section, kdf.Passes)
	section = append(section, kdf.Threads)
	section = append(section, crypto.Random(crypto.SaltSize)...)

	wrappingKey, err := crypto.DeriveKey(password, section[offSalt:], kdf)
	if err != nil {
		return nil, nil, err
	}
	defer crypto.Wipe(wrappingKey)
	vaultKey = crypto.Random(crypto.KeySize)
	nonce, wrapped, err := crypto.Seal(wrappingKey, vaultKey, section)
	if err != nil {
		return nil, nil, err
	}
	section = append(section, nonce...)
	return append(section, wrapped...), vaultKey, nil
}

// unwrapKey recovers the vault key from a file that passed checkFile.
func unwrapKey(raw, password []byte, kdf crypto.KDFParams) ([]byte, error) {
	wrappingKey, err := crypto.DeriveKey(password, raw[offSalt:offKeyNonce], kdf)
	if err != nil {
		return nil, err
	}
	defer crypto.Wipe(wrappingKey)
	key, err := crypto.Open(wrappingKey, raw[offKeyNonce:offWrappedKey],
		raw[offWrappedKey:offContentsNonce], raw[:offKeyNonce])
	if err != nil {
		return nil, ErrWrongPassword
	}
	return key, nil
}

// encode returns a complete vault file: the key section, then data encrypted
// under a fresh nonce.
func encode(keySection, vaultKey []byte, data model.Data) ([]byte, error) {
	plaintext, err := encodeContents(data)
	if err != nil {
		return nil, err
	}
	defer crypto.Wipe(plaintext)
	if offContents+len(plaintext)+crypto.TagSize > maxFileSize {
		return nil, ErrTooLarge // Open would refuse the file
	}
	nonce, sealed, err := crypto.Seal(vaultKey, plaintext, keySection[:offKDF])
	if err != nil {
		return nil, err
	}
	return bytes.Join([][]byte{keySection, nonce, sealed}, nil), nil
}

// decryptContents reads the data of a file that passed checkFile.
func decryptContents(raw, vaultKey []byte) (model.Data, error) {
	plaintext, err := crypto.Open(vaultKey, raw[offContentsNonce:offContents], raw[offContents:], raw[:offKDF])
	if err != nil {
		return model.Data{}, ErrDamaged
	}
	defer crypto.Wipe(plaintext)
	return decodeContents(plaintext)
}

func encodeContents(data model.Data) ([]byte, error) {
	text, err := json.Marshal(data)
	if err != nil {
		return nil, err
	}
	defer crypto.Wipe(text)
	size := (4 + len(text) + paddingBlock - 1) / paddingBlock * paddingBlock
	plaintext := make([]byte, size)
	binary.LittleEndian.PutUint32(plaintext, uint32(len(text)))
	copy(plaintext[4:], text)
	return plaintext, nil
}

// decodeContents never includes the cause in its error: a JSON error can quote
// the decrypted text.
func decodeContents(plaintext []byte) (model.Data, error) {
	if len(plaintext) < 4 {
		return model.Data{}, ErrDamaged
	}
	size, rest := binary.LittleEndian.Uint32(plaintext), plaintext[4:]
	if uint64(size) > uint64(len(rest)) {
		return model.Data{}, ErrDamaged
	}
	text := rest[:size]
	// Decoder alone would accept trailing data.
	if !json.Valid(text) {
		return model.Data{}, ErrDamaged
	}
	var data model.Data
	decoder := json.NewDecoder(bytes.NewReader(text))
	// An ignored field would be lost at the next save.
	decoder.DisallowUnknownFields()
	if decoder.Decode(&data) != nil {
		return model.Data{}, ErrDamaged
	}
	return data, nil
}
