// Package vault defines the vault file format and handles loading, saving and
// locking.
package vault

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"unicode/utf8"

	"github.com/fatratra-png/aegis/internal/crypto"
	"github.com/fatratra-png/aegis/internal/model"
)

// MinPasswordLength is in characters, not bytes.
const MinPasswordLength = 12

var (
	ErrExists           = errors.New("a vault already exists here")
	ErrBackupExists     = errors.New("there is no vault here, but there is a backup of one: restore it or move it away first")
	ErrPasswordTooShort = fmt.Errorf("the master password needs at least %d characters", MinPasswordLength)
	ErrLocked           = errors.New("another Aegis is saving this vault: nothing was written, try again")
	ErrChanged          = errors.New("the vault file was changed or removed since it was opened: nothing was written, open it again")
	ErrClosed           = errors.New("the vault is locked")
	// ErrOldBackup means a password change succeeded but left the old backup.
	ErrOldBackup = errors.New("the master password was changed, but the .bak file could not be replaced and still opens with the old password")
	// ErrNotFlushed means a save succeeded but a power cut could still undo it.
	ErrNotFlushed = errors.New("the vault was saved, but the system could not confirm that it is safely on disk")
)

// Vault is an open vault. It is not safe for concurrent use.
type Vault struct {
	path string
	// header is the start of the file as last read or written, up to the
	// contents. Its random nonce changes at every save, so it identifies the version.
	header []byte
	key    []byte
	data   model.Data

	// beforeStep lets tests interrupt a save. It is nil outside tests.
	beforeStep func(step string) error
}

// DefaultPath is the vault's place in the user's data folder.
func DefaultPath() (string, error) {
	dir, err := dataDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(dir, "aegis", "vault.aegis"), nil
}

// Create makes a new empty vault. It never overwrites an existing one. With
// ErrNotFlushed, the vault exists and is returned too.
func Create(path string, password []byte) (*Vault, error) {
	return create(path, password, crypto.DefaultKDF)
}

func create(path string, password []byte, kdf crypto.KDFParams) (*Vault, error) {
	if err := checkPassword(password); err != nil {
		return nil, err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, err
	}
	section, key, err := newKeySection(crypto.Random(offKDF-offID), password, kdf)
	if err != nil {
		return nil, err
	}
	v := &Vault{path: path}
	if err := v.commit(section, key, model.Data{}, false); err != nil {
		if v.key == nil {
			crypto.Wipe(key)
			return nil, err
		}
		return v, err
	}
	return v, nil
}

// Open reads and decrypts a vault.
func Open(path string, password []byte) (*Vault, error) {
	// Saving replaces the file, which would otherwise replace a link to it.
	path, err := filepath.EvalSymlinks(path)
	if err != nil {
		return nil, err
	}
	raw, err := readFile(path)
	if err != nil {
		return nil, err
	}
	kdf, err := checkFile(raw)
	if err != nil {
		return nil, err
	}
	key, err := unwrapKey(raw, password, kdf)
	if err != nil {
		return nil, err
	}
	data, err := decryptContents(raw, key)
	if err != nil {
		crypto.Wipe(key)
		return nil, err
	}
	return &Vault{path: path, header: bytes.Clone(raw[:offContents]), key: key, data: data}, nil
}

// Data returns a copy of the contents. Use Update to change them.
func (v *Vault) Data() model.Data {
	return v.data.Clone()
}

// Update applies change to a copy of the contents and saves it. If change or the
// save fails, the open vault keeps its previous contents.
func (v *Vault) Update(change func(*model.Data) error) error {
	if v.key == nil {
		return ErrClosed
	}
	next := v.data.Clone()
	if err := change(&next); err != nil {
		return err
	}
	return v.commit(v.header[:offContentsNonce], v.key, next, false)
}

// ChangePassword re-encrypts everything under a new salt and a new vault key. A
// kept vault key would let the old password, with an old copy of the file, open
// every later version.
func (v *Vault) ChangePassword(password []byte) error {
	return v.changePassword(password, crypto.DefaultKDF)
}

func (v *Vault) changePassword(password []byte, kdf crypto.KDFParams) error {
	if v.key == nil {
		return ErrClosed
	}
	if err := checkPassword(password); err != nil {
		return err
	}
	section, key, err := newKeySection(v.header[offID:offKDF], password, kdf)
	if err != nil {
		return err
	}
	old := v.key
	err = v.commit(section, key, v.data, true)
	if &v.key[0] == &old[0] {
		crypto.Wipe(key) // nothing was saved
	} else {
		crypto.Wipe(old)
	}
	return err
}

// Close drops the key and the contents. See crypto.Wipe for what this does not
// guarantee.
func (v *Vault) Close() {
	crypto.Wipe(v.key)
	v.key = nil
	v.data = model.Data{}
}

func checkPassword(password []byte) error {
	normalized := crypto.NormalizePassword(password)
	defer crypto.Wipe(normalized)
	if utf8.RuneCount(normalized) < MinPasswordLength {
		return ErrPasswordTooShort
	}
	return nil
}

// commit saves data, and updates v only once the new file is in place.
func (v *Vault) commit(keySection, key []byte, data model.Data, newPassword bool) error {
	raw, err := encode(keySection, key, data)
	if err != nil {
		return err
	}
	unlock, err := lockFile(v.path + ".lock")
	if err != nil {
		return err
	}
	defer unlock()

	if err := v.replaceFile(raw); err != nil {
		return err
	}
	v.header, v.key, v.data = bytes.Clone(raw[:offContents]), key, data

	var problems []error
	if newPassword {
		if err := v.replaceBackup(raw); err != nil {
			problems = append(problems, fmt.Errorf("%w: %w", ErrOldBackup, err))
		}
	}
	if err := v.step("flush folder"); err != nil {
		problems = append(problems, fmt.Errorf("%w: %w", ErrNotFlushed, err))
	} else if err := syncDir(filepath.Dir(v.path)); err != nil {
		problems = append(problems, fmt.Errorf("%w: %w", ErrNotFlushed, err))
	}
	return errors.Join(problems...)
}

// replaceFile swaps in a new vault file, keeping the previous one as the backup.
// A vault that opens exists at every moment, and a failure leaves the old one.
func (v *Vault) replaceFile(raw []byte) error {
	current, err := v.currentFile()
	if err != nil {
		return err
	}
	temp := v.path + ".tmp"
	if err := v.writeTemp(temp, raw); err != nil {
		return err
	}
	if current != nil {
		if err := v.replaceBackup(current); err != nil {
			os.Remove(temp)
			return err
		}
	}
	return v.rename(temp, v.path)
}

// currentFile returns the file about to be replaced, or nil for a new vault. It
// fails if the file is not the version that v knows.
func (v *Vault) currentFile() ([]byte, error) {
	if v.header == nil {
		for _, file := range []struct {
			path  string
			found error
		}{{v.path, ErrExists}, {v.path + ".bak", ErrBackupExists}} {
			if _, err := os.Lstat(file.path); err == nil {
				return nil, file.found
			} else if !errors.Is(err, fs.ErrNotExist) {
				return nil, err
			}
		}
		return nil, nil
	}
	current, err := readFile(v.path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, ErrChanged
	}
	if err != nil {
		return nil, err
	}
	if !bytes.HasPrefix(current, v.header) {
		return nil, ErrChanged
	}
	return current, nil
}

func (v *Vault) replaceBackup(raw []byte) error {
	// A copy, not a rename of the vault: the vault itself must never be missing.
	temp := v.path + ".bak.tmp"
	if err := v.writeTemp(temp, raw); err != nil {
		return err
	}
	return v.rename(temp, v.path+".bak")
}

// writeTemp writes a private file and flushes it to disk. The caller holds the
// lock, so a file already there is a leftover from a crash.
func (v *Vault) writeTemp(path string, raw []byte) (err error) {
	if err := v.step("create " + filepath.Base(path)); err != nil {
		return err
	}
	if err := os.Remove(path); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	defer func() {
		if err != nil {
			f.Close()
			os.Remove(path)
		}
	}()
	if err := v.step("write " + filepath.Base(path)); err != nil {
		return err
	}
	if _, err := f.Write(raw); err != nil {
		return err
	}
	if err := v.step("flush " + filepath.Base(path)); err != nil {
		return err
	}
	if err := f.Sync(); err != nil {
		return err
	}
	return f.Close()
}

func (v *Vault) rename(from, to string) error {
	err := v.step("rename to " + filepath.Base(to))
	if err == nil {
		err = os.Rename(from, to)
	}
	if err != nil {
		os.Remove(from)
	}
	return err
}

func (v *Vault) step(name string) error {
	if v.beforeStep == nil {
		return nil
	}
	return v.beforeStep(name)
}

func readFile(path string) ([]byte, error) {
	info, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	// Opening a pipe or a device could block forever.
	if !info.Mode().IsRegular() {
		return nil, ErrNotVault
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	// One byte over the limit is enough for checkFile to refuse the file.
	return io.ReadAll(io.LimitReader(f, maxFileSize+1))
}
