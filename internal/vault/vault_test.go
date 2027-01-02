package vault

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/fatratra-png/aegis/internal/crypto"
	"github.com/fatratra-png/aegis/internal/model"
)

const fakeSecret = "FAKE-SECRET-DO-NOT-LEAK"

var (
	password    = []byte("fake master password")
	newPassword = []byte("another fake password")
	now         = time.Date(2027, 1, 1, 12, 0, 0, 0, time.UTC)
	// The cheapest accepted settings keep the tests fast.
	testKDF = crypto.KDFParams{MemoryKiB: 19 * 1024, Passes: 2, Threads: 1}
)

// newVault creates a vault that holds one entry and has a backup.
func newVault(t *testing.T) *Vault {
	t.Helper()
	v, err := create(filepath.Join(t.TempDir(), "aegis", "test.aegis"), password, testKDF)
	if err != nil {
		t.Fatal(err)
	}
	if err := v.Update(add("first")); err != nil {
		t.Fatal(err)
	}
	return v
}

func add(name string) func(*model.Data) error {
	return func(d *model.Data) error {
		_, err := d.Add(model.Entry{Name: name, Password: fakeSecret}, now)
		return err
	}
}

func mustRead(t *testing.T, path string) []byte {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

// names opens a vault and returns its entry names.
func names(t *testing.T, path string, password []byte) string {
	t.Helper()
	v, err := Open(path, password)
	if err != nil {
		t.Fatalf("opening %s: %v", filepath.Base(path), err)
	}
	var names []string
	for _, e := range v.Data().Entries {
		names = append(names, e.Name)
	}
	return strings.Join(names, ",")
}

func TestSaveAndReopen(t *testing.T) {
	v := newVault(t)
	got, err := Open(v.path, password)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(got.Data(), v.Data()) || len(got.Data().Entries) != 1 {
		t.Errorf("reopened: %+v, want %+v", got.Data(), v.Data())
	}
	if got := names(t, v.path+".bak", password); got != "" {
		t.Errorf("the backup holds %q, want the previous, empty version", got)
	}
}

func TestCreateUsesDefaultSettings(t *testing.T) {
	path := filepath.Join(t.TempDir(), "test.aegis")
	if _, err := Create(path, password); err != nil {
		t.Fatal(err)
	}
	if kdf, err := checkFile(mustRead(t, path)); err != nil || kdf != crypto.DefaultKDF {
		t.Errorf("settings %+v, %v", kdf, err)
	}
}

func TestCreateNeverOverwrites(t *testing.T) {
	v := newVault(t)
	before := mustRead(t, v.path)
	if _, err := create(v.path, password, testKDF); !errors.Is(err, ErrExists) {
		t.Errorf("over a vault: %v", err)
	}
	if !bytes.Equal(before, mustRead(t, v.path)) {
		t.Error("the vault was changed")
	}
	os.Remove(v.path)
	if _, err := create(v.path, password, testKDF); !errors.Is(err, ErrBackupExists) {
		t.Errorf("next to a lone backup: %v", err)
	}
}

func TestPasswordLengthCountsCharacters(t *testing.T) {
	path := filepath.Join(t.TempDir(), "test.aegis")
	// 11 characters, but 22 bytes, and 22 characters before normalisation.
	for _, short := range []string{strings.Repeat("\u00e9", 11), strings.Repeat("e\u0301", 11)} {
		if _, err := create(path, []byte(short), testKDF); !errors.Is(err, ErrPasswordTooShort) {
			t.Errorf("%q: %v", short, err)
		}
	}
	v, err := create(path, []byte(strings.Repeat("\u00e9", 12)), testKDF)
	if err != nil {
		t.Fatal(err)
	}
	if err := v.changePassword([]byte("short"), testKDF); !errors.Is(err, ErrPasswordTooShort) {
		t.Errorf("changing to a short password: %v", err)
	}
	// The same password typed on a system that separates accents.
	names(t, path, []byte(strings.Repeat("e\u0301", 12)))
}

func TestWrongPassword(t *testing.T) {
	v := newVault(t)
	if _, err := Open(v.path, newPassword); !errors.Is(err, ErrWrongPassword) {
		t.Errorf("got %v", err)
	}
	if ErrWrongPassword.Error() != "Wrong password or damaged vault" {
		t.Errorf("message: %q", ErrWrongPassword)
	}
}

func TestOneChangedByteIsDetected(t *testing.T) {
	v := newVault(t)
	good := mustRead(t, v.path)
	path := filepath.Join(t.TempDir(), "changed.aegis")
	for _, tt := range []struct {
		section string
		offset  int
		want    error
	}{
		{"magic", 0, ErrNotVault},
		{"version", offVersion, ErrDamaged}, // 1 becomes 0
		{"vault ID", offID, ErrWrongPassword},
		{"memory", offKDF, ErrWrongPassword}, // 1 KiB more: still in range
		{"passes", offKDF + 4, ErrWrongPassword},
		{"threads", offKDF + 8, ErrDamaged}, // 1 becomes 0
		{"salt", offSalt, ErrWrongPassword},
		{"key nonce", offKeyNonce, ErrWrongPassword},
		{"encrypted key", offWrappedKey, ErrWrongPassword},
		{"key tag", offContentsNonce - 1, ErrWrongPassword},
		{"contents nonce", offContentsNonce, ErrDamaged},
		{"contents", offContents, ErrDamaged},
		{"contents tag", len(good) - 1, ErrDamaged},
	} {
		raw := bytes.Clone(good)
		raw[tt.offset] ^= 1
		if err := os.WriteFile(path, raw, 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := Open(path, password); !errors.Is(err, tt.want) {
			t.Errorf("%s: got %v, want %v", tt.section, err, tt.want)
		}
	}
}

func TestCheckFileRejectsBadInput(t *testing.T) {
	v := newVault(t)
	good := mustRead(t, v.path)
	change := func(edit func(raw []byte)) []byte {
		raw := bytes.Clone(good)
		edit(raw)
		return raw
	}
	u32 := binary.LittleEndian.PutUint32
	for name, tt := range map[string]struct {
		raw  []byte
		want error
	}{
		"empty":             {nil, ErrNotVault},
		"another file":      {[]byte("not a vault at all"), ErrNotVault},
		"only magic":        {good[:offVersion], ErrDamaged},
		"cut in header":     {good[:offSalt], ErrDamaged},
		"cut by one byte":   {good[:len(good)-1], ErrDamaged},
		"one extra byte":    {append(bytes.Clone(good), 0), ErrDamaged},
		"newer version":     {change(func(b []byte) { b[offVersion] = 2 }), ErrNewerVersion},
		"short and newer":   {change(func(b []byte) { b[offVersion+1] = 1 })[:offID], ErrNewerVersion},
		"too large":         {make([]byte, maxFileSize+1), ErrTooLarge},
		"too little memory": {change(func(b []byte) { u32(b[offKDF:], 19*1024-1) }), ErrDamaged},
		"too much memory":   {change(func(b []byte) { u32(b[offKDF:], 1<<32-1) }), ErrDamaged},
		"too few passes":    {change(func(b []byte) { u32(b[offKDF+4:], 1) }), ErrDamaged},
		"too many passes":   {change(func(b []byte) { u32(b[offKDF+4:], 21) }), ErrDamaged},
		"too many threads":  {change(func(b []byte) { b[offKDF+8] = 17 }), ErrDamaged},
	} {
		if _, err := checkFile(tt.raw); !errors.Is(err, tt.want) {
			t.Errorf("%s: got %v, want %v", name, err, tt.want)
		}
	}
}

func TestOpenRefusesAFolder(t *testing.T) {
	if _, err := Open(t.TempDir(), password); !errors.Is(err, ErrNotVault) {
		t.Errorf("got %v", err)
	}
}

func TestSameDataGivesDifferentFiles(t *testing.T) {
	v := newVault(t)
	first := mustRead(t, v.path)
	if err := v.Update(func(*model.Data) error { return nil }); err != nil {
		t.Fatal(err)
	}
	second := mustRead(t, v.path)
	if bytes.Equal(first[offContentsNonce:offContents], second[offContentsNonce:offContents]) ||
		bytes.Equal(first[offContents:], second[offContents:]) {
		t.Error("two saves of the same data look the same")
	}
}

func TestPaddingHidesTheSize(t *testing.T) {
	v := newVault(t)
	before := len(mustRead(t, v.path))
	if err := v.Update(add("second")); err != nil {
		t.Fatal(err)
	}
	if after := len(mustRead(t, v.path)); after != before || after != minFileSize {
		t.Errorf("%d bytes became %d", before, after)
	}
	for _, size := range []int{4000, 4096, 9000} {
		notes := model.Data{Entries: []model.Entry{{Name: "x", Notes: strings.Repeat("n", size)}}}
		plaintext, err := encodeContents(notes)
		if err != nil || len(plaintext)%paddingBlock != 0 {
			t.Errorf("%d bytes of notes: %d bytes, %v", size, len(plaintext), err)
		}
		if got, err := decodeContents(plaintext); err != nil || !reflect.DeepEqual(got, notes) {
			t.Errorf("%d bytes of notes did not survive: %v", size, err)
		}
	}
}

func TestChangePassword(t *testing.T) {
	v := newVault(t)
	oldFile, oldKey := mustRead(t, v.path), bytes.Clone(v.key)
	if err := v.changePassword(newPassword, testKDF); err != nil {
		t.Fatal(err)
	}
	newFile := mustRead(t, v.path)
	for _, path := range []string{v.path, v.path + ".bak"} {
		if _, err := Open(path, password); !errors.Is(err, ErrWrongPassword) {
			t.Errorf("%s with the old password: %v", filepath.Base(path), err)
		}
		if got := names(t, path, newPassword); got != "first" {
			t.Errorf("%s holds %q", filepath.Base(path), got)
		}
	}
	if bytes.Equal(oldFile[offSalt:offKeyNonce], newFile[offSalt:offKeyNonce]) {
		t.Error("the salt was kept")
	}
	if !bytes.Equal(oldFile[offID:offKDF], newFile[offID:offKDF]) {
		t.Error("the vault ID changed")
	}
	// The attack this prevents: the old key, taken from an old copy.
	if _, err := decryptContents(newFile, oldKey); !errors.Is(err, ErrDamaged) {
		t.Errorf("the old vault key on the new file: %v", err)
	}
	if err := v.Update(add("second")); err != nil {
		t.Fatal(err)
	}
	if got := names(t, v.path, newPassword); got != "first,second" {
		t.Errorf("after one more save: %q", got)
	}
}

func TestFailedChangeIsNotKept(t *testing.T) {
	v := newVault(t)
	boom := errors.New("boom")
	err := v.Update(func(d *model.Data) error {
		d.Entries[0].Name = "changed"
		return boom
	})
	if !errors.Is(err, boom) || v.Data().Entries[0].Name != "first" {
		t.Errorf("%v, %+v", err, v.Data())
	}
	v.Data().Entries[0].Name = "changed"
	if v.Data().Entries[0].Name != "first" {
		t.Error("Data gives access to the vault's own entries")
	}
}

func TestVaultOverTheLimitIsNotSaved(t *testing.T) {
	v := newVault(t)
	err := v.Update(func(d *model.Data) error {
		_, err := d.Add(model.Entry{Name: "big", Notes: strings.Repeat("n", maxFileSize)}, now)
		return err
	})
	if !errors.Is(err, ErrTooLarge) {
		t.Errorf("got %v", err)
	}
	if got := names(t, v.path, password); got != "first" {
		t.Errorf("the vault holds %q", got)
	}
}

func TestLockedByAnotherInstance(t *testing.T) {
	v := newVault(t)
	before := mustRead(t, v.path)
	unlock, err := lockFile(v.path + ".lock")
	if err != nil {
		t.Fatal(err)
	}
	if err := v.Update(add("second")); !errors.Is(err, ErrLocked) {
		t.Errorf("got %v", err)
	}
	if !bytes.Equal(before, mustRead(t, v.path)) {
		t.Error("the vault was written without the lock")
	}
	unlock()
	if err := v.Update(add("second")); err != nil {
		t.Errorf("after unlocking: %v", err)
	}
}

func TestStaleInstanceDoesNotOverwrite(t *testing.T) {
	a := newVault(t)
	b, err := Open(a.path, password)
	if err != nil {
		t.Fatal(err)
	}
	if err := a.Update(add("from a")); err != nil {
		t.Fatal(err)
	}
	if err := b.Update(add("from b")); !errors.Is(err, ErrChanged) {
		t.Errorf("got %v", err)
	}
	if got := names(t, a.path, password); got != "first,from a" {
		t.Errorf("the vault holds %q", got)
	}
	os.Remove(a.path)
	if err := a.Update(add("again")); !errors.Is(err, ErrChanged) {
		t.Errorf("with the file removed: %v", err)
	}
}

func TestClose(t *testing.T) {
	v := newVault(t)
	key := v.key
	v.Close()
	if !bytes.Equal(key, make([]byte, crypto.KeySize)) || len(v.Data().Entries) != 0 {
		t.Error("the key or the data is still there")
	}
	if !errors.Is(v.Update(add("x")), ErrClosed) || !errors.Is(v.ChangePassword(newPassword), ErrClosed) {
		t.Error("a closed vault can be changed")
	}
	v.Close()
}

// TestInterruptedSave stops a save before each of its steps. It checks the folder
// as a power cut would leave it, then as the returned error leaves it.
func TestInterruptedSave(t *testing.T) {
	boom := errors.New("simulated failure")
	for name, save := range map[string]func(*Vault) error{
		"update":          func(v *Vault) error { return v.Update(add("second")) },
		"password change": func(v *Vault) error { return v.changePassword(newPassword, testKDF) },
	} {
		var steps []string
		v := newVault(t)
		v.beforeStep = func(step string) error { steps = append(steps, step); return nil }
		if err := save(v); err != nil {
			t.Fatal(err)
		}
		if len(steps) < 9 {
			t.Fatalf("only %d steps: %q", len(steps), steps)
		}
		for i, step := range steps {
			t.Run(fmt.Sprintf("%s/%d %s", name, i, step), func(t *testing.T) {
				t.Parallel()
				v := newVault(t)
				crashed := filepath.Join(t.TempDir(), "crashed")
				n := 0
				v.beforeStep = func(string) error {
					if n++; n-1 != i {
						return nil
					}
					if err := os.CopyFS(crashed, os.DirFS(filepath.Dir(v.path))); err != nil {
						t.Fatal(err)
					}
					return boom
				}
				err := save(v)
				if !errors.Is(err, boom) {
					t.Fatalf("got %v", err)
				}
				v.beforeStep = nil

				// The vault must open with one password or the other, and the
				// open instance must agree with the disk.
				saved := errors.Is(err, ErrNotFlushed) || errors.Is(err, ErrOldBackup)
				current, want := password, "first"
				if saved && name == "update" {
					want = "first,second"
				}
				if saved && name == "password change" {
					current = newPassword
				}
				for _, path := range []string{filepath.Join(crashed, filepath.Base(v.path)), v.path} {
					if got := names(t, path, current); got != want {
						t.Errorf("%s holds %q, want %q", path, got, want)
					}
				}
				if left, _ := filepath.Glob(v.path + "*.tmp"); left != nil {
					t.Errorf("temporary files left behind: %q", left)
				}

				// Leftovers from the crash must not block the next save.
				c, err := Open(filepath.Join(crashed, filepath.Base(v.path)), current)
				if err != nil {
					t.Fatal(err)
				}
				for _, v := range []*Vault{v, c} {
					if err := v.Update(add("third")); err != nil {
						t.Fatalf("the next save: %v", err)
					}
					if got := names(t, v.path, current); got != want+",third" {
						t.Errorf("after the next save: %q", got)
					}
				}
			})
		}
	}
}

func TestPrivatePermissions(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows does not use Unix permissions")
	}
	v := newVault(t)
	for path, want := range map[string]fs.FileMode{
		filepath.Dir(v.path): 0o700, v.path: 0o600, v.path + ".bak": 0o600, v.path + ".lock": 0o600,
	} {
		if info, err := os.Stat(path); err != nil || info.Mode().Perm() != want {
			t.Errorf("%s: %v, %v, want %v", filepath.Base(path), info.Mode().Perm(), err, want)
		}
	}
}

func TestSavingThroughALinkKeepsTheLink(t *testing.T) {
	v := newVault(t)
	link := filepath.Join(t.TempDir(), "link.aegis")
	if err := os.Symlink(v.path, link); err != nil {
		t.Skip("links are not available:", err)
	}
	linked, err := Open(link, password)
	if err != nil {
		t.Fatal(err)
	}
	if err := linked.Update(add("second")); err != nil {
		t.Fatal(err)
	}
	if got := names(t, v.path, password); got != "first,second" {
		t.Errorf("the real file holds %q", got)
	}
}

func TestSecretsDoNotLeak(t *testing.T) {
	v := newVault(t)
	if err := v.Update(add("second")); err != nil {
		t.Fatal(err)
	}
	files, err := os.ReadDir(filepath.Dir(v.path))
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range files {
		raw := mustRead(t, filepath.Join(filepath.Dir(v.path), f.Name()))
		if bytes.Contains(raw, []byte(fakeSecret)) || bytes.Contains(raw, password) {
			t.Errorf("%s contains a secret", f.Name())
		}
	}

	// Errors about decrypted contents must not quote them.
	for _, text := range []string{
		`{"entries":"` + fakeSecret + `"}`,
		`{"` + fakeSecret + `":1}`,
		`{"entries":[{"created_at":"` + fakeSecret + `"}]}`,
		fakeSecret,
	} {
		plaintext := binary.LittleEndian.AppendUint32(nil, uint32(len(text)))
		_, err := decodeContents(append(plaintext, text...))
		if err == nil || strings.Contains(err.Error(), fakeSecret) {
			t.Errorf("error for bad contents: %v", err)
		}
	}
	err = v.Update(func(d *model.Data) error {
		_, err := d.Add(model.Entry{Name: "x", Password: fakeSecret + "\xff"}, now)
		return err
	})
	if err == nil || strings.Contains(err.Error(), fakeSecret) {
		t.Errorf("error for an invalid password: %v", err)
	}
}

func TestDefaultPath(t *testing.T) {
	dir := t.TempDir()
	want := filepath.Join(dir, "aegis", "vault.aegis")
	switch runtime.GOOS {
	case "windows":
		t.Setenv("LocalAppData", dir)
	case "darwin":
		t.Setenv("HOME", dir)
		want = filepath.Join(dir, "Library", "Application Support", "aegis", "vault.aegis")
	default:
		t.Setenv("XDG_DATA_HOME", dir)
	}
	if got, err := DefaultPath(); err != nil || got != want {
		t.Errorf("got %q, %v, want %q", got, err, want)
	}
}

// TestOpensVersion1File fails if a change breaks existing vaults. Never
// regenerate testdata/v1.golden to make it pass. Its secrets are fake.
func TestOpensVersion1File(t *testing.T) {
	v, err := Open(filepath.Join("testdata", "v1.golden"), password)
	if err != nil {
		t.Fatal(err)
	}
	entries := v.Data().Entries
	if len(entries) != 1 {
		t.Fatalf("%d entries", len(entries))
	}
	want := model.Entry{
		ID: entries[0].ID, Name: "École", Username: "someone", Password: fakeSecret,
		URL: "https://example.com", Notes: "fake", Group: "School", RegisteredOn: "2024-03-12",
		CreatedAt: now, UpdatedAt: now, PasswordChangedAt: now,
	}
	if entries[0] != want || want.ID == "" {
		t.Errorf("got %+v, want %+v", entries[0], want)
	}
}
