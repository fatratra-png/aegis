// Package model defines entries and groups, with their validation and search.
package model

import (
	"cmp"
	"crypto/rand"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"golang.org/x/text/unicode/norm"
)

var ErrNotFound = errors.New("entry not found")

// Entry is one stored account. Its fields are strings, which Go cannot
// overwrite: they stay in memory until the garbage collector reuses the space.
type Entry struct {
	ID       string `json:"id"`
	Name     string `json:"name"`
	Username string `json:"username,omitempty"`
	Password string `json:"password,omitempty"`
	URL      string `json:"url,omitempty"`
	Notes    string `json:"notes,omitempty"`
	// Group is empty for "No group".
	Group string `json:"group,omitempty"`
	// RegisteredOn is a YYYY-MM-DD date, or empty.
	RegisteredOn      string    `json:"registered_on,omitempty"`
	CreatedAt         time.Time `json:"created_at"`
	UpdatedAt         time.Time `json:"updated_at"`
	PasswordChangedAt time.Time `json:"password_changed_at"`
}

func (e Entry) validate() error {
	if strings.TrimSpace(e.Name) == "" {
		return errors.New("the name is required")
	}
	for _, f := range []struct{ name, value string }{
		{"name", e.Name}, {"username", e.Username}, {"password", e.Password},
		{"URL", e.URL}, {"notes", e.Notes}, {"group", e.Group},
	} {
		// JSON would silently replace invalid bytes, changing the password.
		if !utf8.ValidString(f.value) {
			return fmt.Errorf("the %s is not valid UTF-8 text", f.name)
		}
	}
	if e.RegisteredOn != "" {
		if _, err := time.Parse(time.DateOnly, e.RegisteredOn); err != nil {
			return errors.New("the sign-up date must be a real date written YYYY-MM-DD")
		}
	}
	return nil
}

// Data is everything inside a vault. A group exists as long as an entry uses it.
type Data struct {
	Entries []Entry `json:"entries"`
}

// Clone returns an independent copy.
func (d Data) Clone() Data {
	return Data{Entries: slices.Clone(d.Entries)}
}

func (d *Data) index(id string) int {
	return slices.IndexFunc(d.Entries, func(e Entry) bool { return e.ID == id })
}

// Add stores e and returns it with its ID and dates, which it sets itself.
func (d *Data) Add(e Entry, now time.Time) (Entry, error) {
	if err := e.validate(); err != nil {
		return Entry{}, err
	}
	e.ID = rand.Text()
	e.CreatedAt = timestamp(now)
	e.UpdatedAt = e.CreatedAt
	e.PasswordChangedAt = e.CreatedAt
	d.Entries = append(d.Entries, e)
	return e, nil
}

// Update replaces the entry that has e's ID. Dates in e are ignored.
func (d *Data) Update(e Entry, now time.Time) error {
	i := d.index(e.ID)
	if i < 0 {
		return ErrNotFound
	}
	if err := e.validate(); err != nil {
		return err
	}
	old := d.Entries[i]
	e.CreatedAt = old.CreatedAt
	e.UpdatedAt = timestamp(now)
	e.PasswordChangedAt = old.PasswordChangedAt
	if e.Password != old.Password {
		e.PasswordChangedAt = e.UpdatedAt
	}
	d.Entries[i] = e
	return nil
}

func (d *Data) Delete(id string) error {
	i := d.index(id)
	if i < 0 {
		return ErrNotFound
	}
	d.Entries = slices.Delete(d.Entries, i, i+1)
	return nil
}

// Groups returns the group names in use, sorted.
func (d Data) Groups() []string {
	var groups []string
	for _, e := range d.Entries {
		if e.Group != "" {
			groups = append(groups, e.Group)
		}
	}
	slices.Sort(groups)
	return slices.Compact(groups)
}

// DeleteGroup moves the group's entries to "No group". It deletes no entry.
func (d *Data) DeleteGroup(name string, now time.Time) {
	for i := range d.Entries {
		if e := &d.Entries[i]; name != "" && e.Group == name {
			e.Group = ""
			e.UpdatedAt = timestamp(now)
		}
	}
}

// Search returns the entries that contain query, sorted by name, ignoring case
// and accents. It never looks at passwords. An empty query matches everything.
func (d Data) Search(query string) []Entry {
	query = fold(strings.TrimSpace(query))
	var found []Entry
	for _, e := range d.Entries {
		if slices.ContainsFunc([]string{e.Name, e.Username, e.URL, e.Group, e.Notes}, func(s string) bool {
			return strings.Contains(fold(s), query)
		}) {
			found = append(found, e)
		}
	}
	slices.SortStableFunc(found, func(a, b Entry) int { return cmp.Compare(fold(a.Name), fold(b.Name)) })
	return found
}

// fold lowers the case, separates accents from letters, then drops the accents.
func fold(s string) string {
	return strings.Map(func(r rune) rune {
		if unicode.Is(unicode.Mn, r) {
			return -1
		}
		return r
	}, norm.NFD.String(strings.ToLower(s)))
}

func timestamp(now time.Time) time.Time {
	return now.UTC().Truncate(time.Second)
}
