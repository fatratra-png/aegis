package model

import (
	"errors"
	"slices"
	"testing"
	"time"
)

var (
	day1 = time.Date(2027, 1, 1, 12, 0, 0, 0, time.FixedZone("UTC+3", 3*3600))
	day2 = day1.Add(24 * time.Hour)
	day3 = day2.Add(24 * time.Hour)
)

func mustAdd(t *testing.T, d *Data, e Entry) Entry {
	t.Helper()
	e, err := d.Add(e, day1)
	if err != nil {
		t.Fatal(err)
	}
	return e
}

func TestDates(t *testing.T) {
	var d Data
	e := mustAdd(t, &d, Entry{Name: "GitHub", Password: "fake-1"})
	if e.ID == "" || e.CreatedAt.Location() != time.UTC || !e.CreatedAt.Equal(day1) {
		t.Errorf("after Add: %+v", e)
	}

	e.Username, e.CreatedAt = "someone", day3
	if err := d.Update(e, day2); err != nil {
		t.Fatal(err)
	}
	got := d.Entries[0]
	if !got.CreatedAt.Equal(day1) || !got.UpdatedAt.Equal(day2) || !got.PasswordChangedAt.Equal(day1) {
		t.Errorf("after a username change: %+v", got)
	}

	got.Password = "fake-2"
	if err := d.Update(got, day3); err != nil {
		t.Fatal(err)
	}
	if got := d.Entries[0]; !got.PasswordChangedAt.Equal(day3) {
		t.Errorf("after a password change: %+v", got)
	}
}

func TestValidation(t *testing.T) {
	var d Data
	for _, e := range []Entry{
		{}, {Name: " \t"},
		{Name: "x", Password: "fake\xff"},
		{Name: "x", RegisteredOn: "2027-02-30"},
		{Name: "x", RegisteredOn: "01/02/2027"},
	} {
		if _, err := d.Add(e, day1); err == nil {
			t.Errorf("accepted %+v", e)
		}
	}
	e := mustAdd(t, &d, Entry{Name: "x", RegisteredOn: "2024-02-29"})
	e.Name = ""
	if d.Update(e, day2) == nil || d.Entries[0].Name != "x" {
		t.Error("an invalid update was applied")
	}
}

func TestDelete(t *testing.T) {
	var d Data
	a, b := mustAdd(t, &d, Entry{Name: "a"}), mustAdd(t, &d, Entry{Name: "b"})
	if err := d.Delete(a.ID); err != nil {
		t.Fatal(err)
	}
	if len(d.Entries) != 1 || d.Entries[0] != b {
		t.Errorf("left: %+v", d.Entries)
	}
	if !errors.Is(d.Delete(a.ID), ErrNotFound) || !errors.Is(d.Update(a, day2), ErrNotFound) {
		t.Error("a missing entry was found")
	}
}

func TestDeleteGroupKeepsEntries(t *testing.T) {
	var d Data
	mustAdd(t, &d, Entry{Name: "a", Group: "Dev"})
	mustAdd(t, &d, Entry{Name: "b", Group: "School"})
	mustAdd(t, &d, Entry{Name: "c", Group: "Dev"})
	mustAdd(t, &d, Entry{Name: "d"})
	if got := d.Groups(); !slices.Equal(got, []string{"Dev", "School"}) {
		t.Errorf("Groups = %q", got)
	}
	d.DeleteGroup("Dev", day2)
	if got := d.Groups(); !slices.Equal(got, []string{"School"}) || len(d.Entries) != 4 {
		t.Errorf("Groups = %q with %d entries", got, len(d.Entries))
	}
}

func TestSearch(t *testing.T) {
	var d Data
	mustAdd(t, &d, Entry{Name: "Zoé", Username: "USER-ONE", Password: "fake-hidden"})
	mustAdd(t, &d, Entry{Name: "École", URL: "https://example.com", Group: "School", Notes: "Crème brûlée"})
	for query, want := range map[string][]string{
		"":             {"École", "Zoé"},
		"ecole":        {"École"},
		"ZOE":          {"Zoé"},
		"zoe\u0301":    {"Zoé"},
		"user-one":     {"Zoé"},
		"EXAMPLE.com":  {"École"},
		"school":       {"École"},
		"creme brulee": {"École"},
		"fake-hidden":  nil,
	} {
		var got []string
		for _, e := range d.Search(query) {
			got = append(got, e.Name)
		}
		if !slices.Equal(got, want) {
			t.Errorf("Search(%q) = %q, want %q", query, got, want)
		}
	}
}
