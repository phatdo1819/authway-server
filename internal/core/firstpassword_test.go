package core

import (
	"errors"
	"io"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/phatdo1819/authway-server/internal/network"
	"github.com/phatdo1819/authway-server/internal/store"
)

// The random password of the first administrator is in a file only its owner reads, never in the log. The file goes
// once the password is changed, and at a start when nobody has to change their password any more.
func TestFirstPasswordFile(t *testing.T) {
	quiet := slog.New(slog.NewTextHandler(io.Discard, nil))
	service := func(t *testing.T, dir, file string) (*Service, *store.Store) {
		t.Helper()
		db, err := store.Open(filepath.Join(dir, "authway.db"))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { db.Close() })
		s, err := New(db, network.NewFake(), Options{Log: quiet, FirstPassword: file})
		if err != nil {
			t.Fatal(err)
		}
		return s, db
	}
	gone := func(t *testing.T, path, when string) {
		t.Helper()
		if _, err := os.Stat(path); !errors.Is(err, fs.ErrNotExist) {
			t.Errorf("%s: the file is still there (%v)", when, err)
		}
	}

	dir := t.TempDir()
	path := filepath.Join(dir, FirstPasswordFile)
	s, db := service(t, dir, path)
	password, err := s.EnsureAdmin("admin", "")
	if err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(path)
	if err != nil || !strings.HasPrefix(string(data), "Username: admin\nPassword: "+password+"\n") {
		t.Fatalf("the file: %q %v", data, err)
	}
	if runtime.GOOS != "windows" {
		if info, err := os.Stat(path); err != nil || info.Mode().Perm() != 0o600 {
			t.Errorf("readable by others: %v %v", info.Mode(), err)
		}
	}
	// a start before the password is changed keeps it
	if _, err := New(db, network.NewFake(), Options{Log: quiet, FirstPassword: path}); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(path); err != nil {
		t.Fatalf("gone before the password changed: %v", err)
	}
	admin, ok := s.AdminLogin("admin", password)
	if !ok {
		t.Fatal("the password of the file doesn't work")
	}
	if err := s.ChangeAdminPassword(Actor{ID: admin.ID}, password, "A new long password 1"); err != nil {
		t.Fatal(err)
	}
	gone(t, path, "after the change")
	// one left behind, by a stop at the wrong time: the next start deletes it
	if err := os.WriteFile(path, []byte("Username: admin\nPassword: old\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := New(db, network.NewFake(), Options{Log: quiet, FirstPassword: path}); err != nil {
		t.Fatal(err)
	}
	gone(t, path, "at the start after")

	// a password given with AUTHWAY_ADMIN_PASSWORD: no file
	other := t.TempDir()
	s, _ = service(t, other, filepath.Join(other, FirstPasswordFile))
	if _, err := s.EnsureAdmin("admin", "Given password 1"); err != nil {
		t.Fatal(err)
	}
	gone(t, filepath.Join(other, FirstPasswordFile), "with a password given")

	// a file that can't be written: no administrator either, whose password nobody could read
	broken := t.TempDir()
	s, db = service(t, broken, filepath.Join(broken, "missing", FirstPasswordFile))
	if _, err := s.EnsureAdmin("admin", ""); err == nil {
		t.Fatal("no error without the file")
	}
	if count, err := db.Q().CountAdmins(); err != nil || count != 0 {
		t.Errorf("an administrator without a password to read: %d %v", count, err)
	}
}
