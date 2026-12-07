package core

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
)

// The random password of the first administrator goes in a file of the data folder (Options.FirstPassword) that only
// root reads, not in the log of the container: Docker keeps the log, and passes it on to whatever collects the logs.
// The file goes once the password is changed.

// FirstPasswordFile is the name of that file in the data folder.
const FirstPasswordFile = "first-admin-password"

// saveFirstPassword writes the file of the first password, readable by its owner only, whole or not at all.
func saveFirstPassword(path, username, password string) error {
	text := fmt.Sprintf("Username: %s\nPassword: %s\nThe web UI asks for a new password at the first login. "+
		"This file is deleted once the password is changed.\n", username, password)
	temporary := path + ".new"
	if err := os.WriteFile(temporary, []byte(text), 0o600); err != nil {
		return err
	}
	if err := os.Rename(temporary, path); err != nil {
		os.Remove(temporary)
		return err
	}
	return nil
}

// removeFirstPasswordLocked deletes the file of the first password, whose password no longer works.
func (s *Service) removeFirstPasswordLocked() {
	if s.opts.FirstPassword == "" {
		return
	}
	err := os.Remove(s.opts.FirstPassword)
	switch {
	case err == nil:
		s.log.Info("the file of the first password is deleted: the password was changed", "file", filepath.Base(s.opts.FirstPassword))
	case !errors.Is(err, fs.ErrNotExist):
		s.log.Warn("can't delete the file of the first password", "file", s.opts.FirstPassword, "error", err)
	}
}

// cleanFirstPasswordLocked deletes a file of the first password left behind: no administrator has to change their
// password any more, so the one in the file was changed (by an older version, or right before a stop).
func (s *Service) cleanFirstPasswordLocked() {
	if s.opts.FirstPassword == "" {
		return
	}
	if _, err := os.Stat(s.opts.FirstPassword); err != nil {
		return
	}
	admins, err := s.db.Q().Admins()
	if err != nil {
		return
	}
	for _, admin := range admins {
		if admin.MustChangePassword {
			return
		}
	}
	s.removeFirstPasswordLocked()
}
