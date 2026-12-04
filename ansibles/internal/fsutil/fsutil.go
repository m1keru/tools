// Package fsutil writes files the way root must when the directory belongs
// to the unprivileged service: nothing planted there can redirect the write.
package fsutil

import (
	"errors"
	"os"
	"path/filepath"
	"syscall"
)

// WriteFile replaces path in one step. The temporary file is created anew,
// never through an existing name or link; when run as root it takes the
// owner and group of its directory, so the service can read what root wrote.
func WriteFile(path string, b []byte, mode os.FileMode) error {
	tmp := path + ".tmp"
	// Removing takes away a planted link itself, not what it points to.
	if err := os.Remove(tmp); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW, mode)
	if err != nil {
		return err
	}
	defer os.Remove(tmp) // a no-op once renamed
	if err := f.Chmod(mode); err != nil {
		f.Close()
		return err
	}
	if os.Geteuid() == 0 {
		if fi, err := os.Stat(filepath.Dir(path)); err == nil {
			if st, ok := fi.Sys().(*syscall.Stat_t); ok {
				if err := f.Chown(int(st.Uid), int(st.Gid)); err != nil {
					f.Close()
					return err
				}
			}
		}
	}
	if _, err := f.Write(b); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}
