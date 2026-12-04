package fsutil

import (
	"os"
	"path/filepath"
	"testing"
)

// Root writes into directories the service user owns. A link planted where
// the temporary file goes must not make root write somewhere else.
func TestWriteIgnoresPlantedLink(t *testing.T) {
	dir := t.TempDir()
	victim := filepath.Join(t.TempDir(), "victim")
	if err := os.WriteFile(victim, []byte("keep"), 0o600); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "map.signed")
	if err := os.Symlink(victim, path+".tmp"); err != nil {
		t.Fatal(err)
	}
	if err := WriteFile(path, []byte("new"), 0o640); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(victim); string(b) != "keep" {
		t.Errorf("the linked file was overwritten: %q", b)
	}
	if b, _ := os.ReadFile(path); string(b) != "new" {
		t.Errorf("the file has %q", b)
	}
	if fi, _ := os.Lstat(path); fi.Mode().Perm() != 0o640 || fi.Mode()&os.ModeSymlink != 0 {
		t.Errorf("mode %v", fi.Mode())
	}
}
