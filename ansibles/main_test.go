package main

import (
	"path/filepath"
	"strings"
	"testing"
)

func TestLegacyShowRuns(t *testing.T) {
	path := filepath.Join(t.TempDir(), "obhod.json")
	if err := testState(t).save(path); err != nil {
		t.Fatal(err)
	}
	if err := run([]string{"legacy", "show", "-state", path}); err != nil {
		t.Fatalf("legacy show: %v", err)
	}
}

func TestOldCommandPointsToLegacy(t *testing.T) {
	// Run where nothing real is: should the old command still be wired up,
	// it renders an empty directory instead of the owner's state.
	t.Chdir(t.TempDir())
	t.Setenv("OBHOD_STATE", "")
	err := run([]string{"render"})
	if err == nil || !strings.Contains(err.Error(), "ansibles legacy render") {
		t.Fatalf("render without legacy: %v, want a pointer to `ansibles legacy render`", err)
	}
}
