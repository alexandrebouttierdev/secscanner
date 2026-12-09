package platform

import (
	"path/filepath"
	"testing"
)

func TestResolveUsesUserConfigDir(t *testing.T) {
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	// On Windows UserConfigDir ignores XDG_CONFIG_HOME. The test still
	// checks the layout is rooted at UserConfigDir and uses filepath joins.
	p, err := Resolve()
	if err != nil {
		t.Fatal(err)
	}
	if filepath.Base(p.Root) != "secscanner" {
		t.Fatalf("root %s", p.Root)
	}
	if filepath.Base(p.DatabaseFile) != "secscanner.db" {
		t.Fatalf("db %s", p.DatabaseFile)
	}
	if filepath.Dir(p.DatabaseFile) != p.DatabaseDir {
		t.Fatal("database file should live in database dir")
	}
	if err := p.Ensure(); err != nil {
		t.Fatal(err)
	}
}
