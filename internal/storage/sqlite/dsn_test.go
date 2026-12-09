package sqlite

import (
	"path/filepath"
	"strings"
	"testing"
)

func TestFileDSNIsAFileURL(t *testing.T) {
	dsn := fileDSN(filepath.Join(t.TempDir(), "secscanner.db"))
	if !strings.HasPrefix(dsn, "file:///") {
		t.Fatal(dsn)
	}
	if strings.Contains(dsn, "file://C:") || strings.Contains(dsn, "file://c:") {
		t.Fatal(dsn)
	}
	if !strings.Contains(dsn, "secscanner.db") {
		t.Fatal(dsn)
	}
}
