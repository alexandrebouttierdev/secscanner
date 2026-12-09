package logging

import (
	"bytes"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestRotationAndScrub(t *testing.T) {
	dir := t.TempDir()
	w, err := NewRotatingWriter(Options{
		Dir:         dir,
		MaxSize:     80,
		MaxArchives: 10,
		MaxAgeDays:  30,
		Compress:    true,
	})
	if err != nil {
		t.Fatal(err)
	}
	logger := slog.New(&scrubHandler{next: slog.NewJSONHandler(w, nil)})
	logger.Info("secret trouvé", slog.String("token", "AKIAIOSFODNN7EXAMPLE"), slog.String("engine", "gitleaks"))
	for i := 0; i < 20; i++ {
		if _, err := w.Write([]byte(strings.Repeat("x", 40) + "\n")); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	var gz int
	var buf bytes.Buffer
	for _, e := range entries {
		if strings.HasSuffix(e.Name(), ".gz") {
			gz++
		}
		b, err := os.ReadFile(filepath.Join(dir, e.Name()))
		if err != nil {
			continue
		}
		buf.Write(b)
	}
	if gz == 0 {
		t.Fatal("expected a compressed archive")
	}
	if strings.Contains(buf.String(), "AKIAIOSFODNN7EXAMPLE") {
		t.Fatal("secret leaked into log files")
	}
}
