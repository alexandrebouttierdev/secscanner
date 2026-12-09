package logging

import (
	"compress/gzip"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"sync"
	"time"
)

// RotatingWriter is a size-and-age rotating log file. slog has no rotator
// of its own; this writer is the complement the specifications ask for.
type RotatingWriter struct {
	mu          sync.Mutex
	opt         Options
	file        *os.File
	size        int64
	currentPath string
}

// NewRotatingWriter opens (or creates) the active log file.
func NewRotatingWriter(opt Options) (*RotatingWriter, error) {
	if opt.Dir == "" {
		return nil, fmt.Errorf("répertoire de logs manquant")
	}
	if opt.MaxSize <= 0 {
		opt.MaxSize = 10 * 1024 * 1024
	}
	if opt.MaxArchives <= 0 {
		opt.MaxArchives = 10
	}
	if opt.MaxAgeDays <= 0 {
		opt.MaxAgeDays = 30
	}
	if err := os.MkdirAll(opt.Dir, 0o700); err != nil {
		return nil, err
	}
	w := &RotatingWriter{opt: opt, currentPath: filepath.Join(opt.Dir, "secscanner.log")}
	if err := w.open(); err != nil {
		return nil, err
	}
	w.prune()
	return w, nil
}

func (w *RotatingWriter) open() error {
	f, err := os.OpenFile(w.currentPath, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	info, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return err
	}
	w.file = f
	w.size = info.Size()
	return nil
}

// Write appends p, rotating beforehand when the next write would cross MaxSize.
func (w *RotatingWriter) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.file == nil {
		return 0, fmt.Errorf("journal fermé")
	}
	if w.size > 0 && w.size+int64(len(p)) > w.opt.MaxSize {
		if err := w.rotate(); err != nil {
			return 0, err
		}
	}
	n, err := w.file.Write(p)
	w.size += int64(n)
	return n, err
}

func (w *RotatingWriter) rotate() error {
	if err := w.file.Close(); err != nil {
		return err
	}
	w.file = nil
	stamp := time.Now().UTC().Format("20060102T150405.000000000Z")
	archived := filepath.Join(w.opt.Dir, "secscanner-"+stamp+".log")
	if err := os.Rename(w.currentPath, archived); err != nil {
		_ = w.open()
		return err
	}
	if w.opt.Compress {
		if err := gzipFile(archived); err != nil {
			// The archive remains uncompressed. Logging must not stop the scan.
			_ = err
		}
	}
	if err := w.open(); err != nil {
		return err
	}
	w.prune()
	return nil
}

func gzipFile(path string) error {
	in, err := os.Open(path)
	if err != nil {
		return err
	}
	defer in.Close()
	outPath := path + ".gz"
	out, err := os.OpenFile(outPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	gz := gzip.NewWriter(out)
	if _, err := ioCopy(gz, in); err != nil {
		_ = gz.Close()
		_ = out.Close()
		return err
	}
	if err := gz.Close(); err != nil {
		_ = out.Close()
		return err
	}
	if err := out.Close(); err != nil {
		return err
	}
	return os.Remove(path)
}

func (w *RotatingWriter) prune() {
	entries, err := os.ReadDir(w.opt.Dir)
	if err != nil {
		return
	}
	type item struct {
		path string
		mod  time.Time
	}
	var archives []item
	cutoff := time.Now().Add(-time.Duration(w.opt.MaxAgeDays) * 24 * time.Hour)
	for _, e := range entries {
		name := e.Name()
		if name == "secscanner.log" || len(name) < len("secscanner-") || name[:len("secscanner-")] != "secscanner-" {
			continue
		}
		info, err := e.Info()
		if err != nil {
			continue
		}
		path := filepath.Join(w.opt.Dir, name)
		if info.ModTime().Before(cutoff) {
			_ = os.Remove(path)
			continue
		}
		archives = append(archives, item{path: path, mod: info.ModTime()})
	}
	if len(archives) <= w.opt.MaxArchives {
		return
	}
	sort.Slice(archives, func(i, j int) bool { return archives[i].mod.Before(archives[j].mod) })
	extra := len(archives) - w.opt.MaxArchives
	for i := 0; i < extra; i++ {
		_ = os.Remove(archives[i].path)
	}
}

// Close closes the active file.
func (w *RotatingWriter) Close() error {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.file == nil {
		return nil
	}
	err := w.file.Close()
	w.file = nil
	return err
}

// ioCopy is a local alias so rotate.go does not need to import io at the top
// twice in case of edits. It is just io.Copy.
func ioCopy(dst *gzip.Writer, src *os.File) (int64, error) {
	return copyBuf(dst, src)
}
