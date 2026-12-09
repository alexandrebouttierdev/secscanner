// Package logging writes local JSON logs through log/slog with rotation.
package logging

import (
	"context"
	"io"
	"log/slog"
	"os"
	"strings"

	"github.com/alexandrebouttierdev/secscanner/internal/redact"
)

// Options are the initial retention values from the specifications.
type Options struct {
	Dir         string
	MaxSize     int64
	MaxArchives int
	MaxAgeDays  int
	Compress    bool
}

// New opens secscanner.log under Dir and returns a JSON logger plus a closer.
func New(opt Options) (*slog.Logger, io.Closer, error) {
	w, err := NewRotatingWriter(opt)
	if err != nil {
		return nil, nil, err
	}
	h := slog.NewJSONHandler(w, &slog.HandlerOptions{Level: slog.LevelInfo})
	return slog.New(&scrubHandler{next: h}), w, nil
}

// Discard is a logger for tests and early failures.
func Discard() *slog.Logger {
	return slog.New(slog.NewTextHandler(io.Discard, nil))
}

type scrubHandler struct {
	next slog.Handler
}

func (h *scrubHandler) Enabled(ctx context.Context, level slog.Level) bool {
	return h.next.Enabled(ctx, level)
}

func (h *scrubHandler) Handle(ctx context.Context, r slog.Record) error {
	clean := slog.NewRecord(r.Time, r.Level, redact.Text(r.Message), r.PC)
	r.Attrs(func(a slog.Attr) bool {
		clean.AddAttrs(scrubAttr(a))
		return true
	})
	return h.next.Handle(ctx, clean)
}

func (h *scrubHandler) WithAttrs(attrs []slog.Attr) slog.Handler {
	out := make([]slog.Attr, len(attrs))
	for i, a := range attrs {
		out[i] = scrubAttr(a)
	}
	return &scrubHandler{next: h.next.WithAttrs(out)}
}

func (h *scrubHandler) WithGroup(name string) slog.Handler {
	return &scrubHandler{next: h.next.WithGroup(name)}
}

func scrubAttr(a slog.Attr) slog.Attr {
	key := strings.ToLower(a.Key)
	switch key {
	case "secret", "token", "password", "match", "authorization", "code", "snippet":
		return slog.String(a.Key, "[REDACTED]")
	}
	switch a.Value.Kind() {
	case slog.KindString:
		return slog.String(a.Key, redact.Text(a.Value.String()))
	case slog.KindGroup:
		attrs := a.Value.Group()
		clean := make([]slog.Attr, len(attrs))
		for i, g := range attrs {
			clean[i] = scrubAttr(g)
		}
		return slog.Attr{Key: a.Key, Value: slog.GroupValue(clean...)}
	default:
		return a
	}
}

// Stderr returns a logger that writes JSON to stderr. Used before the file
// logger exists, and for fatal startup errors.
func Stderr() *slog.Logger {
	return slog.New(slog.NewJSONHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelInfo}))
}
