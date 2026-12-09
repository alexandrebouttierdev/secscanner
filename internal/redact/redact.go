// Package redact removes secret-shaped values from text and JSON before
// anything is written to disk, logs, or the terminal.
//
// Redaction is best-effort. It does not prove that every secret is gone.
package redact

import (
	"bytes"
	"encoding/json"
	"regexp"
	"strings"
)

const Placeholder = "[REDACTED]"

// Keys whose values are replaced wholesale, case-insensitively.
var sensitiveKeys = map[string]struct{}{
	"secret": {}, "secrets": {}, "password": {}, "token": {}, "match": {},
	"apikey": {}, "api_key": {}, "access_key": {}, "private_key": {},
	"authorization": {}, "lines": {}, "line": {}, "code": {}, "snippet": {},
	"code_block": {}, "content": {}, "raw": {}, "author": {}, "email": {},
	"credential": {}, "credentials": {},
}

var patterns = []*regexp.Regexp{
	regexp.MustCompile(`AKIA[0-9A-Z]{16}`),
	regexp.MustCompile(`(?i)-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----`),
	regexp.MustCompile(`ghp_[A-Za-z0-9]{20,}`),
	regexp.MustCompile(`github_pat_[A-Za-z0-9_]{20,}`),
	regexp.MustCompile(`xox[baprs]-[A-Za-z0-9-]{10,}`),
	regexp.MustCompile(`sk_live_[A-Za-z0-9]{8,}`),
	regexp.MustCompile(`(?i)(api[_-]?key|secret|token|password)\s*[:=]\s*\S+`),
}

// Text replaces known secret shapes in a plain string.
func Text(s string) string {
	if s == "" {
		return s
	}
	out := s
	for _, re := range patterns {
		out = re.ReplaceAllString(out, Placeholder)
	}
	return out
}

// JSON walks a JSON document and redacts sensitive keys and secret-shaped
// strings. Invalid JSON is returned unchanged with an error so callers do
// not persist a document they could not inspect.
func JSON(raw []byte) ([]byte, error) {
	raw = bytes.TrimSpace(raw)
	if len(raw) == 0 {
		return []byte("{}"), nil
	}
	var v any
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	if err := dec.Decode(&v); err != nil {
		return nil, err
	}
	walk(v, "")
	buf := &bytes.Buffer{}
	enc := json.NewEncoder(buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(walked(v)); err != nil {
		return nil, err
	}
	return bytes.TrimSpace(buf.Bytes()), nil
}

func walked(v any) any {
	walk(v, "")
	return v
}

func walk(v any, key string) {
	switch t := v.(type) {
	case map[string]any:
		for k, child := range t {
			lk := strings.ToLower(k)
			if _, ok := sensitiveKeys[lk]; ok {
				t[k] = Placeholder
				continue
			}
			switch c := child.(type) {
			case string:
				t[k] = Text(c)
			case map[string]any, []any:
				walk(c, lk)
			}
		}
	case []any:
		for i, child := range t {
			switch c := child.(type) {
			case string:
				t[i] = Text(c)
			case map[string]any, []any:
				walk(c, key)
			}
		}
	}
}

// HasSecret reports whether s still contains a known secret shape.
func HasSecret(s string) bool {
	for _, re := range patterns {
		if re.MatchString(s) {
			return true
		}
	}
	return false
}
