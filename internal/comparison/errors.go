package comparison

import "errors"

// TemporaryError may be retried. DefinitiveError must not.
type TemporaryError struct{ Err error }
type DefinitiveError struct{ Err error }

func (e *TemporaryError) Error() string  { return e.Err.Error() }
func (e *TemporaryError) Unwrap() error  { return e.Err }
func (e *DefinitiveError) Error() string { return e.Err.Error() }
func (e *DefinitiveError) Unwrap() error { return e.Err }

// Classify marks sqlite lock errors as temporary and everything else as definitive.
func Classify(err error) error {
	if err == nil {
		return nil
	}
	var t *TemporaryError
	var d *DefinitiveError
	if errors.As(err, &t) || errors.As(err, &d) {
		return err
	}
	msg := err.Error()
	if contains(msg, "locked") || contains(msg, "busy") || contains(msg, "SQLITE_BUSY") {
		return &TemporaryError{Err: err}
	}
	return &DefinitiveError{Err: err}
}

func contains(s, sub string) bool {
	return len(s) >= len(sub) && (s == sub || indexOf(s, sub) >= 0)
}

func indexOf(s, sub string) int {
	for i := 0; i+len(sub) <= len(s); i++ {
		if s[i:i+len(sub)] == sub {
			return i
		}
	}
	return -1
}
