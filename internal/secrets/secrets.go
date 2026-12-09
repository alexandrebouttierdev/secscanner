// Package secrets reads credentials from the OS store.
// Secrets are optional for the four MVP engines. Nothing in this package
// writes a secret into SQLite, logs, or process arguments.
package secrets

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strings"
)

// ErrUnavailable means the native store cannot be used and the env fallback
// is not enabled.
var ErrUnavailable = errors.New("gestionnaire de secrets indisponible")

// Store reads and writes named secrets.
type Store interface {
	Get(ctx context.Context, account string) (string, error)
	Put(ctx context.Context, account, secret string) error
	Delete(ctx context.Context, account string) error
}

// Manager tries the native store, then the environment when the user
// explicitly allowed that fallback.
type Manager struct {
	native   Store
	allowEnv bool
	prefix   string
}

// New builds a manager. native may be nil when the platform store failed
// to initialize; Get then depends on the env fallback.
func New(native Store, allowEnv bool) *Manager {
	return &Manager{native: native, allowEnv: allowEnv, prefix: "SECSCANNER_SECRET_"}
}

// Get returns the secret for account.
func (m *Manager) Get(ctx context.Context, account string) (string, error) {
	if err := validateAccount(account); err != nil {
		return "", err
	}
	if m.native != nil {
		v, err := m.native.Get(ctx, account)
		if err == nil {
			return v, nil
		}
		if !m.allowEnv {
			return "", fmt.Errorf("%w: %v", ErrUnavailable, err)
		}
	}
	if !m.allowEnv {
		return "", ErrUnavailable
	}
	v, ok := os.LookupEnv(m.prefix + strings.ToUpper(account))
	if !ok || v == "" {
		return "", fmt.Errorf("%w: variable %s%s absente", ErrUnavailable, m.prefix, strings.ToUpper(account))
	}
	return v, nil
}

// Put stores a secret in the native store. The env fallback is read-only.
func (m *Manager) Put(ctx context.Context, account, secret string) error {
	if err := validateAccount(account); err != nil {
		return err
	}
	if secret == "" || strings.ContainsAny(secret, "\r\n") {
		return fmt.Errorf("secret refusé")
	}
	if m.native == nil {
		return fmt.Errorf("%w: écriture impossible sans gestionnaire natif", ErrUnavailable)
	}
	return m.native.Put(ctx, account, secret)
}

// Delete removes a secret from the native store.
func (m *Manager) Delete(ctx context.Context, account string) error {
	if err := validateAccount(account); err != nil {
		return err
	}
	if m.native == nil {
		return fmt.Errorf("%w", ErrUnavailable)
	}
	return m.native.Delete(ctx, account)
}

func validateAccount(account string) error {
	if account == "" || len(account) > 64 {
		return fmt.Errorf("nom de secret invalide")
	}
	for _, r := range account {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', r == '_' || r == '-' || r == '.':
		default:
			return fmt.Errorf("nom de secret invalide")
		}
	}
	return nil
}

// OpenNative returns the platform store. A construction error does not fall
// back to a plaintext file.
func OpenNative() (Store, error) {
	return openNative()
}
