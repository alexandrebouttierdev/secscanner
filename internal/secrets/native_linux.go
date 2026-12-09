//go:build linux

package secrets

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"os/exec"
)

// secretToolStore talks to Secret Service through the secret-tool binary.
// The secret is written on stdin, never as a process argument.
type secretToolStore struct {
	bin string
}

func openNative() (Store, error) {
	bin, err := exec.LookPath("secret-tool")
	if err != nil {
		return nil, fmt.Errorf("secret-tool introuvable (Secret Service): %w", err)
	}
	return &secretToolStore{bin: bin}, nil
}

func (s *secretToolStore) Get(ctx context.Context, account string) (string, error) {
	cmd := exec.CommandContext(ctx, s.bin, "lookup", "service", "secscanner", "account", account)
	cmd.Env = os.Environ()
	out, err := cmd.Output()
	if err != nil {
		return "", fmt.Errorf("lecture Secret Service: %w", err)
	}
	return string(bytes.TrimRight(out, "\n")), nil
}

func (s *secretToolStore) Put(ctx context.Context, account, secret string) error {
	cmd := exec.CommandContext(ctx, s.bin, "store", "--label=secscanner", "service", "secscanner", "account", account)
	cmd.Stdin = bytes.NewBufferString(secret)
	cmd.Env = os.Environ()
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("écriture Secret Service: %w (%s)", err, trim(out))
	}
	return nil
}

func (s *secretToolStore) Delete(ctx context.Context, account string) error {
	cmd := exec.CommandContext(ctx, s.bin, "clear", "service", "secscanner", "account", account)
	cmd.Env = os.Environ()
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("suppression Secret Service: %w (%s)", err, trim(out))
	}
	return nil
}

func trim(b []byte) string {
	if len(b) > 180 {
		b = b[:180]
	}
	return string(b)
}
