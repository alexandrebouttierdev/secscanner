//go:build darwin

package secrets

import (
	"bytes"
	"context"
	"fmt"
	"os/exec"
	"strings"
	"time"
)

// securityTimeout bounds keychain calls. A locked keychain or a missing
// dialog must not freeze application startup.
const securityTimeout = 15 * time.Second

// securityStore uses /usr/bin/security in interactive mode so the secret
// travels on stdin. It is never placed in argv, where it would be visible
// to other local processes.
type securityStore struct {
	bin string
}

func openNative() (Store, error) {
	const bin = "/usr/bin/security"
	if _, err := exec.LookPath(bin); err != nil {
		return nil, fmt.Errorf("trousseau macOS introuvable: %w", err)
	}
	return &securityStore{bin: bin}, nil
}

func (s *securityStore) Get(ctx context.Context, account string) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, securityTimeout)
	defer cancel()
	// find-generic-password -w prints the password on stdout. The account
	// and service are fixed, validated tokens, not the secret.
	cmd := exec.CommandContext(ctx, s.bin, "find-generic-password", "-s", "secscanner", "-a", account, "-w")
	out, err := cmd.Output()
	if err != nil {
		return "", fmt.Errorf("lecture trousseau: %w", err)
	}
	return strings.TrimRight(string(out), "\n"), nil
}

func (s *securityStore) Put(ctx context.Context, account, secret string) error {
	// Interactive mode keeps the password out of argv.
	quoted, err := quoteSecurity(secret)
	if err != nil {
		return err
	}
	line := fmt.Sprintf("add-generic-password -U -s secscanner -a %s -w %s\n", account, quoted)
	ctx, cancel := context.WithTimeout(ctx, securityTimeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, s.bin, "-i")
	cmd.Stdin = strings.NewReader(line)
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("écriture trousseau: %w (%s)", err, trimOut(out))
	}
	return nil
}

func (s *securityStore) Delete(ctx context.Context, account string) error {
	ctx, cancel := context.WithTimeout(ctx, securityTimeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, s.bin, "delete-generic-password", "-s", "secscanner", "-a", account)
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("suppression trousseau: %w (%s)", err, trimOut(out))
	}
	return nil
}

func quoteSecurity(secret string) (string, error) {
	if strings.ContainsAny(secret, "\r\n") {
		return "", fmt.Errorf("secret refusé")
	}
	var b strings.Builder
	b.WriteByte('"')
	for _, r := range secret {
		if r == '\\' || r == '"' {
			b.WriteByte('\\')
		}
		b.WriteRune(r)
	}
	b.WriteByte('"')
	return b.String(), nil
}

func trimOut(b []byte) string {
	if len(b) > 180 {
		b = b[:180]
	}
	return string(bytes.TrimSpace(b))
}
