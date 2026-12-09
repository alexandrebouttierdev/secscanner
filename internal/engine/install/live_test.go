//go:build live

package install

import (
	"bytes"
	"context"
	"os/exec"
	"testing"
	"time"
)

func TestLiveGitleaksVersion(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	path, err := Engine(ctx, "gitleaks", t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	out, err := exec.Command(path, "version").CombinedOutput()
	if err != nil {
		t.Fatalf("%v %s", err, out)
	}
	if !bytes.Contains(out, []byte(".")) {
		t.Fatalf("version %s", out)
	}
}
