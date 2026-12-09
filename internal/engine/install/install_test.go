package install

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

func TestSelectGitleaksLinuxAsset(t *testing.T) {
	var rel ghRelease
	raw := []byte(`{
		"tag_name": "v8.30.1",
		"assets": [
			{"name": "gitleaks_8.30.1_linux_x64.tar.gz", "browser_download_url": "https://github.com/gitleaks/gitleaks/releases/download/v8.30.1/gitleaks_8.30.1_linux_x64.tar.gz"},
			{"name": "gitleaks_8.30.1_checksums.txt", "browser_download_url": "https://github.com/gitleaks/gitleaks/releases/download/v8.30.1/gitleaks_8.30.1_checksums.txt"}
		]
	}`)
	if err := json.Unmarshal(raw, &rel); err != nil {
		t.Fatal(err)
	}
	archive, sums, version, err := selectAsset("gitleaks", "linux", "amd64", rel)
	if err != nil {
		t.Fatal(err)
	}
	if version != "8.30.1" || !bytes.Contains([]byte(archive), []byte("linux_x64")) || sums == "" {
		t.Fatalf("%s %s %s", archive, sums, version)
	}
	if _, _, _, err := selectAsset("trivy", "windows", "arm64", rel); err == nil {
		t.Fatal("windows/arm64 trivy archive does not exist")
	}
}

func TestDownloadVerifiesChecksumAndRejectsTraversal(t *testing.T) {
	payload := []byte("fake-gitleaks-binary")
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	if err := tw.WriteHeader(&tar.Header{Name: "../gitleaks", Mode: 0o755, Size: int64(len(payload))}); err != nil {
		t.Fatal(err)
	}
	if _, err := tw.Write(payload); err != nil {
		t.Fatal(err)
	}
	if err := tw.WriteHeader(&tar.Header{Name: "gitleaks", Mode: 0o755, Size: int64(len(payload))}); err != nil {
		t.Fatal(err)
	}
	if _, err := tw.Write(payload); err != nil {
		t.Fatal(err)
	}
	if err := tw.Close(); err != nil || gz.Close() != nil {
		t.Fatal("tar")
	}
	archive := buf.Bytes()
	sum := sha256.Sum256(archive)
	checksums := hex.EncodeToString(sum[:]) + "  archive.tar.gz\n"

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/archive.tar.gz":
			_, _ = w.Write(archive)
		case "/checksums.txt":
			_, _ = w.Write([]byte(checksums))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	if _, err := downloadVerified(context.Background(), srv.Client(), srv.URL+"/archive.tar.gz", srv.URL+"/checksums.txt", t.TempDir(), "gitleaks", "8.30.1", true); err == nil {
		t.Fatal("http URL must be refused when https is required")
	}
	dest, err := downloadVerified(context.Background(), srv.Client(), srv.URL+"/archive.tar.gz", srv.URL+"/checksums.txt", t.TempDir(), "gitleaks", "8.30.1", false)
	if err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(dest)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, payload) {
		t.Fatalf("binary %q", got)
	}
	wantName := "gitleaks"
	if runtime.GOOS == "windows" {
		wantName += ".exe"
	}
	if filepath.Base(dest) != wantName {
		t.Fatal(dest)
	}
}

func TestUnknownEngineIsRefused(t *testing.T) {
	if _, err := Engine(context.Background(), "inconnu", t.TempDir()); err == nil {
		t.Fatal("expected an explicit refusal")
	}
}
