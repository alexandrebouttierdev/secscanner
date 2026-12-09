package install

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestInstallPyMissingInterpreter(t *testing.T) {
	_, err := installPy(context.Background(), filepath.Join(t.TempDir(), "absent"), t.TempDir(), "semgrep", "1.2.3")
	if err == nil {
		t.Fatal("expected an error")
	}
}

func TestInstallPyWritesLauncherAfterPip(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the stub interpreter is a shell script")
	}
	dir := t.TempDir()
	logPath := filepath.Join(dir, "args.log")
	python := filepath.Join(dir, "python3")
	body := "#!/bin/sh\nprintf '%s\\n' \"$*\" >> '" + strings.ReplaceAll(logPath, "'", "") + "'\nexit 0\n"
	if err := os.WriteFile(python, []byte(body), 0o755); err != nil {
		t.Fatal(err)
	}
	tools := filepath.Join(dir, "tools")
	got, err := installPy(context.Background(), python, tools, "semgrep", "1.188.0")
	if err != nil {
		t.Fatal(err)
	}
	if filepath.Base(got) != "semgrep" {
		t.Fatal(got)
	}
	script, err := os.ReadFile(got)
	if err != nil {
		t.Fatal(err)
	}
	text := string(script)
	if !strings.HasPrefix(text, "#!"+python+"\n") {
		t.Fatalf("shebang %q", text)
	}
	if !strings.Contains(text, "semgrep.console_scripts.entrypoint") || !strings.Contains(text, "PYTHONPATH") {
		t.Fatalf("launcher %s", script)
	}
	logged, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(logged), "semgrep==1.188.0") || !strings.Contains(string(logged), "--target") {
		t.Fatalf("log %s", logged)
	}
}

func TestPythonHasPip(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the stub interpreter is a shell script")
	}
	dir := t.TempDir()
	withPip := filepath.Join(dir, "with-pip")
	withoutPip := filepath.Join(dir, "without-pip")
	if err := os.WriteFile(withPip, []byte("#!/bin/sh\nexit 0\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(withoutPip, []byte("#!/bin/sh\necho 'No module named pip' >&2\nexit 1\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	if !pythonHasPip(context.Background(), withPip) {
		t.Fatal("expected pip to be accepted")
	}
	if pythonHasPip(context.Background(), withoutPip) {
		t.Fatal("expected a missing pip to be rejected")
	}
}

func TestFindPythonKeepsInterpreterWithPip(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the stub interpreter is a shell script")
	}
	dir := t.TempDir()
	python := filepath.Join(dir, "python3")
	body := "#!/bin/sh\nif [ \"$1\" = \"-c\" ]; then printf '3.13.5\\n'; exit 0; fi\nexit 0\n"
	if err := os.WriteFile(python, []byte(body), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir)
	got, err := findPython(context.Background(), t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if got != python {
		t.Fatalf("got %s", got)
	}
}

func TestVersionAtLeast(t *testing.T) {
	if !versionAtLeast("3.12.16", 3, 12) || !versionAtLeast("3.13.0", 3, 12) {
		t.Fatal("3.12 and newer must pass")
	}
	if versionAtLeast("3.11.9", 3, 12) || versionAtLeast("2.7.18", 3, 12) || versionAtLeast("nope", 3, 12) {
		t.Fatal("older or unreadable versions must fail")
	}
}

func TestPythonArchiveKnownPlatforms(t *testing.T) {
	name, sum, err := pythonArchive("linux", "amd64")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(name, "x86_64-unknown-linux-gnu") || len(sum) != 64 {
		t.Fatalf("archive %s %s", name, sum)
	}
	if _, _, err := pythonArchive("linux", "ppc64"); err == nil {
		t.Fatal("expected an unsupported architecture to fail")
	}
}

func TestExtractTreeKeepsRelativeSymlink(t *testing.T) {
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	body := []byte("print(1)\n")
	if err := tw.WriteHeader(&tar.Header{Name: "python/bin/python3.12", Mode: 0o755, Size: int64(len(body)), Typeflag: tar.TypeReg}); err != nil {
		t.Fatal(err)
	}
	if _, err := tw.Write(body); err != nil {
		t.Fatal(err)
	}
	if err := tw.WriteHeader(&tar.Header{Name: "python/bin/python3", Mode: 0o777, Typeflag: tar.TypeSymlink, Linkname: "python3.12"}); err != nil {
		t.Fatal(err)
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}
	dest := t.TempDir()
	if err := extractTree(buf.Bytes(), dest); err != nil {
		t.Fatal(err)
	}
	link, err := os.Readlink(filepath.Join(dest, "python", "bin", "python3"))
	if err != nil {
		t.Fatal(err)
	}
	if link != "python3.12" {
		t.Fatalf("link %s", link)
	}
}

func TestExtractTreeRejectsEscape(t *testing.T) {
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	if err := tw.WriteHeader(&tar.Header{Name: "python/bin/escape", Mode: 0o777, Typeflag: tar.TypeSymlink, Linkname: "../../../outside"}); err != nil {
		t.Fatal(err)
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}
	if err := extractTree(buf.Bytes(), t.TempDir()); err == nil {
		t.Fatal("expected a rejected link")
	}
}
