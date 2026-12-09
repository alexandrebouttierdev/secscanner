package install

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/alexandrebouttierdev/secscanner/internal/platform"
)

const (
	semgrepVersion = "1.188.0"
	checkovVersion = "3.4.14"
	// CPython autonome (python-build-standalone). Utilisé quand la machine
	// n'a pas Python 3.12 ou plus récent. install.sh installe la même
	// version dans le préfixe de l'utilisateur.
	pythonRelease  = "20261208"
	pythonCPython  = "3.12.16"
	minPythonMajor = 3
	minPythonMinor = 12
)

// pySnippet is the console entry of each tool. The launcher adds the
// pip --target directory to sys.path, so Python's venv module is not required.
var pySnippet = map[string]string{
	"semgrep": "from semgrep.console_scripts.entrypoint import main\nraise SystemExit(main())\n",
	"checkov": "from checkov.main import Checkov\nimport warnings\nwith warnings.catch_warnings():\n    warnings.simplefilter(\"ignore\", category=SyntaxWarning)\n    raise SystemExit(Checkov().run())\n",
}

// pythonSHA256 checksums the install_only archives of pythonRelease.
var pythonSHA256 = map[string]string{
	"cpython-3.12.16+20261208-aarch64-apple-darwin-install_only.tar.gz":      "2489be68bae32f9537f3eea1942f975db9dde5d7b75da35e94adca97657e3c90",
	"cpython-3.12.16+20261208-aarch64-unknown-linux-gnu-install_only.tar.gz": "6726c9862595a65f3747d0fee00c94a4be6c2279a594cd164805bca3b8d25dea",
	"cpython-3.12.16+20261208-x86_64-apple-darwin-install_only.tar.gz":       "dcac14758f65167cd67741ac7e1ee0b4b280970fed327a4ee79f66e372ff90c0",
	"cpython-3.12.16+20261208-x86_64-pc-windows-msvc-install_only.tar.gz":    "a5cba4b190026e24b39c7c86393158f3efb13650ae082620470fdc8cdab7bd74",
	"cpython-3.12.16+20261208-x86_64-unknown-linux-gnu-install_only.tar.gz":  "806a07aa04d11dc3d630be26c1b17b282a87b306044dd5c21adaea0a43f05998",
}

func installDistribution(ctx context.Context, destDir, name string) (string, error) {
	python, err := findPython(ctx, destDir)
	if err != nil {
		return "", err
	}
	path, err := installNamed(ctx, python, destDir, name)
	if err == nil || standaloneInterpreter(python, destDir) {
		return path, err
	}
	python, err2 := standalonePython(ctx, destDir)
	if err2 != nil {
		return "", err
	}
	return installNamed(ctx, python, destDir, name)
}

func installNamed(ctx context.Context, python, destDir, name string) (string, error) {
	switch name {
	case "semgrep":
		return installPy(ctx, python, destDir, "semgrep", semgrepVersion)
	case "checkov":
		return installPy(ctx, python, destDir, "checkov", checkovVersion)
	default:
		return "", fmt.Errorf("distribution inconnue: %s", name)
	}
}

func standaloneInterpreter(python, destDir string) bool {
	root := filepath.Join(destDir, "py", "runtime")
	rel, err := filepath.Rel(root, python)
	if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return false
	}
	return true
}

// findPython uses a Python 3.12 or newer that already has pip. A newer
// interpreter without pip, common on Debian, is not usable. Otherwise it
// downloads the pinned CPython into destDir.
func findPython(ctx context.Context, destDir string) (string, error) {
	for _, name := range []string{"python3", "python"} {
		path, err := exec.LookPath(name)
		if err != nil {
			continue
		}
		if pythonAtLeast(ctx, path, minPythonMajor, minPythonMinor) && pythonHasPip(ctx, path) {
			return path, nil
		}
	}
	return standalonePython(ctx, destDir)
}

func pythonHasPip(ctx context.Context, path string) bool {
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, path, "-m", "pip", "--version")
	cmd.Env = platform.ScrubEnv(os.Environ())
	return cmd.Run() == nil
}

func pythonAtLeast(ctx context.Context, path string, major, minor int) bool {
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, path, "-c", "import sys; print('%d.%d.%d' % sys.version_info[:3])").Output()
	if err != nil {
		return false
	}
	return versionAtLeast(strings.TrimSpace(string(out)), major, minor)
}

func versionAtLeast(version string, major, minor int) bool {
	parts := strings.Split(version, ".")
	if len(parts) < 2 {
		return false
	}
	gotMajor, err1 := strconv.Atoi(parts[0])
	gotMinor, err2 := strconv.Atoi(parts[1])
	if err1 != nil || err2 != nil {
		return false
	}
	if gotMajor != major {
		return gotMajor > major
	}
	return gotMinor >= minor
}

func standalonePython(ctx context.Context, destDir string) (string, error) {
	filename, sum, err := pythonArchive(runtime.GOOS, runtime.GOARCH)
	if err != nil {
		return "", err
	}
	root := filepath.Join(destDir, "py", "runtime")
	interp := interpreterFile(root)
	if st, err := os.Stat(interp); err == nil && !st.IsDir() {
		return interp, nil
	}
	rawURL := "https://github.com/astral-sh/python-build-standalone/releases/download/" + pythonRelease + "/" + filename
	if err := allowedURL(rawURL); err != nil {
		return "", err
	}
	archive, err := getLimited(ctx, secureClient(), rawURL)
	if err != nil {
		return "", fmt.Errorf("téléchargement de Python : %w", err)
	}
	got := sha256.Sum256(archive)
	if hex.EncodeToString(got[:]) != sum {
		return "", fmt.Errorf("empreinte incorrecte pour Python")
	}
	if err := extractTree(archive, root); err != nil {
		return "", err
	}
	if st, err := os.Stat(interp); err != nil || st.IsDir() {
		return "", fmt.Errorf("interpréteur absent après extraction")
	}
	return interp, nil
}

func pythonArchive(goos, goarch string) (filename, sum string, err error) {
	var triple string
	switch {
	case goos == "linux" && goarch == "amd64":
		triple = "x86_64-unknown-linux-gnu"
	case goos == "linux" && goarch == "arm64":
		triple = "aarch64-unknown-linux-gnu"
	case goos == "darwin" && goarch == "amd64":
		triple = "x86_64-apple-darwin"
	case goos == "darwin" && goarch == "arm64":
		triple = "aarch64-apple-darwin"
	case goos == "windows" && goarch == "amd64":
		triple = "x86_64-pc-windows-msvc"
	default:
		return "", "", fmt.Errorf("pas de Python autonome pour %s/%s", goos, goarch)
	}
	filename = "cpython-" + pythonCPython + "+" + pythonRelease + "-" + triple + "-install_only.tar.gz"
	sum, ok := pythonSHA256[filename]
	if !ok {
		return "", "", fmt.Errorf("empreinte Python absente")
	}
	return filename, sum, nil
}

func interpreterFile(root string) string {
	if runtime.GOOS == "windows" {
		return filepath.Join(root, "python", "python.exe")
	}
	return filepath.Join(root, "python", "bin", "python3")
}

// installPy installs distribution with pip --target and writes a Python
// launcher. The interpreter is executed directly, without a shell.
func installPy(ctx context.Context, python, destDir, distribution, version string) (string, error) {
	if python == "" {
		return "", fmt.Errorf("interpréteur Python 3 requis pour %s", distribution)
	}
	if strings.Contains(python, "\n") {
		return "", fmt.Errorf("chemin d'interpréteur refusé")
	}
	snippet, ok := pySnippet[distribution]
	if !ok {
		return "", fmt.Errorf("distribution inconnue: %s", distribution)
	}
	root := filepath.Join(destDir, "py", distribution)
	launcher := filepath.Join(destDir, distribution)
	if st, err := os.Stat(launcher); err == nil && !st.IsDir() {
		return launcher, nil
	}
	if err := os.MkdirAll(root, 0o700); err != nil {
		return "", err
	}
	spec := distribution + "==" + version
	if err := run(ctx, python, "-m", "pip", "install", "--disable-pip-version-check", "--target", root, spec); err != nil {
		return "", fmt.Errorf("installation de %s: %w", distribution, err)
	}
	body := "#!" + python + "\nimport os\nimport sys\nroot = " + pythonString(root) + "\nsys.path.insert(0, root)\nos.environ['PYTHONPATH'] = root + os.pathsep + os.environ.get('PYTHONPATH', '')\nos.environ['PATH'] = os.path.join(root, 'bin') + os.pathsep + os.path.join(root, 'Scripts') + os.pathsep + os.environ.get('PATH', '')\n" + snippet
	if err := os.WriteFile(launcher, []byte(body), 0o755); err != nil {
		return "", err
	}
	return launcher, nil
}

func pythonString(path string) string {
	return "'" + strings.ReplaceAll(path, "\\", "\\\\") + "'"
}

func run(ctx context.Context, bin string, args ...string) error {
	cmd := exec.CommandContext(ctx, bin, args...)
	cmd.Env = platform.ScrubEnv(os.Environ())
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("%w (%s)", err, tail(out))
	}
	return nil
}

func tail(b []byte) string {
	s := strings.TrimSpace(string(b))
	if len(s) > 400 {
		s = s[len(s)-400:]
	}
	return s
}

// extractTree unpacks a gzipped tar into dest. Relative symlinks that stay
// inside dest are kept, because the CPython archive links python3 to python3.12.
func extractTree(archive []byte, dest string) error {
	if err := os.MkdirAll(dest, 0o700); err != nil {
		return err
	}
	gz, err := gzip.NewReader(bytes.NewReader(archive))
	if err != nil {
		return err
	}
	defer gz.Close()
	tr := tar.NewReader(gz)
	var written int64
	const maxExtract = 500 << 20
	for {
		h, err := tr.Next()
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return err
		}
		if !safePath(h.Name) {
			return fmt.Errorf("chemin refusé dans l'archive Python")
		}
		target := filepath.Join(dest, filepath.FromSlash(h.Name))
		rel, err := filepath.Rel(dest, target)
		if err != nil || strings.HasPrefix(rel, "..") {
			return fmt.Errorf("chemin refusé dans l'archive Python")
		}
		switch h.Typeflag {
		case tar.TypeDir:
			if err := os.MkdirAll(target, 0o700); err != nil {
				return err
			}
		case tar.TypeReg:
			if h.Size < 0 || written+h.Size > maxExtract {
				return fmt.Errorf("archive Python trop volumineuse")
			}
			if err := os.MkdirAll(filepath.Dir(target), 0o700); err != nil {
				return err
			}
			f, err := os.OpenFile(target, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o755)
			if err != nil {
				return err
			}
			n, err := io.Copy(f, io.LimitReader(tr, h.Size))
			closeErr := f.Close()
			written += n
			if err != nil {
				return err
			}
			if closeErr != nil {
				return closeErr
			}
		case tar.TypeSymlink:
			if !safeLink(dest, target, h.Linkname) {
				return fmt.Errorf("lien refusé dans l'archive Python")
			}
			if err := os.MkdirAll(filepath.Dir(target), 0o700); err != nil {
				return err
			}
			if err := os.Symlink(h.Linkname, target); err != nil {
				return err
			}
		default:
			return fmt.Errorf("type de fichier refusé dans l'archive Python")
		}
	}
}

func safeLink(dest, target, link string) bool {
	if link == "" || filepath.IsAbs(link) {
		return false
	}
	resolved := filepath.Join(filepath.Dir(target), link)
	rel, err := filepath.Rel(dest, resolved)
	if err != nil {
		return false
	}
	rel = filepath.ToSlash(rel)
	return rel != ".." && !strings.HasPrefix(rel, "../")
}
