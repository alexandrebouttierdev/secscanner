package install

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"github.com/alexandrebouttierdev/secscanner/internal/platform"
)

const (
	semgrepVersion = "1.188.0"
	checkovVersion = "3.4.14"
)

// pySnippet is the console entry of each tool. The launcher adds the
// pip --target directory to sys.path, so Python's venv module is not required.
var pySnippet = map[string]string{
	"semgrep": "from semgrep.console_scripts.entrypoint import main\nraise SystemExit(main())\n",
	"checkov": "from checkov.main import Checkov\nimport warnings\nwith warnings.catch_warnings():\n    warnings.simplefilter(\"ignore\", category=SyntaxWarning)\n    raise SystemExit(Checkov().run())\n",
}

func installDistribution(ctx context.Context, destDir, name string) (string, error) {
	python, err := findPython()
	if err != nil {
		return "", err
	}
	switch name {
	case "semgrep":
		return installPy(ctx, python, destDir, "semgrep", semgrepVersion)
	case "checkov":
		return installPy(ctx, python, destDir, "checkov", checkovVersion)
	default:
		return "", fmt.Errorf("distribution inconnue: %s", name)
	}
}

func findPython() (string, error) {
	for _, name := range []string{"python3", "python"} {
		path, err := exec.LookPath(name)
		if err == nil {
			return path, nil
		}
	}
	return "", fmt.Errorf("interpréteur Python 3 requis pour Semgrep et Checkov : https://www.python.org/downloads/")
}

// installPy installs distribution with pip --target and writes a Python
// launcher. The interpreter is executed directly, without a shell.
func installPy(ctx context.Context, python, destDir, distribution, version string) (string, error) {
	if python == "" {
		return "", fmt.Errorf("interpréteur Python 3 requis pour %s", distribution)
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
	body := "#!/usr/bin/env python3\nimport os\nimport sys\nroot = " + pythonString(root) + "\nsys.path.insert(0, root)\nos.environ['PYTHONPATH'] = root + os.pathsep + os.environ.get('PYTHONPATH', '')\nos.environ['PATH'] = os.path.join(root, 'bin') + os.pathsep + os.path.join(root, 'Scripts') + os.pathsep + os.environ.get('PATH', '')\n" + snippet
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
