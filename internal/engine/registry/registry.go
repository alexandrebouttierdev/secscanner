// Package registry knows the engines, finds their binaries and runs them.
package registry

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"time"

	"github.com/alexandrebouttierdev/secscanner/internal/config"
	"github.com/alexandrebouttierdev/secscanner/internal/engine"
	"github.com/alexandrebouttierdev/secscanner/internal/engine/checkov"
	"github.com/alexandrebouttierdev/secscanner/internal/engine/executor"
	"github.com/alexandrebouttierdev/secscanner/internal/engine/gitleaks"
	"github.com/alexandrebouttierdev/secscanner/internal/engine/native"
	"github.com/alexandrebouttierdev/secscanner/internal/engine/semgrep"
	"github.com/alexandrebouttierdev/secscanner/internal/engine/trivy"
	"github.com/alexandrebouttierdev/secscanner/internal/model"
)

// localScanner is an engine compiled into secscanner. It does not exec a binary.
type localScanner interface {
	Scan(target string, limit int) ([]model.Finding, []byte, error)
}

// ErrUnavailable means the binary is not installed. Callers map it to the
// engine status unavailable, which is distinct from a crash.
var ErrUnavailable = errors.New("moteur indisponible")

// Output is one engine execution after parsing. Raw is the untouched
// report bytes; the caller sanitizes them before persistence.
type Output struct {
	Findings []model.Finding
	Raw      []byte
	Warnings []string
	Version  string
	ExitCode int
}

// Registry is the list of engines compiled into this binary.
type Registry struct {
	cfg      config.Config
	adapters []engine.Adapter
}

// New builds the MVP registry: gitleaks, trivy, semgrep, checkov.
func New(cfg config.Config) *Registry {
	return &Registry{
		cfg: cfg,
		adapters: []engine.Adapter{
			native.Adapter{},
			gitleaks.Adapter{},
			trivy.Adapter{},
			semgrep.Adapter{},
			checkov.Adapter{},
		},
	}
}

// UpdateConfig replaces the configuration used by later detections and runs.
func (r *Registry) UpdateConfig(cfg config.Config) { r.cfg = cfg }

// Detect reports availability without starting a scan.
func (r *Registry) Detect(ctx context.Context) []model.EngineInfo {
	out := make([]model.EngineInfo, 0, len(r.adapters))
	for _, a := range r.adapters {
		out = append(out, r.detectOne(ctx, a))
	}
	return out
}

// Enabled filters names to engines toggled on in the configuration.
// An unknown name is reported in the error list and skipped.
func (r *Registry) Enabled(requested []string) (names []string, unknown []string) {
	if len(requested) == 0 {
		for _, a := range r.adapters {
			ec, ok := r.cfg.Engine(a.Name())
			if ok && ec.Enabled {
				names = append(names, a.Name())
			}
		}
		return names, nil
	}
	for _, name := range requested {
		ec, ok := r.cfg.Engine(name)
		if !ok {
			unknown = append(unknown, name)
			continue
		}
		if ec.Enabled {
			names = append(names, name)
		}
	}
	return names, unknown
}

func (r *Registry) adapter(name string) (engine.Adapter, bool) {
	for _, a := range r.adapters {
		if a.Name() == name {
			return a, true
		}
	}
	return nil, false
}

func (r *Registry) detectOne(ctx context.Context, a engine.Adapter) model.EngineInfo {
	ec, _ := r.cfg.Engine(a.Name())
	info := model.EngineInfo{
		Name:        a.Name(),
		Domain:      a.Domain(),
		Binary:      a.DefaultBinary(),
		Timeout:     ec.Timeout.Std(),
		Enabled:     ec.Enabled,
		InstallHint: a.InstallHint(),
	}
	if _, ok := a.(localScanner); ok {
		info.Availability = model.AvailabilityAvailable
		info.Version = model.AppVersion
		info.Message = "intégré"
		return info
	}
	bin, err := resolveBinary(ec.Binary, a.DefaultBinary(), "")
	if err != nil {
		info.Availability = model.AvailabilityUnavailable
		info.Message = "non installé"
		return info
	}
	info.Path = bin
	ver, err := readVersion(ctx, bin, a.VersionArgs())
	if err != nil {
		info.Availability = model.AvailabilityError
		info.Message = "binaire trouvé, version illisible"
		return info
	}
	info.Availability = model.AvailabilityAvailable
	info.Version = ver
	info.Message = "disponible"
	return info
}

// Run executes one engine against target. The report is written in a temp
// directory, never inside the project. target is used only as an argument.
func (r *Registry) Run(ctx context.Context, name, target string) (Output, error) {
	a, ok := r.adapter(name)
	if !ok {
		return Output{}, fmt.Errorf("moteur inconnu: %s", name)
	}
	ec, _ := r.cfg.Engine(name)
	if local, ok := a.(localScanner); ok {
		findings, raw, err := local.Scan(target, r.cfg.Scan.MaxFindings)
		if err != nil {
			return Output{}, err
		}
		return Output{Findings: findings, Raw: raw, Version: model.AppVersion, ExitCode: 0}, nil
	}
	bin, err := resolveBinary(ec.Binary, a.DefaultBinary(), target)
	if err != nil {
		return Output{}, err
	}
	work, err := os.MkdirTemp("", "secscanner-"+name+"-")
	if err != nil {
		return Output{}, err
	}
	defer os.RemoveAll(work)
	report := filepath.Join(work, name+".json")
	args, err := a.Args(target, report, ec)
	if err != nil {
		return Output{}, err
	}
	runCtx, cancel := context.WithTimeout(ctx, ec.Timeout.Std())
	defer cancel()
	res, runErr := executor.Run(runCtx, executor.Request{
		Binary:      bin,
		Args:        args,
		Dir:         target,
		Grace:       r.cfg.Scan.GracePeriod.Std(),
		OutputLimit: r.cfg.Scan.OutputLimitBytes,
	})
	out := Output{
		Version:  readVersionBestEffort(bin, a.VersionArgs()),
		ExitCode: res.ExitCode,
	}
	if res.Truncated {
		out.Warnings = append(out.Warnings, "sortie tronquée")
	}
	if res.Cancelled {
		if err := runCtx.Err(); err != nil {
			return out, err
		}
		if runErr != nil {
			return out, runErr
		}
		return out, context.Canceled
	}
	raw, readErr := os.ReadFile(report)
	if readErr != nil || len(bytesTrim(raw)) == 0 {
		if looksJSON(res.Stdout) {
			raw = res.Stdout
		}
	}
	if len(bytesTrim(raw)) == 0 {
		if runErr != nil {
			return out, fmt.Errorf("moteur %s en échec: %w", name, runErr)
		}
		if res.ExitCode != 0 {
			msg := trimMsg(res.Stderr)
			if msg == "" {
				msg = fmt.Sprintf("code de sortie %d", res.ExitCode)
			}
			return out, fmt.Errorf("moteur %s en échec: %s", name, msg)
		}
		return out, nil
	}
	findings, parseErr := a.Parse(target, raw, r.cfg.Scan.MaxFindings)
	if parseErr != nil {
		return out, fmt.Errorf("lecture %s: %w", name, parseErr)
	}
	out.Findings = findings
	out.Raw = raw
	if res.ExitCode != 0 && res.ExitCode != 1 {
		out.Warnings = append(out.Warnings, fmt.Sprintf("code de sortie %d avec un rapport exploitable", res.ExitCode))
	}
	return out, nil
}

func resolveBinary(configured, name, target string) (string, error) {
	var path string
	var err error
	if configured != "" {
		path = configured
		if _, err = os.Stat(path); err != nil {
			return "", ErrUnavailable
		}
	} else {
		path, err = exec.LookPath(name)
		if err != nil {
			return "", ErrUnavailable
		}
	}
	abs, err := filepath.Abs(path)
	if err != nil {
		return "", err
	}
	if resolved, err := filepath.EvalSymlinks(abs); err == nil {
		abs = resolved
	}
	if target != "" && within(target, abs) {
		return "", fmt.Errorf("le binaire résolu est dans le projet analysé et ne sera pas exécuté")
	}
	return abs, nil
}

func within(root, path string) bool {
	root = canonical(root)
	path = canonical(path)
	rel, err := filepath.Rel(root, path)
	if err != nil {
		return false
	}
	if runtime.GOOS == "windows" {
		rel = strings.ToLower(rel)
	}
	return rel == "." || !strings.HasPrefix(rel, "..")
}

// canonical resolves short names and symlinks so a project path and a
// binary path are compared on the same spelling.
func canonical(path string) string {
	abs, err := filepath.Abs(path)
	if err != nil {
		return filepath.Clean(path)
	}
	resolved, err := filepath.EvalSymlinks(abs)
	if err != nil {
		return abs
	}
	return resolved
}

var versionRE = regexp.MustCompile(`v?(\d+\.\d+\.\d+)`)

func readVersion(ctx context.Context, bin string, args []string) (string, error) {
	cctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	res, err := executor.Run(cctx, executor.Request{
		Binary:      bin,
		Args:        args,
		Grace:       time.Second,
		OutputLimit: 64 * 1024,
	})
	// A non-zero exit can still print a version. Parse first, then return err.
	text := string(res.Stdout) + "\n" + string(res.Stderr)
	m := versionRE.FindStringSubmatch(text)
	if m == nil {
		if err != nil {
			return "", err
		}
		return "", fmt.Errorf("version absente")
	}
	return m[1], nil
}

func readVersionBestEffort(bin string, args []string) string {
	v, err := readVersion(context.Background(), bin, args)
	if err != nil {
		return ""
	}
	return v
}

func looksJSON(b []byte) bool {
	b = bytesTrim(b)
	return len(b) > 0 && (b[0] == '{' || b[0] == '[')
}

func bytesTrim(b []byte) []byte {
	i, j := 0, len(b)
	for i < j && (b[i] == ' ' || b[i] == '\n' || b[i] == '\r' || b[i] == '\t') {
		i++
	}
	for j > i && (b[j-1] == ' ' || b[j-1] == '\n' || b[j-1] == '\r' || b[j-1] == '\t') {
		j--
	}
	return b[i:j]
}

func trimMsg(b []byte) string {
	s := strings.TrimSpace(string(b))
	if len(s) > 300 {
		s = s[:300]
	}
	return s
}
