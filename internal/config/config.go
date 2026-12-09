// Package config loads, validates and atomically stores the YAML configuration.
package config

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"gopkg.in/yaml.v3"
)

// Duration is stored in YAML and JSON as a Go duration string (30m, 5s).
type Duration time.Duration

func (d Duration) Std() time.Duration { return time.Duration(d) }

func (d Duration) String() string { return time.Duration(d).String() }

func (d Duration) MarshalYAML() (any, error) { return d.String(), nil }

func (d *Duration) UnmarshalYAML(n *yaml.Node) error {
	if n.Tag == "!!int" {
		var nanos int64
		if err := n.Decode(&nanos); err != nil {
			return err
		}
		*d = Duration(nanos)
		return nil
	}
	var text string
	if err := n.Decode(&text); err != nil {
		return fmt.Errorf("durée invalide")
	}
	parsed, err := time.ParseDuration(text)
	if err != nil {
		return err
	}
	*d = Duration(parsed)
	return nil
}

func (d Duration) MarshalJSON() ([]byte, error) { return json.Marshal(d.String()) }

func (d *Duration) UnmarshalJSON(b []byte) error {
	var text string
	if err := json.Unmarshal(b, &text); err == nil {
		parsed, perr := time.ParseDuration(text)
		if perr != nil {
			return perr
		}
		*d = Duration(parsed)
		return nil
	}
	var nanos int64
	if err := json.Unmarshal(b, &nanos); err != nil {
		return err
	}
	*d = Duration(nanos)
	return nil
}

// ApplyPolicy says when a change takes effect.
type ApplyPolicy string

const (
	ApplyNextScan        ApplyPolicy = "next_scan"
	ApplyRestartRequired ApplyPolicy = "restart_required"
)

// Config is the validated configuration.
type Config struct {
	Version    int              `yaml:"version" json:"version"`
	Scan       ScanConfig       `yaml:"scan" json:"scan"`
	Engines    EnginesConfig    `yaml:"engines" json:"engines"`
	Comparison ComparisonConfig `yaml:"comparison" json:"comparison"`
	Logging    LoggingConfig    `yaml:"logging" json:"logging"`
	Secrets    SecretsConfig    `yaml:"secrets" json:"secrets"`
	Policy     PolicyConfig     `yaml:"policy" json:"policy"`
}

// ScanConfig groups execution limits. All of them apply on the next scan.
type ScanConfig struct {
	GlobalTimeout      Duration `yaml:"global_timeout" json:"global_timeout"`
	GracePeriod        Duration `yaml:"grace_period" json:"grace_period"`
	MaxConcurrency     int      `yaml:"max_concurrency" json:"max_concurrency"`
	OutputLimitBytes   int64    `yaml:"output_limit_bytes" json:"output_limit_bytes"`
	ArtifactLimitBytes int64    `yaml:"artifact_limit_bytes" json:"artifact_limit_bytes"`
	MaxFindings        int      `yaml:"max_findings" json:"max_findings"`
}

// EngineConfig is one external engine.
type EngineConfig struct {
	Enabled bool     `yaml:"enabled" json:"enabled"`
	Timeout Duration `yaml:"timeout" json:"timeout"`
	Binary  string   `yaml:"binary" json:"binary"`
	// Rules is the Semgrep --config value (registry id or local file).
	Rules string `yaml:"rules,omitempty" json:"rules,omitempty"`
	// SkipDBUpdate tells Trivy not to refresh its vulnerability database.
	SkipDBUpdate bool `yaml:"skip_db_update,omitempty" json:"skip_db_update,omitempty"`
}

// EnginesConfig lists the external engines and the built-in inventory engine.
type EnginesConfig struct {
	Gitleaks  EngineConfig `yaml:"gitleaks" json:"gitleaks"`
	Trivy     EngineConfig `yaml:"trivy" json:"trivy"`
	Semgrep   EngineConfig `yaml:"semgrep" json:"semgrep"`
	Checkov   EngineConfig `yaml:"checkov" json:"checkov"`
	Inventory EngineConfig `yaml:"inventory" json:"inventory"`
}

// PolicyConfig is the local compliance rule set. It does not change scan
// status and it does not resolve vulnerabilities.
type PolicyConfig struct {
	MaxOpenCritical  int `yaml:"max_open_critical" json:"max_open_critical"`
	MaxOpenHigh      int `yaml:"max_open_high" json:"max_open_high"`
	AcceptedRiskDays int `yaml:"accepted_risk_days" json:"accepted_risk_days"`
}

// ComparisonConfig controls the worker pool. Worker count and backoff apply
// after a restart. MaxAttempts is fixed by the specifications (3).
type ComparisonConfig struct {
	Workers     int      `yaml:"workers" json:"workers"`
	MaxAttempts int      `yaml:"max_attempts" json:"max_attempts"`
	Backoff     []string `yaml:"backoff" json:"backoff"`
	backoff     []time.Duration
}

// LoggingConfig applies after a restart.
type LoggingConfig struct {
	MaxSizeMB   int  `yaml:"max_size_mb" json:"max_size_mb"`
	MaxAgeDays  int  `yaml:"max_age_days" json:"max_age_days"`
	MaxArchives int  `yaml:"max_archives" json:"max_archives"`
	Compress    bool `yaml:"compress" json:"compress"`
}

// SecretsConfig. AllowEnvFallback is restart-required: it changes which
// store the process is willing to read.
type SecretsConfig struct {
	AllowEnvFallback bool `yaml:"allow_env_fallback" json:"allow_env_fallback"`
}

// Default returns the provisional MVP defaults documented in the ADR.
func Default() Config {
	return Config{
		Version: 1,
		Scan: ScanConfig{
			GlobalTimeout:      Duration(30 * time.Minute),
			GracePeriod:        Duration(5 * time.Second),
			MaxConcurrency:     2,
			OutputLimitBytes:   10 * 1024 * 1024,
			ArtifactLimitBytes: 50 * 1024 * 1024,
			MaxFindings:        10000,
		},
		Engines: EnginesConfig{
			Gitleaks:  EngineConfig{Enabled: true, Timeout: Duration(2 * time.Minute)},
			Trivy:     EngineConfig{Enabled: true, Timeout: Duration(10 * time.Minute)},
			Semgrep:   EngineConfig{Enabled: true, Timeout: Duration(15 * time.Minute), Rules: "auto"},
			Checkov:   EngineConfig{Enabled: true, Timeout: Duration(10 * time.Minute)},
			Inventory: EngineConfig{Enabled: true, Timeout: Duration(2 * time.Minute)},
		},
		Policy: PolicyConfig{
			MaxOpenCritical:  0,
			MaxOpenHigh:      10,
			AcceptedRiskDays: 90,
		},
		Comparison: ComparisonConfig{
			Workers:     0,
			MaxAttempts: 3,
			Backoff:     []string{"0s", "5s", "15s"},
		},
		Logging: LoggingConfig{
			MaxSizeMB:   10,
			MaxAgeDays:  30,
			MaxArchives: 10,
			Compress:    true,
		},
		Secrets: SecretsConfig{AllowEnvFallback: false},
	}
}

// Engine returns the named engine configuration.
func (c Config) Engine(name string) (EngineConfig, bool) {
	switch name {
	case "gitleaks":
		return c.Engines.Gitleaks, true
	case "trivy":
		return c.Engines.Trivy, true
	case "semgrep":
		return c.Engines.Semgrep, true
	case "checkov":
		return c.Engines.Checkov, true
	case "inventory":
		return c.Engines.Inventory, true
	default:
		return EngineConfig{}, false
	}
}

// Names is the stable engine order. inventory is the built-in engine.
func Names() []string {
	return []string{"gitleaks", "trivy", "semgrep", "checkov", "inventory"}
}

// Backoff returns the parsed comparison delays. Index 0 is the wait after
// the first failed attempt.
func (c Config) Backoff() []time.Duration {
	if len(c.Comparison.backoff) == 0 {
		return []time.Duration{0, 5 * time.Second, 15 * time.Second}
	}
	return c.Comparison.backoff
}

// Snapshot is the non-secret configuration stored with a scan.
func (c Config) Snapshot() (json.RawMessage, string, error) {
	b, err := json.Marshal(c)
	if err != nil {
		return nil, "", err
	}
	sum := sha256.Sum256(b)
	return b, hex.EncodeToString(sum[:]), nil
}

// Validate checks c and fills parsed backoff durations.
func Validate(c *Config) error {
	if c.Version != 1 {
		return fmt.Errorf("version de configuration %d non prise en charge", c.Version)
	}
	if c.Scan.GlobalTimeout.Std() < time.Second || c.Scan.GlobalTimeout.Std() > 24*time.Hour {
		return fmt.Errorf("scan.global_timeout hors limites (1s à 24h)")
	}
	if c.Scan.GracePeriod.Std() < time.Second || c.Scan.GracePeriod.Std() > time.Minute {
		return fmt.Errorf("scan.grace_period hors limites (1s à 1m)")
	}
	if c.Scan.MaxConcurrency < 1 || c.Scan.MaxConcurrency > 8 {
		return fmt.Errorf("scan.max_concurrency hors limites (1 à 8)")
	}
	if c.Scan.OutputLimitBytes < 1<<20 || c.Scan.OutputLimitBytes > 100<<20 {
		return fmt.Errorf("scan.output_limit_bytes hors limites")
	}
	if c.Scan.ArtifactLimitBytes < 1<<20 || c.Scan.ArtifactLimitBytes > 200<<20 {
		return fmt.Errorf("scan.artifact_limit_bytes hors limites")
	}
	if c.Scan.MaxFindings < 1 || c.Scan.MaxFindings > 100000 {
		return fmt.Errorf("scan.max_findings hors limites")
	}
	for _, name := range Names() {
		ec, _ := c.Engine(name)
		if ec.Timeout.Std() < time.Second || ec.Timeout.Std() > c.Scan.GlobalTimeout.Std() {
			return fmt.Errorf("engines.%s.timeout doit être entre 1s et le timeout global", name)
		}
		if err := validateBinary(name, ec.Binary); err != nil {
			return err
		}
	}
	if err := validateRules(c.Engines.Semgrep.Rules); err != nil {
		return err
	}
	if c.Comparison.Workers < 0 || c.Comparison.Workers > 4 {
		return fmt.Errorf("comparison.workers hors limites (0 = automatique, maximum 4)")
	}
	if c.Comparison.MaxAttempts != 3 {
		return fmt.Errorf("comparison.max_attempts est fixé à 3")
	}
	if len(c.Comparison.Backoff) != 3 {
		return fmt.Errorf("comparison.backoff doit contenir 3 durées")
	}
	c.Comparison.backoff = nil
	for _, raw := range c.Comparison.Backoff {
		d, err := time.ParseDuration(raw)
		if err != nil || d < 0 || d > 5*time.Minute {
			return fmt.Errorf("comparison.backoff invalide: %q", raw)
		}
		c.Comparison.backoff = append(c.Comparison.backoff, d)
	}
	if c.Logging.MaxSizeMB < 1 || c.Logging.MaxSizeMB > 100 {
		return fmt.Errorf("logging.max_size_mb hors limites")
	}
	if c.Logging.MaxAgeDays < 1 || c.Logging.MaxAgeDays > 365 {
		return fmt.Errorf("logging.max_age_days hors limites")
	}
	if c.Logging.MaxArchives < 1 || c.Logging.MaxArchives > 100 {
		return fmt.Errorf("logging.max_archives hors limites")
	}
	if c.Policy.MaxOpenCritical < 0 || c.Policy.MaxOpenCritical > 10000 {
		return fmt.Errorf("policy.max_open_critical hors limites")
	}
	if c.Policy.MaxOpenHigh < 0 || c.Policy.MaxOpenHigh > 100000 {
		return fmt.Errorf("policy.max_open_high hors limites")
	}
	if c.Policy.AcceptedRiskDays < 1 || c.Policy.AcceptedRiskDays > 3650 {
		return fmt.Errorf("policy.accepted_risk_days hors limites (1 à 3650)")
	}
	return nil
}

func validateBinary(engine, bin string) error {
	if bin == "" {
		return nil
	}
	if !filepath.IsAbs(bin) {
		return fmt.Errorf("engines.%s.binary doit être un chemin absolu", engine)
	}
	if stringsContainNewLine(bin) {
		return fmt.Errorf("engines.%s.binary invalide", engine)
	}
	return nil
}

func validateRules(rules string) error {
	if rules == "" {
		return fmt.Errorf("engines.semgrep.rules est obligatoire")
	}
	if len(rules) > 512 || stringsContainNewLine(rules) || rules[0] == '-' {
		return fmt.Errorf("engines.semgrep.rules invalide")
	}
	for _, r := range rules {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9':
		case r == '_' || r == '.' || r == '/' || r == ':' || r == '@' || r == '+' || r == '-' || r == '\\':
		default:
			return fmt.Errorf("engines.semgrep.rules contient un caractère interdit")
		}
	}
	return nil
}

func stringsContainNewLine(s string) bool {
	for _, r := range s {
		if r == '\n' || r == '\r' || r == 0 {
			return true
		}
	}
	return false
}

// Parse decodes YAML with unknown fields rejected, then validates.
func Parse(data []byte) (Config, error) {
	// Start from Default so a file written by an older version keeps the new
	// fields (inventory, policy) when it does not mention them.
	c := Default()
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	if err := dec.Decode(&c); err != nil {
		return Config{}, fmt.Errorf("yaml: %w", err)
	}
	if err := Validate(&c); err != nil {
		return Config{}, err
	}
	return c, nil
}

// Load reads path. A missing file is not an error: Default is returned and
// written. An invalid file is returned as an error and left untouched.
func Load(path string) (Config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			c := Default()
			if err := Validate(&c); err != nil {
				return Config{}, err
			}
			if err := Save(path, c); err != nil {
				return Config{}, err
			}
			return c, nil
		}
		return Config{}, err
	}
	c, err := Parse(data)
	if err != nil {
		return Config{}, fmt.Errorf("configuration invalide, la dernière version valide est conservée: %w", err)
	}
	return c, nil
}

// Save writes YAML atomically (temp file in the same directory, then rename).
func Save(path string, c Config) error {
	if err := Validate(&c); err != nil {
		return err
	}
	raw, err := yaml.Marshal(c)
	if err != nil {
		return err
	}
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, "config-*.yaml")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpName)
		}
	}()
	if _, err := tmp.Write(raw); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Chmod(tmpName, 0o600); err != nil {
		return err
	}
	if err := os.Rename(tmpName, path); err != nil {
		return err
	}
	cleanup = false
	return nil
}

// RestartKeys lists parameters that do not apply until the next process start.
func RestartKeys() []string {
	return []string{
		"comparison.workers",
		"logging.max_size_mb",
		"logging.max_age_days",
		"logging.max_archives",
		"logging.compress",
		"secrets.allow_env_fallback",
	}
}
