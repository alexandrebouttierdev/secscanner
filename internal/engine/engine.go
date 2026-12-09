// Package engine defines the adapter contract shared by external scanners.
package engine

import (
	"github.com/alexandrebouttierdev/secscanner/internal/config"
	"github.com/alexandrebouttierdev/secscanner/internal/model"
)

// Adapter isolates one external tool: how to invoke it and how to read it.
type Adapter interface {
	Name() string
	Domain() string
	DefaultBinary() string
	VersionArgs() []string
	InstallHint() string
	Args(target, reportPath string, cfg config.EngineConfig) ([]string, error)
	Parse(target string, raw []byte, limit int) ([]model.Finding, error)
}
