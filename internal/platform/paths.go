// Package platform isolates OS differences: config locations and process trees.
package platform

import (
	"fmt"
	"os"
	"path/filepath"
)

// Paths are the on-disk locations of one secscanner installation.
// They come from os.UserConfigDir, never from a hard-coded home path.
type Paths struct {
	Root         string
	ConfigFile   string
	DatabaseDir  string
	DatabaseFile string
	ArtifactsDir string
	ReportsDir   string
	LogsDir      string
	LockFile     string
	VaultFile    string
}

// Resolve builds the layout under the user config directory.
func Resolve() (Paths, error) {
	base, err := os.UserConfigDir()
	if err != nil {
		return Paths{}, fmt.Errorf("répertoire de configuration utilisateur: %w", err)
	}
	root := filepath.Join(base, "secscanner")
	dbDir := filepath.Join(root, "database")
	return Paths{
		Root:         root,
		ConfigFile:   filepath.Join(root, "config.yaml"),
		DatabaseDir:  dbDir,
		DatabaseFile: filepath.Join(dbDir, "secscanner.db"),
		ArtifactsDir: filepath.Join(root, "artifacts"),
		ReportsDir:   filepath.Join(root, "reports"),
		LogsDir:      filepath.Join(root, "logs"),
		LockFile:     filepath.Join(dbDir, "instance.lock"),
		VaultFile:    filepath.Join(root, "vault.json"),
	}, nil
}

// ToolsDir is the cache directory for engines installed by secscanner.
func ToolsDir() (string, error) {
	base, err := os.UserCacheDir()
	if err != nil {
		return "", fmt.Errorf("répertoire de cache utilisateur: %w", err)
	}
	dir := filepath.Join(base, "secscanner", "tools")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", err
	}
	return dir, nil
}

// Ensure creates the directories the application writes to.
func (p Paths) Ensure() error {
	for _, dir := range []string{p.Root, p.DatabaseDir, p.ArtifactsDir, p.ReportsDir, p.LogsDir} {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return fmt.Errorf("création de %s: %w", dir, err)
		}
	}
	return nil
}
