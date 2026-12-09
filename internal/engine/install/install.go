// Package install downloads Gitleaks and Trivy release archives and checks
// them against the checksum file published beside the archive.
// Semgrep and Checkov do not publish a checksummed archive on GitHub;
// those names return an error that points at the official instructions.
package install

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
)

const maxArchive = 200 << 20

// Engine installs one external engine into destDir and returns the binary path.
func Engine(ctx context.Context, name, destDir string) (string, error) {
	switch name {
	case "inventory":
		return "", fmt.Errorf("inventory est intégré à secscanner")
	case "semgrep":
		return "", fmt.Errorf("semgrep ne publie pas d'archive avec empreinte. Page officielle : https://semgrep.dev/docs/getting-started/")
	case "checkov":
		return "", fmt.Errorf("checkov ne publie pas de binaire avec empreinte. Page officielle : https://www.checkov.io/2.Basics/Installing%%20Checkov.html")
	case "gitleaks", "trivy":
	default:
		return "", fmt.Errorf("moteur inconnu: %s", name)
	}
	client := secureClient()
	rel, err := fetchLatest(ctx, client, "https://api.github.com", repo(name))
	if err != nil {
		return "", err
	}
	archiveURL, checksumURL, version, err := selectAsset(name, runtime.GOOS, runtime.GOARCH, rel)
	if err != nil {
		return "", err
	}
	return downloadVerified(ctx, client, archiveURL, checksumURL, destDir, name, version, true)
}

func repo(name string) string {
	if name == "trivy" {
		return "aquasecurity/trivy"
	}
	return "gitleaks/gitleaks"
}

type ghRelease struct {
	Tag    string `json:"tag_name"`
	Assets []struct {
		Name string `json:"name"`
		URL  string `json:"browser_download_url"`
	} `json:"assets"`
}

func fetchLatest(ctx context.Context, client *http.Client, apiBase, repository string) (ghRelease, error) {
	endpoint := strings.TrimRight(apiBase, "/") + "/repos/" + repository + "/releases/latest"
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return ghRelease{}, err
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("User-Agent", "secscanner")
	res, err := client.Do(req)
	if err != nil {
		return ghRelease{}, err
	}
	defer res.Body.Close()
	body, err := io.ReadAll(io.LimitReader(res.Body, 2<<20))
	if err != nil {
		return ghRelease{}, err
	}
	if res.StatusCode != http.StatusOK {
		return ghRelease{}, fmt.Errorf("catalogue %s : HTTP %d", repository, res.StatusCode)
	}
	var rel ghRelease
	if err := json.Unmarshal(body, &rel); err != nil {
		return ghRelease{}, err
	}
	return rel, nil
}

func selectAsset(tool, goos, goarch string, rel ghRelease) (archiveURL, checksumURL, version string, err error) {
	version = strings.TrimPrefix(rel.Tag, "v")
	if version == "" || strings.Contains(version, "/") || strings.Contains(version, "..") {
		return "", "", "", fmt.Errorf("version de publication refusée")
	}
	var archiveName, checksumName string
	switch tool {
	case "gitleaks":
		archiveName, err = gitleaksAsset(version, goos, goarch)
		checksumName = "gitleaks_" + version + "_checksums.txt"
	case "trivy":
		archiveName, err = trivyAsset(version, goos, goarch)
		checksumName = "trivy_" + version + "_checksums.txt"
	default:
		err = fmt.Errorf("moteur inconnu")
	}
	if err != nil {
		return "", "", "", err
	}
	archiveURL = assetURL(rel, archiveName)
	checksumURL = assetURL(rel, checksumName)
	if archiveURL == "" || checksumURL == "" {
		return "", "", "", fmt.Errorf("archive ou empreinte absente pour %s", tool)
	}
	return archiveURL, checksumURL, version, nil
}

func assetURL(rel ghRelease, name string) string {
	for _, a := range rel.Assets {
		if a.Name == name {
			return a.URL
		}
	}
	return ""
}

func gitleaksAsset(version, goos, goarch string) (string, error) {
	var arch, ext string
	switch goarch {
	case "amd64":
		arch = "x64"
	case "386":
		arch = "x32"
	case "arm64":
		arch = "arm64"
	default:
		return "", fmt.Errorf("architecture non prise en charge pour gitleaks: %s", goarch)
	}
	ext = "tar.gz"
	if goos == "windows" {
		ext = "zip"
	}
	switch goos {
	case "linux", "darwin", "windows":
	default:
		return "", fmt.Errorf("système non pris en charge pour gitleaks: %s", goos)
	}
	return fmt.Sprintf("gitleaks_%s_%s_%s.%s", version, goos, arch, ext), nil
}

func trivyAsset(version, goos, goarch string) (string, error) {
	switch goos {
	case "linux":
		switch goarch {
		case "amd64":
			return fmt.Sprintf("trivy_%s_Linux-64bit.tar.gz", version), nil
		case "arm64":
			return fmt.Sprintf("trivy_%s_Linux-ARM64.tar.gz", version), nil
		case "386":
			return fmt.Sprintf("trivy_%s_Linux-32bit.tar.gz", version), nil
		}
	case "darwin":
		switch goarch {
		case "amd64":
			return fmt.Sprintf("trivy_%s_macOS-64bit.tar.gz", version), nil
		case "arm64":
			return fmt.Sprintf("trivy_%s_macOS-ARM64.tar.gz", version), nil
		}
	case "windows":
		if goarch == "amd64" {
			return fmt.Sprintf("trivy_%s_windows-64bit.zip", version), nil
		}
	}
	return "", fmt.Errorf("pas d'archive Trivy pour %s/%s", goos, goarch)
}

func secureClient() *http.Client {
	return &http.Client{
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 5 {
				return fmt.Errorf("trop de redirections")
			}
			if err := allowedURL(req.URL.String()); err != nil {
				return err
			}
			return nil
		},
	}
}

func allowedURL(raw string) error {
	if !strings.HasPrefix(raw, "https://") {
		return fmt.Errorf("URL refusée")
	}
	host := raw[len("https://"):]
	if i := strings.IndexAny(host, "/?#"); i >= 0 {
		host = host[:i]
	}
	switch host {
	case "api.github.com", "github.com", "objects.githubusercontent.com", "release-assets.githubusercontent.com":
		return nil
	default:
		return fmt.Errorf("hôte refusé")
	}
}

func downloadVerified(ctx context.Context, client *http.Client, archiveURL, checksumURL, destDir, tool, version string, httpsOnly bool) (string, error) {
	if httpsOnly {
		if err := allowedURL(archiveURL); err != nil {
			return "", err
		}
		if err := allowedURL(checksumURL); err != nil {
			return "", err
		}
	}
	archive, err := getLimited(ctx, client, archiveURL)
	if err != nil {
		return "", err
	}
	sums, err := getLimited(ctx, client, checksumURL)
	if err != nil {
		return "", err
	}
	want, err := checksumFor(sums, filepath.Base(archiveURL))
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(archive)
	if hex.EncodeToString(sum[:]) != want {
		return "", fmt.Errorf("empreinte incorrecte pour %s", tool)
	}
	binary, err := extractBinary(archive, archiveURL)
	if err != nil {
		return "", err
	}
	filename := tool
	if runtime.GOOS == "windows" {
		filename += ".exe"
	}
	dir := filepath.Join(destDir, tool, version)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", err
	}
	dest := filepath.Join(dir, filename)
	if err := os.WriteFile(dest, binary, 0o755); err != nil {
		return "", err
	}
	return dest, nil
}

func getLimited(ctx context.Context, client *http.Client, rawURL string) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "secscanner")
	res, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("téléchargement HTTP %d", res.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(res.Body, maxArchive+1))
	if err != nil {
		return nil, err
	}
	if len(body) > maxArchive {
		return nil, fmt.Errorf("archive trop volumineuse")
	}
	return body, nil
}

func checksumFor(file []byte, name string) (string, error) {
	base := filepath.Base(name)
	for _, line := range strings.Split(string(file), "\n") {
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		sum := strings.ToLower(fields[0])
		got := strings.TrimPrefix(fields[len(fields)-1], "*")
		if filepath.Base(got) == base {
			if len(sum) != 64 {
				return "", fmt.Errorf("empreinte illisible")
			}
			return sum, nil
		}
	}
	return "", fmt.Errorf("empreinte absente pour %s", base)
}

func extractBinary(archive []byte, sourceURL string) ([]byte, error) {
	lower := strings.ToLower(sourceURL)
	if strings.Contains(lower, ".zip") {
		return extractZip(archive)
	}
	return extractTarGz(archive)
}

func wantedBinary(name string) bool {
	base := filepath.Base(name)
	switch base {
	case "gitleaks", "gitleaks.exe", "trivy", "trivy.exe":
		return true
	default:
		return false
	}
}

func safePath(name string) bool {
	if name == "" || strings.Contains(name, "..") {
		return false
	}
	clean := filepath.ToSlash(filepath.Clean(name))
	return !strings.HasPrefix(clean, "../") && clean != ".."
}

func extractTarGz(archive []byte) ([]byte, error) {
	gz, err := gzip.NewReader(bytes.NewReader(archive))
	if err != nil {
		return nil, err
	}
	defer gz.Close()
	tr := tar.NewReader(gz)
	var found []byte
	for {
		h, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, err
		}
		if !safePath(h.Name) || !wantedBinary(h.Name) || h.Typeflag != tar.TypeReg {
			continue
		}
		if h.Size < 0 || h.Size > maxArchive {
			return nil, fmt.Errorf("binaire trop volumineux")
		}
		body, err := io.ReadAll(io.LimitReader(tr, h.Size))
		if err != nil {
			return nil, err
		}
		if found != nil {
			return nil, fmt.Errorf("plusieurs binaires dans l'archive")
		}
		found = body
	}
	if found == nil {
		return nil, fmt.Errorf("binaire absent de l'archive")
	}
	return found, nil
}

func extractZip(archive []byte) ([]byte, error) {
	r, err := zip.NewReader(bytes.NewReader(archive), int64(len(archive)))
	if err != nil {
		return nil, err
	}
	var found []byte
	for _, f := range r.File {
		if !safePath(f.Name) || !wantedBinary(f.Name) || f.FileInfo().IsDir() {
			continue
		}
		rc, err := f.Open()
		if err != nil {
			return nil, err
		}
		body, err := io.ReadAll(io.LimitReader(rc, maxArchive))
		_ = rc.Close()
		if err != nil {
			return nil, err
		}
		if found != nil {
			return nil, fmt.Errorf("plusieurs binaires dans l'archive")
		}
		found = body
	}
	if found == nil {
		return nil, fmt.Errorf("binaire absent de l'archive")
	}
	return found, nil
}
