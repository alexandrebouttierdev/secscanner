package platform

import "strings"

// scrubbedName reports whether an environment variable may carry a credential.
// The child process of an engine does not receive these names.
func scrubbedName(key string) bool {
	u := strings.ToUpper(key)
	switch u {
	case "PATH", "HOME", "USER", "LOGNAME", "LANG", "LC_ALL", "LC_CTYPE",
		"TMPDIR", "TMP", "TEMP", "SYSTEMROOT", "WINDIR", "COMSPEC", "PATHEXT",
		"SSL_CERT_FILE", "SSL_CERT_DIR", "REQUESTS_CA_BUNDLE", "CURL_CA_BUNDLE",
		"HTTP_PROXY", "HTTPS_PROXY", "NO_PROXY", "ALL_PROXY":
		return false
	}
	needles := []string{
		"SECRET", "TOKEN", "PASSWORD", "PASSWD", "CREDENTIAL", "PRIVATE_KEY",
		"AWS_SECRET", "AWS_ACCESS_KEY", "AWS_SESSION", "GITHUB", "GH_TOKEN",
		"GITLAB", "NPM_TOKEN", "NUGET", "DOCKER_AUTH", "AUTHORIZATION",
	}
	for _, n := range needles {
		if strings.Contains(u, n) {
			return true
		}
	}
	return false
}

// ScrubEnv copies env and drops credential-like variables.
// PATH, HOME and the CA bundle variables are kept so engines can still start.
func ScrubEnv(env []string) []string {
	out := make([]string, 0, len(env))
	for _, entry := range env {
		key, _, ok := strings.Cut(entry, "=")
		if !ok || key == "" || scrubbedName(key) {
			continue
		}
		out = append(out, entry)
	}
	return out
}
