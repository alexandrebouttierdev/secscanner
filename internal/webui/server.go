// Package webui serves a local read-only view of the scanner.
// It listens on loopback and requires a token. It does not start engines.
package webui

import (
	"context"
	"crypto/subtle"
	"html/template"
	"net"
	"net/http"

	"github.com/alexandrebouttierdev/secscanner/internal/app"
	"github.com/alexandrebouttierdev/secscanner/internal/model"
	"github.com/alexandrebouttierdev/secscanner/internal/storage/sqlite"
)

// Source is the slice of the application the pages read.
type Source interface {
	Dashboard(ctx context.Context) (app.Dashboard, error)
	ListScans(ctx context.Context) ([]sqlite.ScanListItem, error)
	Findings(ctx context.Context, scanID string) ([]model.Finding, error)
	Vulnerabilities(ctx context.Context, projectID string) ([]model.Vulnerability, error)
	Engines(ctx context.Context) ([]model.EngineInfo, error)
}

// Handler rejects non-loopback clients and requests without the token.
func Handler(src Source, token string) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" {
			http.NotFound(w, r)
			return
		}
		d, err := src.Dashboard(r.Context())
		if err != nil {
			http.Error(w, "lecture impossible", http.StatusInternalServerError)
			return
		}
		render(w, page, d)
	})
	mux.HandleFunc("/scans", func(w http.ResponseWriter, r *http.Request) {
		rows, err := src.ListScans(r.Context())
		if err != nil {
			http.Error(w, "lecture impossible", http.StatusInternalServerError)
			return
		}
		render(w, scansPage, rows)
	})
	mux.HandleFunc("/findings", func(w http.ResponseWriter, r *http.Request) {
		id := r.URL.Query().Get("scan")
		if !safeID(id) {
			http.Error(w, "scan inconnu", http.StatusBadRequest)
			return
		}
		rows, err := src.Findings(r.Context(), id)
		if err != nil {
			http.Error(w, "lecture impossible", http.StatusInternalServerError)
			return
		}
		render(w, findingsPage, struct {
			ID       string
			Findings []model.Finding
		}{id, rows})
	})
	mux.HandleFunc("/vulns", func(w http.ResponseWriter, r *http.Request) {
		rows, err := src.Vulnerabilities(r.Context(), "")
		if err != nil {
			http.Error(w, "lecture impossible", http.StatusInternalServerError)
			return
		}
		render(w, vulnsPage, rows)
	})
	mux.HandleFunc("/engines", func(w http.ResponseWriter, r *http.Request) {
		rows, err := src.Engines(r.Context())
		if err != nil {
			http.Error(w, "lecture impossible", http.StatusInternalServerError)
			return
		}
		render(w, enginesPage, rows)
	})
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !loopback(r.RemoteAddr) {
			http.Error(w, "réservé à la machine locale", http.StatusForbidden)
			return
		}
		if !authorized(w, r, token) {
			http.Error(w, "jeton requis", http.StatusUnauthorized)
			return
		}
		mux.ServeHTTP(w, r)
	})
}

func authorized(w http.ResponseWriter, r *http.Request, token string) bool {
	if token == "" {
		return false
	}
	if q := r.URL.Query().Get("token"); q != "" && subtle.ConstantTimeCompare([]byte(q), []byte(token)) == 1 {
		http.SetCookie(w, &http.Cookie{
			Name:     "secscanner_token",
			Value:    token,
			Path:     "/",
			HttpOnly: true,
			SameSite: http.SameSiteStrictMode,
		})
		return true
	}
	c, err := r.Cookie("secscanner_token")
	if err != nil {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(c.Value), []byte(token)) == 1
}

func loopback(addr string) bool {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		host = addr
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

func safeID(id string) bool {
	if id == "" || len(id) > 80 {
		return false
	}
	for _, r := range id {
		switch {
		case r >= 'a' && r <= 'z', r >= '0' && r <= '9', r == '-':
		default:
			return false
		}
	}
	return true
}

func render(w http.ResponseWriter, tpl string, data any) {
	t, err := template.New("page").Funcs(template.FuncMap{
		"policyLabel":   policyLabel,
		"severityLabel": severityLabel,
	}).Parse(layout + tpl)
	if err != nil {
		http.Error(w, "page indisponible", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Referrer-Policy", "no-referrer")
	_ = t.Execute(w, data)
}

func severityLabel(f model.Finding) string {
	if f.SeverityQuality == model.QualityMapped && f.Severity.IsBusiness() {
		return string(f.Severity)
	}
	return "inconnue"
}

func policyLabel(status string) string {
	switch status {
	case "compliant":
		return "conforme"
	case "non_compliant":
		return "non conforme"
	case "incomplete":
		return "incomplète"
	default:
		return status
	}
}

const layout = `{{define "nav"}}<nav><a href="/">Tableau</a> <a href="/scans">Scans</a> <a href="/vulns">Vulnérabilités</a> <a href="/engines">Moteurs</a></nav>{{end}}`

const page = `<!DOCTYPE html><html lang="fr"><head><meta charset="utf-8"><title>secscanner</title></head><body>
{{template "nav" .}}
<h1>secscanner</h1>
<p>Score {{.Score}}. Conformité : {{policyLabel .Policy}}.</p>
<ul>{{range .PolicyReasons}}<li>{{.}}</li>{{end}}</ul>
<p>Scans {{.Scans}}. Comparaisons en attente {{.PendingCompare}}, en cours {{.RunningCompare}}.</p>
<p>Cette page est locale et en lecture seule. Le score n'est pas une certification.</p>
</body></html>`

const scansPage = `<!DOCTYPE html><html lang="fr"><head><meta charset="utf-8"><title>Scans</title></head><body>
{{template "nav" .}}
<h1>Scans</h1>
<ul>{{range .}}<li><a href="/findings?scan={{.Scan.ID}}">{{.ProjectName}}</a> {{.Scan.Status}}</li>{{else}}<li>Aucun scan.</li>{{end}}</ul>
</body></html>`

const findingsPage = `<!DOCTYPE html><html lang="fr"><head><meta charset="utf-8"><title>Constats</title></head><body>
{{template "nav" .}}
<h1>Constats {{.ID}}</h1>
<ul>{{range .Findings}}<li>{{.EngineName}} {{severityLabel .}} {{.FilePath}} {{.Title}}</li>{{else}}<li>Aucun constat.</li>{{end}}</ul>
</body></html>`

const vulnsPage = `<!DOCTYPE html><html lang="fr"><head><meta charset="utf-8"><title>Vulnérabilités</title></head><body>
{{template "nav" .}}
<h1>Vulnérabilités</h1>
<ul>{{range .}}<li>{{.Status}} {{.EngineName}} {{.Title}}</li>{{else}}<li>Aucune vulnérabilité.</li>{{end}}</ul>
</body></html>`

const enginesPage = `<!DOCTYPE html><html lang="fr"><head><meta charset="utf-8"><title>Moteurs</title></head><body>
{{template "nav" .}}
<h1>Moteurs</h1>
<ul>{{range .}}<li>{{.Name}} {{.Availability}} {{.Version}}</li>{{else}}<li>Aucun moteur.</li>{{end}}</ul>
</body></html>`
