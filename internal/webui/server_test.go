package webui

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/alexandrebouttierdev/secscanner/internal/app"
	"github.com/alexandrebouttierdev/secscanner/internal/model"
	"github.com/alexandrebouttierdev/secscanner/internal/storage/sqlite"
)

type fake struct{}

func (fake) Dashboard(context.Context) (app.Dashboard, error) {
	return app.Dashboard{Scans: 2, Score: 90, Policy: "compliant"}, nil
}
func (fake) ListScans(context.Context) ([]sqlite.ScanListItem, error) { return nil, nil }
func (fake) Findings(context.Context, string) ([]model.Finding, error) {
	return []model.Finding{{EngineName: "inventory", SeverityQuality: model.QualityUnknown, Title: "exemple"}}, nil
}
func (fake) Vulnerabilities(context.Context, string) ([]model.Vulnerability, error) {
	return nil, nil
}
func (fake) Engines(context.Context) ([]model.EngineInfo, error) {
	return []model.EngineInfo{{Name: "inventory", Availability: model.AvailabilityAvailable, Version: "0.2.0"}}, nil
}

func TestTokenAndLoopback(t *testing.T) {
	h := Handler(fake{}, "jeton-local")
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.RemoteAddr = "127.0.0.1:1234"
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("code %d", rec.Code)
	}

	req = httptest.NewRequest(http.MethodGet, "/?token=jeton-local", nil)
	req.RemoteAddr = "10.1.1.1:1234"
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("remote code %d", rec.Code)
	}

	req = httptest.NewRequest(http.MethodGet, "/?token=jeton-local", nil)
	req.RemoteAddr = "127.0.0.1:1234"
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("ok code %d", rec.Code)
	}
	body, _ := io.ReadAll(rec.Body)
	if !strings.Contains(string(body), "Score 90") || strings.Contains(string(body), "jeton-local") {
		t.Fatalf("body %s", body)
	}

	req = httptest.NewRequest(http.MethodGet, "/findings?scan=ab_c", nil)
	req.RemoteAddr = "127.0.0.1:9"
	req.AddCookie(rec.Result().Cookies()[0])
	bad := httptest.NewRecorder()
	h.ServeHTTP(bad, req)
	if bad.Code != http.StatusBadRequest {
		t.Fatalf("findings %d", bad.Code)
	}
}
