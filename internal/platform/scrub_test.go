package platform

import "testing"

func TestScrubEnvDropsCredentialsAndKeepsPath(t *testing.T) {
	got := ScrubEnv([]string{
		"PATH=/usr/bin",
		"HOME=/home/dev",
		"GITHUB_TOKEN=ghp_example",
		"AWS_SECRET_ACCESS_KEY=secret",
		"LANG=fr_FR.UTF-8",
		"NOT_A_PAIR",
	})
	joined := map[string]bool{}
	for _, e := range got {
		joined[e] = true
	}
	if !joined["PATH=/usr/bin"] || !joined["HOME=/home/dev"] || !joined["LANG=fr_FR.UTF-8"] {
		t.Fatalf("%v", got)
	}
	if joined["GITHUB_TOKEN=ghp_example"] || joined["AWS_SECRET_ACCESS_KEY=secret"] {
		t.Fatalf("credential leaked: %v", got)
	}
}
