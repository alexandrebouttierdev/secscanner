package redact

import (
	"strings"
	"testing"
)

func TestTextRedactsAWSExampleKey(t *testing.T) {
	in := "key=AKIAIOSFODNN7EXAMPLE in file"
	out := Text(in)
	if strings.Contains(out, "AKIAIOSFODNN7EXAMPLE") {
		t.Fatal(out)
	}
}

func TestJSONRedactsSecretFieldsAndSnippets(t *testing.T) {
	raw := []byte(`{
		"RuleID": "aws-access-key",
		"Secret": "AKIAIOSFODNN7EXAMPLE",
		"Match": "AKIAIOSFODNN7EXAMPLE",
		"File": "config/app.env",
		"extra": {"lines": "token = AKIAIOSFODNN7EXAMPLE", "message": "found"}
	}`)
	out, err := JSON(raw)
	if err != nil {
		t.Fatal(err)
	}
	s := string(out)
	if strings.Contains(s, "AKIAIOSFODNN7EXAMPLE") {
		t.Fatal(s)
	}
	if !strings.Contains(s, "aws-access-key") {
		t.Fatal("rule id should survive")
	}
	if !strings.Contains(s, "config/app.env") {
		t.Fatal("relative path should survive")
	}
}
