package checkov

import (
	"testing"

	"github.com/alexandrebouttierdev/secscanner/internal/model"
)

func TestParseListAndNullSeverity(t *testing.T) {
	raw := []byte(`[
		{
			"check_type": "terraform",
			"results": {
				"failed_checks": [
					{
						"check_id": "CKV_AWS_20",
						"check_name": "S3 bucket ACL",
						"file_path": "/main.tf",
						"file_line_range": [1, 5],
						"resource": "aws_s3_bucket.example",
						"guideline": "https://example.test/ckv",
						"severity": "HIGH",
						"code_block": [[1, "resource \"aws_s3_bucket\" \"example\" {}"]]
					},
					{
						"check_id": "CKV_AWS_21",
						"check_name": "Versioning",
						"file_path": "/main.tf",
						"file_line_range": [8, 8],
						"resource": "aws_s3_bucket.example",
						"severity": null
					}
				]
			}
		}
	]`)
	got, err := Adapter{}.Parse("/work/infra", raw, 20)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 {
		t.Fatalf("got %d", len(got))
	}
	if got[0].Severity != model.SeverityHigh || got[0].FilePath != "main.tf" {
		t.Fatalf("%+v", got[0])
	}
	if got[1].SeverityQuality != model.QualityUnknown {
		t.Fatal("null severity must stay unknown")
	}
	if !got[0].Matchable || got[0].Fingerprint == "" {
		t.Fatal("expected fingerprint")
	}
}
