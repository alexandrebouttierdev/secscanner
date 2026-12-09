package discovery

import (
	"os"
	"path/filepath"
	"strings"

	"github.com/alexandrebouttierdev/secscanner/internal/model"
)

// ReadGit reads HEAD and, when it is a plain ref, the commit file.
// Packed refs are left unresolved. No git binary is executed, so repository
// hooks cannot run.
func ReadGit(root string) model.GitMeta {
	headPath := filepath.Join(root, ".git", "HEAD")
	raw, err := os.ReadFile(headPath)
	if err != nil {
		return model.GitMeta{}
	}
	head := strings.TrimSpace(string(raw))
	const prefix = "ref: "
	if strings.HasPrefix(head, prefix) {
		ref := strings.TrimPrefix(head, prefix)
		ref = strings.TrimSpace(ref)
		branch := ref
		if strings.HasPrefix(ref, "refs/heads/") {
			branch = strings.TrimPrefix(ref, "refs/heads/")
		}
		commit := ""
		refFile := filepath.Join(root, ".git", filepath.FromSlash(ref))
		if b, err := os.ReadFile(refFile); err == nil {
			commit = strings.TrimSpace(string(b))
		}
		return model.GitMeta{Branch: branch, Commit: commit}
	}
	if len(head) >= 7 && isHex(head) {
		return model.GitMeta{Commit: head}
	}
	return model.GitMeta{}
}

func isHex(s string) bool {
	for _, r := range s {
		switch {
		case r >= '0' && r <= '9', r >= 'a' && r <= 'f', r >= 'A' && r <= 'F':
		default:
			return false
		}
	}
	return true
}
