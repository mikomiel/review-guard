package github

import (
	"regexp"
	"slices"
	"strings"
	"sync"
)

const (
	redactedPlaceholder  = "[REDACTED]"
	maxErrorSnippetBytes = 512
	minLiteralSecretLen  = 8
	minPEMLineSecretLen  = 24
)

var (
	ansiCSIRegex   = regexp.MustCompile(`\x1b\[[0-?]*[ -/]*[@-~]`)
	ansiOSCRegex   = regexp.MustCompile(`\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)`)
	ansiOtherRegex = regexp.MustCompile(`\x1b[@-Z\\-_]`)
	pemBlockRegex  = regexp.MustCompile(`(?s)-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?-----END [A-Z0-9 ]*PRIVATE KEY-----`)
	pemOpenRegex   = regexp.MustCompile(`(?s)-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*`)
	jwtRegex       = regexp.MustCompile(`eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}`)
	ghTokenRegex   = regexp.MustCompile(`\b(?:ghs|ghp|gho|ghu|ghr)_[A-Za-z0-9_]{8,}\b|\bgithub_pat_[A-Za-z0-9_]{8,}\b`)
)

// redactor strips registered secrets, common credential patterns, ANSI escape
// sequences, and control characters from error strings.
type redactor struct {
	mu      sync.RWMutex
	secrets []string
	seen    map[string]struct{}
}

func newRedactor() *redactor {
	return &redactor{seen: make(map[string]struct{})}
}

func (r *redactor) add(secret string) {
	if secret == "" {
		return
	}
	candidates := []string{secret, strings.TrimSpace(secret)}
	if strings.Contains(secret, "BEGIN ") {
		for line := range strings.SplitSeq(secret, "\n") {
			trimmed := strings.TrimSpace(line)
			if len(trimmed) >= minPEMLineSecretLen && !strings.HasPrefix(trimmed, "-----") {
				candidates = append(candidates, trimmed)
			}
		}
	}

	r.mu.Lock()
	defer r.mu.Unlock()
	added := false
	for _, c := range candidates {
		if len(c) < minLiteralSecretLen {
			continue
		}
		if _, exists := r.seen[c]; exists {
			continue
		}
		r.seen[c] = struct{}{}
		r.secrets = append(r.secrets, c)
		added = true
	}
	if added {
		slices.SortFunc(r.secrets, func(a, b string) int {
			if len(a) != len(b) {
				return len(b) - len(a)
			}
			return strings.Compare(a, b)
		})
	}
}

func (r *redactor) sanitize(s string) string {
	if s == "" {
		return ""
	}
	out := ansiOSCRegex.ReplaceAllString(s, "")
	out = ansiCSIRegex.ReplaceAllString(out, "")
	out = ansiOtherRegex.ReplaceAllString(out, "")

	r.mu.RLock()
	secrets := slices.Clone(r.secrets)
	r.mu.RUnlock()

	for _, sec := range secrets {
		out = strings.ReplaceAll(out, sec, redactedPlaceholder)
	}
	out = pemBlockRegex.ReplaceAllString(out, redactedPlaceholder)
	out = pemOpenRegex.ReplaceAllString(out, redactedPlaceholder)
	out = jwtRegex.ReplaceAllString(out, redactedPlaceholder)
	out = ghTokenRegex.ReplaceAllString(out, redactedPlaceholder)
	out = stripControlChars(out)

	if len(out) > maxErrorSnippetBytes {
		out = out[:maxErrorSnippetBytes] + "..."
	}
	return strings.TrimSpace(out)
}

func stripControlChars(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for _, r := range s {
		switch {
		case r == '\n' || r == '\r' || r == '\t':
			b.WriteByte(' ')
		case r < 0x20 || (r >= 0x7f && r <= 0x9f):
			// drop control characters
		default:
			b.WriteRune(r)
		}
	}
	return b.String()
}
