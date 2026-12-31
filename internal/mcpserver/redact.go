package mcpserver

import (
	"net/url"
	"regexp"
	"strings"
)

var (
	ansiCSIRegex    = regexp.MustCompile(`\x1b\[[0-?]*[ -/]*[@-~]`)
	ansiOSCRegex    = regexp.MustCompile(`\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)`)
	ansiEscRegex    = regexp.MustCompile(`\x1b[@-Z\\-_]`)
	pemBlockRegex   = regexp.MustCompile(`(?s)-----BEGIN [A-Z0-9 ]+-----.*?-----END [A-Z0-9 ]+-----`)
	pemOpenRegex    = regexp.MustCompile(`(?s)-----BEGIN [A-Z0-9 ]+-----.*$`)
	authHeaderRegex = regexp.MustCompile(`(?i)(authorization["']?\s*[:=]\s*["']?)(?:bearer\s+|basic\s+)?[^\s"',;}\]]+`)
	apiKeyHdrRegex  = regexp.MustCompile(`(?i)(x-api-key["']?\s*[:=]\s*["']?)[^\s"',;}\]]+`)
	bearerRegex     = regexp.MustCompile(`(?i)\b(bearer\s+)[^\s"',;}\]]+`)
	basicRegex      = regexp.MustCompile(`(?i)\b(basic\s+)[A-Za-z0-9+/=]{8,}`)
)

func scrub(s string, secrets []string) string {
	if s == "" {
		return ""
	}
	out := ansiOSCRegex.ReplaceAllString(s, "")
	out = ansiCSIRegex.ReplaceAllString(out, "")
	out = ansiEscRegex.ReplaceAllString(out, "")
	out = pemBlockRegex.ReplaceAllString(out, "[redacted-pem]")
	out = pemOpenRegex.ReplaceAllString(out, "[redacted-pem]")
	for _, secret := range secrets {
		if secret == "" {
			continue
		}
		out = strings.ReplaceAll(out, secret, "[redacted]")
		if esc := url.QueryEscape(secret); esc != secret {
			out = strings.ReplaceAll(out, esc, "[redacted]")
		}
	}
	out = authHeaderRegex.ReplaceAllString(out, "${1}[redacted]")
	out = apiKeyHdrRegex.ReplaceAllString(out, "${1}[redacted]")
	out = bearerRegex.ReplaceAllString(out, "${1}[redacted]")
	out = basicRegex.ReplaceAllString(out, "${1}[redacted]")
	out = stripControlChars(out)
	return strings.ToValidUTF8(out, "\uFFFD")
}

func stripControlChars(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c == '\n' || c == '\r' || c == '\t' {
			b.WriteByte(' ')
			continue
		}
		if c < 0x20 || c == 0x7f {
			continue
		}
		b.WriteByte(c)
	}
	return b.String()
}
