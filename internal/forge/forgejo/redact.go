package forgejo

import (
	"bytes"
	"encoding/json/jsontext"
	"regexp"
	"slices"
	"strings"
	"sync"
	"unicode/utf16"
)

const (
	redactedPlaceholder  = "[REDACTED]"
	maxErrorSnippetBytes = 512
	minPEMLineSecretLen  = 24
	maxEphemeralSecrets  = 64
)

var (
	ansiCSIRegex   = regexp.MustCompile(`\x1b\[[0-?]*[ -/]*[@-~]`)
	ansiOSCRegex   = regexp.MustCompile(`\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)`)
	ansiOtherRegex = regexp.MustCompile(`\x1b[@-Z\\-_]`)
	pemBlockRegex  = regexp.MustCompile(`(?s)-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?-----END [A-Z0-9 ]*PRIVATE KEY-----`)
	pemOpenRegex   = regexp.MustCompile(`(?s)-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*`)
	jwtRegex       = regexp.MustCompile(`eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}`)
	ghTokenRegex   = regexp.MustCompile(`\b(?:ghs|ghp|gho|ghu|ghr)_[A-Za-z0-9_]{8,}\b|\bgithub_pat_[A-Za-z0-9_]{8,}\b`)
	authTokenRegex = regexp.MustCompile(`(?i)\b(?:token|bearer)\s+[A-Za-z0-9._~+/=-]{8,}`)
)

// redactor strips registered secrets, common credential patterns, ANSI escape
// sequences, and control characters from error strings. Permanent secrets
// (such as the configured API token) are retained for the client's lifetime;
// ephemeral secrets are bounded FIFO.
type redactor struct {
	mu             sync.RWMutex
	permanent      map[string]struct{}
	ephemeral      map[string]struct{}
	ephemeralQueue []string
	secrets        []string
}

func newRedactor() *redactor {
	return &redactor{
		permanent: make(map[string]struct{}),
		ephemeral: make(map[string]struct{}),
	}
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
	changed := false
	for _, c := range candidates {
		if c == "" {
			continue
		}
		if _, exists := r.permanent[c]; exists {
			continue
		}
		r.permanent[c] = struct{}{}
		if _, inEph := r.ephemeral[c]; inEph {
			delete(r.ephemeral, c)
			r.removeFromQueueLocked(c)
		}
		changed = true
	}
	if changed {
		r.rebuildSecretsLocked()
	}
}

func (r *redactor) addEphemeral(secret string) {
	if secret == "" {
		return
	}
	candidates := []string{secret, strings.TrimSpace(secret)}

	r.mu.Lock()
	defer r.mu.Unlock()
	changed := false
	for _, c := range candidates {
		if c == "" {
			continue
		}
		if _, isPerm := r.permanent[c]; isPerm {
			continue
		}
		if _, isEph := r.ephemeral[c]; isEph {
			continue
		}
		r.ephemeral[c] = struct{}{}
		r.ephemeralQueue = append(r.ephemeralQueue, c)
		for len(r.ephemeralQueue) > maxEphemeralSecrets {
			oldest := r.ephemeralQueue[0]
			copy(r.ephemeralQueue, r.ephemeralQueue[1:])
			r.ephemeralQueue[len(r.ephemeralQueue)-1] = ""
			r.ephemeralQueue = r.ephemeralQueue[:len(r.ephemeralQueue)-1]
			delete(r.ephemeral, oldest)
		}
		changed = true
	}
	if changed {
		r.rebuildSecretsLocked()
	}
}

func (r *redactor) removeFromQueueLocked(target string) {
	dst := 0
	for _, item := range r.ephemeralQueue {
		if item == target {
			continue
		}
		r.ephemeralQueue[dst] = item
		dst++
	}
	for i := dst; i < len(r.ephemeralQueue); i++ {
		r.ephemeralQueue[i] = ""
	}
	r.ephemeralQueue = r.ephemeralQueue[:dst]
}

func (r *redactor) rebuildSecretsLocked() {
	combined := make([]string, 0, len(r.permanent)+len(r.ephemeral))
	for s := range r.permanent {
		combined = append(combined, s)
	}
	for s := range r.ephemeral {
		combined = append(combined, s)
	}
	slices.SortFunc(combined, func(a, b string) int {
		if len(a) != len(b) {
			return len(b) - len(a)
		}
		return strings.Compare(a, b)
	})
	r.secrets = combined
}

func (r *redactor) sanitize(s string) string {
	if s == "" {
		return ""
	}
	out := stripANSIAndControls(s)

	r.mu.RLock()
	secrets := r.secrets
	r.mu.RUnlock()

	for _, sec := range secrets {
		out = replaceAllFold(out, sec, redactedPlaceholder)
	}
	out = pemBlockRegex.ReplaceAllString(out, redactedPlaceholder)
	out = pemOpenRegex.ReplaceAllString(out, redactedPlaceholder)
	out = jwtRegex.ReplaceAllString(out, redactedPlaceholder)
	out = ghTokenRegex.ReplaceAllString(out, redactedPlaceholder)
	out = authTokenRegex.ReplaceAllString(out, redactedPlaceholder)

	if r.containsRegisteredSecretInBytes([]byte(out)) {
		return redactedPlaceholder
	}
	if len(out) > maxErrorSnippetBytes {
		out = out[:maxErrorSnippetBytes] + "..."
	}
	return strings.TrimSpace(out)
}

func stripANSIAndControls(s string) string {
	if s == "" {
		return ""
	}
	out := ansiOSCRegex.ReplaceAllString(s, "")
	out = ansiCSIRegex.ReplaceAllString(out, "")
	out = ansiOtherRegex.ReplaceAllString(out, "")
	return stripControlChars(out)
}

func parseHex4(s string) (rune, bool) {
	if len(s) < 4 {
		return 0, false
	}
	var v uint32
	for i := range 4 {
		c := s[i]
		var d uint32
		switch {
		case c >= '0' && c <= '9':
			d = uint32(c - '0')
		case c >= 'a' && c <= 'f':
			d = uint32(c-'a') + 10
		case c >= 'A' && c <= 'F':
			d = uint32(c-'A') + 10
		default:
			return 0, false
		}
		v = (v << 4) | d
	}
	return rune(v), true
}

func unescapeJSONLike(s string) string {
	if !strings.ContainsRune(s, '\\') {
		return s
	}
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); {
		if s[i] != '\\' || i+1 >= len(s) {
			b.WriteByte(s[i])
			i++
			continue
		}
		switch s[i+1] {
		case '"':
			b.WriteByte('"')
			i += 2
		case '\\':
			b.WriteByte('\\')
			i += 2
		case '/':
			b.WriteByte('/')
			i += 2
		case 'b':
			b.WriteByte('\b')
			i += 2
		case 'f':
			b.WriteByte('\f')
			i += 2
		case 'n':
			b.WriteByte('\n')
			i += 2
		case 'r':
			b.WriteByte('\r')
			i += 2
		case 't':
			b.WriteByte('\t')
			i += 2
		case 'u':
			if i+6 <= len(s) {
				if r1, ok := parseHex4(s[i+2 : i+6]); ok {
					if utf16.IsSurrogate(r1) && i+12 <= len(s) && s[i+6] == '\\' && s[i+7] == 'u' {
						if r2, ok2 := parseHex4(s[i+8 : i+12]); ok2 {
							b.WriteRune(utf16.DecodeRune(r1, r2))
							i += 12
							continue
						}
					}
					b.WriteRune(r1)
					i += 6
					continue
				}
			}
			b.WriteByte(s[i])
			i++
		default:
			b.WriteByte(s[i])
			i++
		}
	}
	return b.String()
}

func (r *redactor) containsRegisteredSecretInBytes(data []byte) bool {
	if len(data) == 0 {
		return false
	}
	r.mu.RLock()
	secrets := r.secrets
	r.mu.RUnlock()
	if len(secrets) == 0 {
		return false
	}

	hasSecret := func(s string) bool {
		for _, sec := range secrets {
			if containsFold(s, sec) {
				return true
			}
		}
		return false
	}

	raw := string(data)
	if hasSecret(raw) {
		return true
	}
	norm := stripANSIAndControls(raw)
	if norm != raw && hasSecret(norm) {
		return true
	}
	unesc := stripANSIAndControls(unescapeJSONLike(raw))
	if unesc != raw && unesc != norm && hasSecret(unesc) {
		return true
	}

	dec := jsontext.NewDecoder(bytes.NewReader(data))
	for {
		tok, err := dec.ReadToken()
		if err != nil {
			return false
		}
		if tok.Kind() != '"' {
			continue
		}
		val := tok.String()
		if hasSecret(val) {
			return true
		}
		if normVal := stripANSIAndControls(val); normVal != val && hasSecret(normVal) {
			return true
		}
	}
}

func (r *redactor) containsSecretFold(s string) bool {
	if r.containsRegisteredSecretInBytes([]byte(s)) {
		return true
	}
	norm := stripANSIAndControls(s)
	return pemBlockRegex.MatchString(norm) ||
		pemOpenRegex.MatchString(norm) ||
		jwtRegex.MatchString(norm) ||
		ghTokenRegex.MatchString(norm) ||
		authTokenRegex.MatchString(norm)
}

func containsFold(s, needle string) bool {
	if s == "" || needle == "" {
		return false
	}
	sr := []rune(s)
	nr := []rune(needle)
	nLen := len(nr)
	for i := 0; i <= len(sr)-nLen; i++ {
		eq := true
		for j := range nLen {
			if !strings.EqualFold(string(sr[i+j]), string(nr[j])) {
				eq = false
				break
			}
		}
		if eq {
			return true
		}
	}
	return false
}

func replaceAllFold(s, needle, repl string) string {
	if s == "" || needle == "" {
		return s
	}
	sr := []rune(s)
	nr := []rune(needle)
	nLen := len(nr)
	if len(sr) < nLen {
		return s
	}
	var b strings.Builder
	b.Grow(len(s))
	matched := false
	i := 0
	for i <= len(sr)-nLen {
		eq := true
		for j := range nLen {
			if !strings.EqualFold(string(sr[i+j]), string(nr[j])) {
				eq = false
				break
			}
		}
		if eq {
			b.WriteString(repl)
			i += nLen
			matched = true
			continue
		}
		b.WriteRune(sr[i])
		i++
	}
	if !matched {
		return s
	}
	for ; i < len(sr); i++ {
		b.WriteRune(sr[i])
	}
	return b.String()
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
