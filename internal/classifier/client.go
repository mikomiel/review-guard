package classifier

import (
	"bytes"
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json/v2"
	"errors"
	"io"
	"math"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/mikomiel/review-guard/internal/config"
	"github.com/mikomiel/review-guard/internal/contract"
)

const (
	maxBodyBytes, maxKeyBytes int64 = 64 << 10, 64 << 10
	defHealthPath                   = "/health"
	defClassifyPath                 = "/v1/systemone"
	defMaxQueued                    = 3
	defHealthTimeout                = 2 * time.Second
	defCooldown                     = 60 * time.Second
	defReqTimeout                   = 10 * time.Second
	defThreshold                    = 0.5
	tierQ, sevQ                     = "needs_deep_audit", "is_blocking_severity"
	tierInstr                       = "Estimate probability that this pull request requires deep audit review."
	sevInstr                        = "Estimate probability that this review finding has blocking severity."
)

// StepTelemetry records strictly content-free classification telemetry.
type StepTelemetry struct {
	Backend         string   `json:"backend"`
	Model           string   `json:"model,omitzero"`
	Task            string   `json:"task"`
	Mode            string   `json:"mode"`
	Decision        string   `json:"decision"`
	Noul            *float64 `json:"noul,omitzero"`
	LatencyMS       int64    `json:"latency_ms"`
	FallbackUsed    bool     `json:"fallback_used"`
	modelFromConfig bool
}

// LogAttrs returns structured slog attributes without prose or secrets.
func (t StepTelemetry) LogAttrs() []any {
	a := []any{"backend", t.Backend, "task", t.Task, "mode", t.Mode, "decision", t.Decision, "latency_ms", t.LatencyMS, "fallback_used", t.FallbackUsed}
	if t.modelFromConfig && t.Model != "" {
		a = append(a, "model", t.Model)
	}
	if t.Noul != nil {
		a = append(a, "noul", *t.Noul)
	}
	return a
}

// TierResult holds the outcome of ClassifyTier.
type TierResult struct {
	Escalate       bool
	Advise, Reason string
	Telemetry      StepTelemetry
}

// SeverityResult holds the outcome of ClassifySeverity.
type SeverityResult struct {
	AdvisedSeverity, Reason string
	Telemetry               StepTelemetry
}

// Option configures a Client instance.
type Option func(*Client)

// WithHTTPClient clones hc, disables redirects, and zeroes Timeout so context deadlines apply.
func WithHTTPClient(hc *http.Client) Option {
	return func(c *Client) {
		if hc != nil {
			cl := *hc
			cl.Timeout, cl.CheckRedirect = 0, func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
			c.httpClient = &cl
		}
	}
}

// WithNow overrides the clock used for cooldown tracking and latency timing.
func WithNow(now func() time.Time) Option {
	return func(c *Client) {
		if now != nil {
			c.now = now
		}
	}
}

type backend struct {
	name, baseURL, model, apiKey, apiKeyEnv, apiKeyFile, apiKeyDigest, healthPath, classifyPath string
	healthCheck                                                                                 bool
	maxQueued                                                                                   int
	healthTimeout, cooldown, timeout                                                            time.Duration
}

// Client invokes optional primary and failover external classifier endpoints.
type Client struct {
	cfg               config.ClassifierConfig
	primary, failover *backend
	httpClient        *http.Client
	now               func() time.Time
	secrets           []string
	mu                sync.Mutex
	cooldownUntil     map[string]time.Time
}

// NewClient constructs a Client; dormant off/off configs skip loading API keys.
func NewClient(cfg config.ClassifierConfig, opts ...Option) (*Client, error) {
	c := &Client{
		cfg:           cfg,
		httpClient:    &http.Client{Timeout: 0, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }},
		now:           time.Now,
		cooldownUntil: make(map[string]time.Time),
	}
	for _, opt := range opts {
		if opt != nil {
			opt(c)
		}
	}
	if cfg.EffectiveTierMode() == "off" && cfg.EffectiveSeverityMode() == "off" {
		return c, nil
	}
	initBackend := func(bc config.ClassifierBackendConfig, defName string) (*backend, error) {
		key, err := loadBackendKey(bc)
		if err != nil {
			return nil, err
		}
		if key != "" {
			c.secrets = append(c.secrets, key)
		}
		var keyDigest string
		if key != "" {
			sum := sha256.Sum256([]byte("review-guard-classifier-key-v1:" + key))
			keyDigest = hex.EncodeToString(sum[:])
		}
		b := &backend{
			name: cmp.Or(bc.Name, defName), baseURL: bc.URL, model: bc.Model, apiKey: key,
			apiKeyEnv: bc.APIKeyEnv, apiKeyFile: bc.APIKeyFile, apiKeyDigest: keyDigest,
			healthCheck: bc.HealthCheck != nil && *bc.HealthCheck,
			healthPath:  cmp.Or(bc.HealthPath, defHealthPath), classifyPath: cmp.Or(bc.ClassifyPath, defClassifyPath),
			maxQueued: defMaxQueued, healthTimeout: defHealthTimeout, cooldown: defCooldown, timeout: defReqTimeout,
		}
		if bc.MaxQueued != nil && *bc.MaxQueued > 0 {
			b.maxQueued = *bc.MaxQueued
		}
		if bc.HealthTimeoutSec != nil && *bc.HealthTimeoutSec > 0 {
			b.healthTimeout = time.Duration(*bc.HealthTimeoutSec) * time.Second
		}
		if bc.CooldownSeconds != nil && *bc.CooldownSeconds >= 0 {
			b.cooldown = time.Duration(*bc.CooldownSeconds) * time.Second
		}
		if bc.TimeoutSeconds != nil && *bc.TimeoutSeconds > 0 {
			b.timeout = time.Duration(*bc.TimeoutSeconds) * time.Second
		}
		return b, nil
	}
	var err error
	if ep := cfg.EffectivePrimary(); ep.URL != "" {
		if c.primary, err = initBackend(ep, "primary"); err != nil {
			return nil, err
		}
	}
	if cfg.HasFailover() {
		if c.failover, err = initBackend(cfg.Failover, "failover"); err != nil {
			return nil, err
		}
	}
	slices.SortFunc(c.secrets, func(a, b string) int {
		if d := cmp.Compare(len(b), len(a)); d != 0 {
			return d
		}
		return cmp.Compare(a, b)
	})
	c.secrets = slices.Compact(c.secrets)
	return c, nil
}

func loadBackendKey(cfg config.ClassifierBackendConfig) (string, error) {
	if cfg.APIKeyEnv != "" && cfg.APIKeyFile != "" {
		return "", contract.NewRefusal(contract.RefusalConfigInvalid, "classifier backend allows only one of api_key_env or api_key_file")
	}
	if cfg.APIKeyEnv != "" {
		if v := strings.Trim(os.Getenv(cfg.APIKeyEnv), "\r\n"); v != "" {
			return v, nil
		}
		return "", contract.NewRefusal(contract.RefusalAppKeyInvalid, "classifier API key environment variable is empty")
	}
	if cfg.APIKeyFile == "" {
		return "", nil
	}
	if err := config.ValidatePrivateFile(cfg.APIKeyFile); err != nil {
		return "", err
	}
	root, err := os.OpenRoot(filepath.Dir(cfg.APIKeyFile))
	if err != nil {
		return "", contract.WrapRefusal(contract.RefusalAppConfigUnsafe, "open classifier key directory", err)
	}
	defer func() { _ = root.Close() }()
	f, err := root.Open(filepath.Base(cfg.APIKeyFile))
	if err != nil {
		return "", contract.WrapRefusal(contract.RefusalAppConfigUnsafe, "open classifier key file", err)
	}
	defer func() { _ = f.Close() }()
	if info, err := f.Stat(); err != nil || !info.Mode().IsRegular() {
		return "", contract.NewRefusal(contract.RefusalAppConfigUnsafe, "classifier key file must be a regular file")
	}
	data, err := io.ReadAll(io.LimitReader(f, maxKeyBytes+1))
	if err != nil || int64(len(data)) > maxKeyBytes {
		return "", contract.NewRefusal(contract.RefusalAppKeyInvalid, "classifier key file unreadable or exceeds 64 KiB")
	}
	if v := strings.Trim(string(data), "\r\n"); v != "" {
		return v, nil
	}
	return "", contract.NewRefusal(contract.RefusalAppKeyInvalid, "classifier key file is empty")
}

// TierReceiptFingerprint digests the effective escalate_only tier classifier
// settings without raw secrets (key material is domain-separated SHA-256
// digested alongside its credential reference). It returns "" when tier
// escalation is inactive.
func (c *Client) TierReceiptFingerprint() string {
	if c == nil || c.cfg.EffectiveTierMode() != "escalate_only" {
		return ""
	}
	type backendFP struct {
		Name          string `json:"name"`
		URL           string `json:"url"`
		Model         string `json:"model"`
		APIKeyEnv     string `json:"api_key_env"`
		APIKeyFile    string `json:"api_key_file"`
		APIKeyDigest  string `json:"api_key_digest"`
		ClassifyPath  string `json:"classify_path"`
		HealthCheck   bool   `json:"health_check"`
		HealthPath    string `json:"health_path"`
		MaxQueued     int    `json:"max_queued"`
		HealthTimeout string `json:"health_timeout"`
		Cooldown      string `json:"cooldown"`
		Timeout       string `json:"timeout"`
	}
	fpOf := func(b *backend) *backendFP {
		if b == nil {
			return nil
		}
		return &backendFP{
			Name: b.name, URL: b.baseURL, Model: b.model,
			APIKeyEnv: b.apiKeyEnv, APIKeyFile: b.apiKeyFile, APIKeyDigest: b.apiKeyDigest,
			ClassifyPath: b.classifyPath, HealthCheck: b.healthCheck,
			HealthPath: b.healthPath, MaxQueued: b.maxQueued,
			HealthTimeout: b.healthTimeout.String(), Cooldown: b.cooldown.String(), Timeout: b.timeout.String(),
		}
	}
	mc := posOr(c.cfg.Tier.MaxStateChars, posOr(c.cfg.MaxStateChars, DefaultTierMaxChars))
	th := floatOr(c.cfg.Tier.Threshold, floatOr(c.cfg.Threshold, defThreshold))
	data, err := contract.MarshalDeterministicJSON(struct {
		Mode          string     `json:"mode"`
		Threshold     string     `json:"threshold"`
		MaxStateChars int        `json:"max_state_chars"`
		Primary       *backendFP `json:"primary"`
		Failover      *backendFP `json:"failover,omitzero"`
	}{
		Mode:          "escalate_only",
		Threshold:     strconv.FormatFloat(th, 'g', -1, 64),
		MaxStateChars: mc,
		Primary:       fpOf(c.primary),
		Failover:      fpOf(c.failover),
	})
	if err != nil {
		return ""
	}
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

// ClassifyTier evaluates whether a PR warrants deep audit review; failures fail open.
func (c *Client) ClassifyTier(ctx context.Context, in TierInput, currentTier string) TierResult {
	mode := c.cfg.EffectiveTierMode()
	if mode == "escalate_only" && currentTier == "tier_protected" {
		return TierResult{Reason: "already_protected", Telemetry: StepTelemetry{Task: "tier", Mode: mode, Decision: "already_protected"}}
	}
	mc, th := posOr(c.cfg.Tier.MaxStateChars, posOr(c.cfg.MaxStateChars, DefaultTierMaxChars)), floatOr(c.cfg.Tier.Threshold, floatOr(c.cfg.Threshold, defThreshold))
	tel, above, ok, reason := c.classifyTask(ctx, "tier", mode, BuildTierState(in, mc), tierQ, tierInstr, th)
	if !ok {
		return TierResult{Reason: reason, Telemetry: tel}
	}
	res := TierResult{Telemetry: tel}
	switch mode {
	case "shadow":
		res.Telemetry.Decision = condStr(above, "shadow_would_escalate", "shadow_below_threshold")
	case "advise":
		res.Telemetry.Decision, res.Advise = condStr(above, "advise_escalate", "advise_below_threshold"), condStr(above, "escalate", "")
	case "escalate_only":
		res.Telemetry.Decision, res.Escalate = condStr(above, "escalate", "below_threshold"), above
	default:
		res.Telemetry.Decision = "off"
	}
	res.Reason = res.Telemetry.Decision
	return res
}

// ClassifySeverity returns an advisory signal in shadow/advise mode; never mutates verdicts.
func (c *Client) ClassifySeverity(ctx context.Context, in SeverityInput) SeverityResult {
	mode := c.cfg.EffectiveSeverityMode()
	tel, above, ok, reason := c.classifyTask(ctx, "severity", mode, BuildSeverityState(in, posOr(c.cfg.Severity.MaxStateChars, DefaultSeverityMaxChars)), sevQ, sevInstr, floatOr(c.cfg.Severity.Threshold, defThreshold))
	if !ok {
		return SeverityResult{Reason: reason, Telemetry: tel}
	}
	res := SeverityResult{Telemetry: tel}
	if mode == "advise" {
		cur := strings.TrimSpace(in.Severity)
		if above && (strings.EqualFold(cur, "BLOCKER") || strings.EqualFold(cur, "IMPORTANT")) {
			res.Telemetry.Decision = "advise_already_blocking"
		} else {
			res.Telemetry.Decision, res.AdvisedSeverity = condStr(above, "advise_blocking", "advise_below_threshold"), condStr(above, "IMPORTANT", "")
		}
	} else {
		res.Telemetry.Decision = condStr(above, "shadow_would_block", "shadow_below_threshold")
	}
	res.Reason = res.Telemetry.Decision
	return res
}

func (c *Client) classifyTask(ctx context.Context, task, mode, state, qName, instr string, thresh float64) (StepTelemetry, bool, bool, string) {
	if ctx == nil {
		ctx = context.Background()
	}
	tel := StepTelemetry{Task: task, Mode: mode, Decision: "off"}
	if mode == "off" {
		return tel, false, false, "off"
	}
	if ctx.Err() != nil {
		tel.Decision = "fail_open"
		return tel, false, false, "cancelled"
	}
	var cands []*backend
	for _, b := range []*backend{c.primary, c.failover} {
		if b != nil {
			cands = append(cands, b)
		}
	}
	if len(cands) == 0 {
		tel.Decision = "fail_open"
		return tel, false, false, "no_backend"
	}
	start, last, attemptedFailover := c.now(), "unavailable", false
	var lastAttempted *backend
	finishFailOpen := func(reason string) (StepTelemetry, bool, bool, string) {
		if lastAttempted != nil {
			tel.Backend, tel.Model, tel.modelFromConfig = lastAttempted.name, c.scrub(lastAttempted.model), lastAttempted.model != ""
		}
		tel.Decision, tel.LatencyMS, tel.FallbackUsed = "fail_open", c.now().Sub(start).Milliseconds(), attemptedFailover
		return tel, false, false, c.scrub(reason)
	}
	for i, b := range cands {
		if ctx.Err() != nil {
			return finishFailOpen("cancelled")
		}
		if c.cooldownOp(b, false) {
			last = "cooldown"
			continue
		}
		lastAttempted = b
		if i > 0 {
			attemptedFailover = true
		}
		if b.healthCheck {
			ok, r := c.checkHealth(ctx, b)
			if ctx.Err() != nil {
				return finishFailOpen("cancelled")
			}
			if !ok {
				last = r
				continue
			}
		}
		noul, model, ok, r := c.callClassify(ctx, b, state, qName, instr)
		if ctx.Err() != nil {
			return finishFailOpen("cancelled")
		}
		if ok {
			tel.Backend, tel.Model, tel.modelFromConfig, tel.Noul, tel.LatencyMS, tel.FallbackUsed = b.name, c.scrub(model), b.model != "", &noul, c.now().Sub(start).Milliseconds(), attemptedFailover
			return tel, noul >= thresh, true, ""
		}
		last = r
	}
	return finishFailOpen(last)
}

func (c *Client) checkHealth(ctx context.Context, b *backend) (bool, string) {
	raw, reason := c.doBounded(ctx, b, http.MethodGet, b.healthPath, min(b.healthTimeout, b.timeout), nil, "health_")
	if reason != "" {
		return false, reason
	}
	var p struct {
		Status string `json:"status"`
		Queued any    `json:"queued"`
	}
	if err := json.Unmarshal(raw, &p); err != nil || !strings.EqualFold(p.Status, "ok") {
		return false, "health_not_ok"
	}
	if p.Queued != nil {
		q, ok := p.Queued.(float64)
		if !ok || math.IsNaN(q) || math.IsInf(q, 0) || q < 0 {
			return false, "health_invalid_queued"
		}
		if q >= float64(b.maxQueued) {
			return false, "health_busy"
		}
	}
	return true, ""
}

func (c *Client) callClassify(ctx context.Context, b *backend, state, qName, instr string) (float64, string, bool, string) {
	body := map[string]any{"state": state, "questions": map[string]any{qName: map[string]string{"type": "noul", "instructions": instr}}}
	if b.model != "" {
		body["model"] = b.model
	}
	raw, reason := c.doBounded(ctx, b, http.MethodPost, b.classifyPath, b.timeout, body, "")
	if reason != "" {
		return 0, "", false, reason
	}
	var p struct {
		Model   string `json:"model"`
		Answers map[string]struct {
			Noul any `json:"noul"`
		} `json:"answers"`
	}
	if err := json.Unmarshal(raw, &p); err != nil {
		return 0, "", false, "invalid_json"
	}
	if b.model != "" && p.Model != b.model {
		return 0, "", false, "model_mismatch"
	}
	ans, ok := p.Answers[qName]
	noul, numOK := ans.Noul.(float64)
	if !ok || !numOK || math.IsNaN(noul) || math.IsInf(noul, 0) || noul < 0 || noul > 1 {
		return 0, "", false, "invalid_noul"
	}
	return noul, cmp.Or(b.model, sanitizeModel(c.scrub(p.Model))), true, ""
}

func sanitizeModel(s string) string {
	var b strings.Builder
	for _, r := range s {
		if r == '\n' || r == '\r' || r == '\t' {
			b.WriteByte(' ')
		} else if r >= 0x20 && r != 0x7f {
			b.WriteRune(r)
		}
	}
	out := strings.Join(strings.Fields(b.String()), " ")
	if len(out) > 128 {
		n := 0
		for _, r := range out {
			rl := utf8.RuneLen(r)
			if n+rl > 128 {
				break
			}
			n += rl
		}
		out = strings.TrimSpace(out[:n])
	}
	return out
}

func (c *Client) doBounded(ctx context.Context, b *backend, method, path string, timeout time.Duration, reqBody any, pfx string) ([]byte, string) {
	rCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	var body io.Reader
	if reqBody != nil {
		enc, err := json.Marshal(reqBody, json.Deterministic(true))
		if err != nil {
			return nil, pfx + "encode_error"
		}
		body = bytes.NewReader(enc)
	}
	targetURL, err := joinBackendURL(b.baseURL, path)
	if err != nil {
		return nil, pfx + "request_error"
	}
	req, err := http.NewRequestWithContext(rCtx, method, targetURL, body)
	if err != nil {
		return nil, pfx + "request_error"
	}
	if reqBody != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if b.apiKey != "" {
		req.Header.Set("Authorization", "Bearer "+b.apiKey)
	}
	resp, err := c.httpClient.Do(req)
	if err != nil {
		if ctx.Err() != nil {
			return nil, pfx + "cancelled"
		}
		c.cooldownOp(b, true)
		return nil, pfx + "transport_error"
	}
	if resp.StatusCode >= 300 && resp.StatusCode < 400 {
		_ = resp.Body.Close()
		return nil, pfx + "redirect_refused"
	}
	if resp.StatusCode >= 500 {
		_ = resp.Body.Close()
		if ctx.Err() != nil {
			return nil, pfx + "cancelled"
		}
		c.cooldownOp(b, true)
		return nil, pfx + "http_5xx"
	}
	if resp.StatusCode != http.StatusOK {
		_ = resp.Body.Close()
		return nil, pfx + "http_error"
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxBodyBytes+1))
	_ = resp.Body.Close()
	if err != nil {
		if ctx.Err() != nil {
			return nil, pfx + "cancelled"
		}
		c.cooldownOp(b, true)
		return nil, pfx + "transport_error"
	}
	if int64(len(data)) > maxBodyBytes {
		return nil, pfx + "response_too_large"
	}
	return data, ""
}

func joinBackendURL(baseURL, endpointPath string) (string, error) {
	u, err := url.Parse(baseURL)
	if err != nil {
		return "", err
	}
	ep, err := url.Parse(endpointPath)
	if err != nil {
		return "", err
	}
	if ep.Scheme != "" || ep.Host != "" || ep.RawQuery != "" || ep.Fragment != "" {
		return "", errors.New("endpoint path must be a relative path")
	}
	joinedRaw := strings.TrimRight(u.EscapedPath(), "/") + ep.EscapedPath()
	joinedPath, err := url.PathUnescape(joinedRaw)
	if err != nil {
		return "", err
	}
	u.Path = joinedPath
	u.RawPath = joinedRaw
	return u.String(), nil
}

func (b *backend) cooldownKey() string {
	if u, err := joinBackendURL(b.baseURL, b.classifyPath); err == nil {
		return u + "\x00" + b.model
	}
	return b.baseURL + "\x00" + b.classifyPath + "\x00" + b.model
}

func (c *Client) cooldownOp(b *backend, set bool) bool {
	if b.cooldown <= 0 {
		return false
	}
	key := b.cooldownKey()
	c.mu.Lock()
	defer c.mu.Unlock()
	if set {
		c.cooldownUntil[key] = c.now().Add(b.cooldown)
		return true
	}
	return c.now().Before(c.cooldownUntil[key])
}

func (c *Client) scrub(s string) string {
	for _, secret := range c.secrets {
		s = strings.ReplaceAll(s, secret, "[REDACTED]")
	}
	return s
}

func condStr(c bool, t, f string) string {
	if c {
		return t
	}
	return f
}
func posOr(p *int, def int) int {
	if p != nil && *p > 0 {
		return *p
	}
	return def
}
func floatOr(p *float64, def float64) float64 {
	if p != nil {
		return *p
	}
	return def
}
