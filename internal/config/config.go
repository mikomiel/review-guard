// Package config parses and validates strict TOML configuration for review-guard.
package config

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"math"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"github.com/pelletier/go-toml/v2"

	"github.com/mikomiel/review-guard/internal/contract"
)

const (
	// MaxConfigBytes bounds the size of a TOML configuration file (1 MiB).
	MaxConfigBytes = 1 << 20

	defaultGitHubAPIBaseURL  = "https://api.github.com"
	defaultGitHubRemoteBase  = "https://github.com"
	defaultDirectMaxTurns    = 20
	maxDirectTurns           = 100
	defaultMaxDiffBytes      = int64(2 << 20)
	defaultOrdinaryDiffBytes = int64(512 << 10)
	defaultBudgetSeconds     = 600
	defaultStepTimeoutSec    = 300
	defaultFallbackMarginSec = 60
	defaultTimeoutSeconds    = 300
	defaultFirstProgressSec  = 60
	defaultIdleTimeoutSec    = 120
	defaultClassifierThresh  = 0.5
	defaultClassifierChars   = 16384
	defaultClassifierTimeout = 10
)

var (
	reviewerNameRe = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,63}$`)
	envNameRe      = regexp.MustCompile(`^[A-Z][A-Z0-9_]{0,127}$`)
	identityRe     = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,99}(\[bot\])?$`)
	bareBinaryRe   = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]*$`)
)

// Config is the validated top-level configuration for review-guard.
type Config struct {
	Forge      ForgeConfig               `toml:"forge"`
	Policy     PolicyConfig              `toml:"policy"`
	Reviewers  map[string]ReviewerConfig `toml:"reviewers"`
	Routing    RoutingConfig             `toml:"routing"`
	Classifier ClassifierConfig          `toml:"classifier"`
	StopRule   StopRuleConfig            `toml:"stop_rule"`
	Triggers   TriggersConfig            `toml:"triggers"`
}

// ForgeConfig groups supported forge adapter configurations.
type ForgeConfig struct {
	GitHub  GitHubConfig  `toml:"github"`
	Forgejo ForgejoConfig `toml:"forgejo"`
}

// GitHubConfig configures GitHub App authentication and endpoints.
type GitHubConfig struct {
	Enabled        *bool    `toml:"enabled"`
	AppID          int64    `toml:"app_id"`
	InstallationID int64    `toml:"installation_id"`
	Identity       string   `toml:"identity"`
	PrivateKeyFile string   `toml:"private_key_file"`
	PrivateKeyEnv  string   `toml:"private_key_env"`
	PrivateKeyCmd  []string `toml:"private_key_cmd"`
	APIBaseURL     string   `toml:"api_base_url"`
	GitRemoteBase  string   `toml:"git_remote_base"`
}

func (g GitHubConfig) anyFieldSet() bool {
	return g.AppID != 0 ||
		g.InstallationID != 0 ||
		g.Identity != "" ||
		g.PrivateKeyFile != "" ||
		g.PrivateKeyEnv != "" ||
		g.PrivateKeyCmd != nil ||
		g.APIBaseURL != "" ||
		g.GitRemoteBase != ""
}

func (g GitHubConfig) isEnabled() bool {
	if g.Enabled != nil {
		return *g.Enabled
	}
	return g.anyFieldSet()
}

// ForgejoConfig configures Forgejo authentication and endpoint settings.
type ForgejoConfig struct {
	Enabled   *bool  `toml:"enabled"`
	BaseURL   string `toml:"base_url"`
	Identity  string `toml:"identity"`
	TokenEnv  string `toml:"token_env"`
	TokenFile string `toml:"token_file"`
}

func (f ForgejoConfig) anyFieldSet() bool {
	return f.BaseURL != "" || f.Identity != "" || f.TokenEnv != "" || f.TokenFile != ""
}

func (f ForgejoConfig) isEnabled() bool {
	if f.Enabled != nil {
		return *f.Enabled
	}
	return f.anyFieldSet()
}

// ReviewerConfig configures a single reviewer backend.
type ReviewerConfig struct {
	Kind      string   `toml:"kind"`
	APIFamily string   `toml:"api_family"`
	BaseURL   string   `toml:"base_url"`
	Model     string   `toml:"model"`
	APIKeyEnv string   `toml:"api_key_env"`
	MaxTurns  int      `toml:"max_turns"`
	Binary    string   `toml:"binary"`
	Args      []string `toml:"args"`
}

// PolicyConfig sets diff limits, timeouts, budgets, and tier/fork guardrails.
type PolicyConfig struct {
	MaxDiffBytes                *int64   `toml:"max_diff_bytes"`
	OrdinaryMaxDiffBytes        *int64   `toml:"ordinary_max_diff_bytes"`
	BudgetSeconds               *int     `toml:"budget_seconds"`
	StepTimeoutSeconds          *int     `toml:"step_timeout_seconds"`
	FallbackMarginSeconds       *int     `toml:"fallback_margin_seconds"`
	TimeoutSeconds              *int     `toml:"timeout_seconds"`
	FirstProgressTimeoutSeconds *int     `toml:"first_progress_timeout_seconds"`
	IdleTimeoutSeconds          *int     `toml:"idle_timeout_seconds"`
	DocsPaths                   []string `toml:"docs_paths"`
	ProtectedPaths              []string `toml:"protected_paths"`
	AllowForkReviews            bool     `toml:"allow_fork_reviews"`
	ForkAllowedReviewers        []string `toml:"fork_allowed_reviewers"`
	DocsForbidden               []string `toml:"docs_forbidden"`
}

// RoutingConfig maps review tiers and stages to named reviewers.
type RoutingConfig struct {
	DefaultReviewer     string `toml:"default_reviewer"`
	TierDocs            string `toml:"tier_docs"`
	TierOrdinary        string `toml:"tier_ordinary"`
	TierProtectedStage1 string `toml:"tier_protected_stage1"`
	TierProtectedStage2 string `toml:"tier_protected_stage2"`
}

// ClassifierConfig configures optional escalation classification.
type ClassifierConfig struct {
	Mode           string   `toml:"mode"`
	PrimaryURL     string   `toml:"primary_url"`
	Threshold      *float64 `toml:"threshold"`
	MaxStateChars  *int     `toml:"max_state_chars"`
	TimeoutSeconds *int     `toml:"timeout_seconds"`
}

// StopRuleConfig configures repeated-rejection stop limits.
type StopRuleConfig struct {
	Enabled       bool `toml:"enabled"`
	MaxRejections int  `toml:"max_rejections"`
}

// TriggersConfig configures webhook secret references for trigger listeners.
type TriggersConfig struct {
	WebhookSecretEnv  string `toml:"webhook_secret_env"`
	WebhookSecretFile string `toml:"webhook_secret_file"`
}

// LoadFile reads a bounded TOML config file, parses and validates it, and
// validates runtime permissions on all referenced private credential files.
func LoadFile(path string) (*Config, error) {
	if strings.TrimSpace(path) == "" {
		return nil, contract.NewRefusal(contract.RefusalConfigInvalid, "config path must not be empty")
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, contract.WrapRefusal(contract.RefusalConfigInvalid, fmt.Sprintf("open config %q", path), err)
	}
	defer func() { _ = f.Close() }()

	info, err := f.Stat()
	if err != nil {
		return nil, contract.WrapRefusal(contract.RefusalConfigInvalid, fmt.Sprintf("stat config %q", path), err)
	}
	if info.IsDir() {
		return nil, contract.NewRefusal(contract.RefusalConfigInvalid, fmt.Sprintf("config path %q is a directory", path))
	}

	data, err := io.ReadAll(io.LimitReader(f, MaxConfigBytes+1))
	if err != nil {
		return nil, contract.WrapRefusal(contract.RefusalConfigInvalid, fmt.Sprintf("read config %q", path), err)
	}
	if len(data) > MaxConfigBytes {
		return nil, contract.NewRefusal(contract.RefusalConfigInvalid, fmt.Sprintf("config %q exceeds %d bytes", path, MaxConfigBytes))
	}

	cfg, err := Parse(data)
	if err != nil {
		return nil, err
	}
	if err := cfg.ValidateRuntimeFiles(); err != nil {
		return nil, err
	}
	return cfg, nil
}

// Parse strictly decodes TOML bytes, applies defaults, and validates all
// static configuration invariants without touching referenced key files on disk.
func Parse(data []byte) (*Config, error) {
	if len(data) > MaxConfigBytes {
		return nil, contract.NewRefusal(contract.RefusalConfigInvalid, fmt.Sprintf("config exceeds %d bytes", MaxConfigBytes))
	}

	var cfg Config
	dec := toml.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&cfg); err != nil {
		return nil, contract.WrapRefusal(contract.RefusalConfigInvalid, "parse TOML config", err)
	}

	var raw map[string]any
	if err := toml.Unmarshal(data, &raw); err != nil {
		return nil, contract.WrapRefusal(contract.RefusalConfigInvalid, "validate TOML keys", err)
	}
	if err := checkNoCaseCollidingKeys(raw, ""); err != nil {
		return nil, err
	}

	if err := cfg.validate(); err != nil {
		return nil, err
	}
	return &cfg, nil
}

// ValidateRuntimeFiles validates existence, file type, ownership, and
// permissions of any private credential files configured in c.
func (c *Config) ValidateRuntimeFiles() error {
	if c == nil {
		return contract.NewRefusal(contract.RefusalConfigInvalid, "config is nil")
	}
	if c.Forge.GitHub.isEnabled() && c.Forge.GitHub.PrivateKeyFile != "" {
		if err := ValidatePrivateFile(c.Forge.GitHub.PrivateKeyFile); err != nil {
			return err
		}
	}
	if c.Forge.Forgejo.isEnabled() && c.Forge.Forgejo.TokenFile != "" {
		if err := ValidatePrivateFile(c.Forge.Forgejo.TokenFile); err != nil {
			return err
		}
	}
	if c.Triggers.WebhookSecretFile != "" {
		if err := ValidatePrivateFile(c.Triggers.WebhookSecretFile); err != nil {
			return err
		}
	}
	return nil
}

// ValidatePrivateFile enforces that path is absolute without parent traversal,
// exists, is a regular non-symlink file, and satisfies platform ownership and
// permission checks.
func ValidatePrivateFile(path string) error {
	if err := validatePrivateFilePath(path, "private file"); err != nil {
		return err
	}
	info, err := os.Lstat(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return contract.WrapRefusal(contract.RefusalAppConfigMissing, fmt.Sprintf("private file %q does not exist", path), err)
		}
		return contract.WrapRefusal(contract.RefusalAppConfigUnsafe, fmt.Sprintf("lstat private file %q", path), err)
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return contract.NewRefusal(contract.RefusalAppConfigUnsafe, fmt.Sprintf("private file %q must not be a symlink", path))
	}
	if !info.Mode().IsRegular() {
		return contract.NewRefusal(contract.RefusalAppConfigUnsafe, fmt.Sprintf("private file %q must be a regular file", path))
	}
	return validatePrivateFilePlatform(path, info)
}

func (c *Config) validate() error {
	if err := c.Forge.GitHub.validate(); err != nil {
		return err
	}
	if err := c.Forge.Forgejo.validate(); err != nil {
		return err
	}
	if err := c.validateReviewers(); err != nil {
		return err
	}
	if err := c.Policy.validate(); err != nil {
		return err
	}
	if err := c.validateRoutingAndPolicyRefs(); err != nil {
		return err
	}
	if err := c.Classifier.validate(); err != nil {
		return err
	}
	if err := c.StopRule.validate(); err != nil {
		return err
	}
	return c.Triggers.validate()
}

func (g *GitHubConfig) validate() error {
	if !g.isEnabled() {
		return nil
	}
	if isInlinePEM(g.PrivateKeyFile) {
		return contract.NewRefusal(contract.RefusalAppKeyInvalid, "forge.github.private_key_file must not contain inline PEM material")
	}
	if isInlinePEM(g.PrivateKeyEnv) {
		return contract.NewRefusal(contract.RefusalAppKeyInvalid, "forge.github.private_key_env must not contain inline PEM material")
	}
	for i, arg := range g.PrivateKeyCmd {
		if isInlinePEM(arg) {
			return contract.NewRefusal(contract.RefusalAppKeyInvalid, fmt.Sprintf("forge.github.private_key_cmd[%d] must not contain inline PEM material", i))
		}
	}

	if g.AppID <= 0 {
		return contract.NewRefusal(contract.RefusalConfigInvalid, "forge.github.app_id must be positive")
	}
	if g.InstallationID <= 0 {
		return contract.NewRefusal(contract.RefusalConfigInvalid, "forge.github.installation_id must be positive")
	}
	if !identityRe.MatchString(g.Identity) {
		return contract.NewRefusal(contract.RefusalAppIdentityInvalid, fmt.Sprintf("forge.github.identity %q is invalid", g.Identity))
	}

	keySources := 0
	if g.PrivateKeyFile != "" {
		keySources++
	}
	if g.PrivateKeyEnv != "" {
		keySources++
	}
	if g.PrivateKeyCmd != nil {
		keySources++
	}
	if keySources == 0 {
		return contract.NewRefusal(contract.RefusalAppConfigMissing, "forge.github requires one of private_key_file, private_key_env, or private_key_cmd")
	}
	if keySources > 1 {
		return contract.NewRefusal(contract.RefusalConfigInvalid, "forge.github allows only one of private_key_file, private_key_env, or private_key_cmd")
	}

	if g.PrivateKeyFile != "" {
		if err := validatePrivateFilePath(g.PrivateKeyFile, "forge.github.private_key_file"); err != nil {
			return err
		}
	}
	if g.PrivateKeyEnv != "" {
		if err := validateEnvVarName(g.PrivateKeyEnv, "forge.github.private_key_env"); err != nil {
			return err
		}
	}
	if g.PrivateKeyCmd != nil {
		if len(g.PrivateKeyCmd) == 0 || strings.TrimSpace(g.PrivateKeyCmd[0]) == "" {
			return contract.NewRefusal(contract.RefusalConfigInvalid, "forge.github.private_key_cmd must be non-empty with non-empty argv[0]")
		}
		for i, arg := range g.PrivateKeyCmd {
			if strings.ContainsRune(arg, 0) {
				return contract.NewRefusal(contract.RefusalConfigInvalid, fmt.Sprintf("forge.github.private_key_cmd[%d] contains NUL byte", i))
			}
		}
	}

	if g.APIBaseURL == "" {
		g.APIBaseURL = defaultGitHubAPIBaseURL
	}
	if err := validateBaseURL(g.APIBaseURL, "forge.github.api_base_url"); err != nil {
		return err
	}
	if g.GitRemoteBase == "" {
		g.GitRemoteBase = defaultGitHubRemoteBase
	}
	return validateBaseURL(g.GitRemoteBase, "forge.github.git_remote_base")
}

func (f *ForgejoConfig) validate() error {
	if !f.isEnabled() {
		return nil
	}
	if err := validateBaseURL(f.BaseURL, "forge.forgejo.base_url"); err != nil {
		return err
	}
	if !identityRe.MatchString(f.Identity) {
		return contract.NewRefusal(contract.RefusalAppIdentityInvalid, fmt.Sprintf("forge.forgejo.identity %q is invalid", f.Identity))
	}

	sources := 0
	if f.TokenEnv != "" {
		sources++
	}
	if f.TokenFile != "" {
		sources++
	}
	if sources == 0 {
		return contract.NewRefusal(contract.RefusalAppConfigMissing, "forge.forgejo requires one of token_env or token_file")
	}
	if sources > 1 {
		return contract.NewRefusal(contract.RefusalConfigInvalid, "forge.forgejo allows only one of token_env or token_file")
	}
	if f.TokenEnv != "" {
		if isInlinePEM(f.TokenEnv) {
			return contract.NewRefusal(contract.RefusalAppKeyInvalid, "forge.forgejo.token_env must not contain inline key material")
		}
		return validateEnvVarName(f.TokenEnv, "forge.forgejo.token_env")
	}
	return validatePrivateFilePath(f.TokenFile, "forge.forgejo.token_file")
}

func (c *Config) validateReviewers() error {
	if len(c.Reviewers) == 0 {
		return contract.NewRefusal(contract.RefusalConfigInvalid, "at least one reviewer must be defined under [reviewers]")
	}

	names := make([]string, 0, len(c.Reviewers))
	for name := range c.Reviewers {
		names = append(names, name)
	}
	slices.Sort(names)

	seenLower := make(map[string]string, len(names))
	for _, name := range names {
		lower := strings.ToLower(name)
		if prev, exists := seenLower[lower]; exists {
			return contract.NewRefusal(contract.RefusalConfigInvalid, fmt.Sprintf("duplicate reviewer name %q collides case-insensitively with %q", name, prev))
		}
		seenLower[lower] = name
		if !reviewerNameRe.MatchString(name) {
			return contract.NewRefusal(contract.RefusalConfigInvalid, fmt.Sprintf("reviewer name %q must match %s", name, reviewerNameRe.String()))
		}

		r := c.Reviewers[name]
		if err := r.validate(name); err != nil {
			return err
		}
		c.Reviewers[name] = r
	}
	return nil
}

func (r *ReviewerConfig) validate(name string) error {
	prefix := "reviewers." + name
	switch r.Kind {
	case "direct":
		if r.APIFamily != "openai" && r.APIFamily != "anthropic" {
			return contract.NewRefusal(contract.RefusalConfigInvalid, fmt.Sprintf("%s.api_family must be \"openai\" or \"anthropic\"", prefix))
		}
		if err := validateBaseURL(r.BaseURL, prefix+".base_url"); err != nil {
			return err
		}
		if strings.TrimSpace(r.Model) == "" {
			return contract.NewRefusal(contract.RefusalConfigInvalid, fmt.Sprintf("%s.model must not be empty", prefix))
		}
		if err := validateEnvVarName(r.APIKeyEnv, prefix+".api_key_env"); err != nil {
			return err
		}
		if r.Binary != "" {
			return contract.NewRefusal(contract.RefusalConfigInvalid, fmt.Sprintf("%s.binary is not valid for kind \"direct\"", prefix))
		}
		if r.MaxTurns == 0 {
			r.MaxTurns = defaultDirectMaxTurns
		}
		if r.MaxTurns < 1 || r.MaxTurns > maxDirectTurns {
			return contract.NewRefusal(contract.RefusalConfigInvalid, fmt.Sprintf("%s.max_turns must be between 1 and %d", prefix, maxDirectTurns))
		}
		return nil
	case "pi", "vibe", "claude", "codex", "command":
		if r.Kind == "command" && r.Binary == "" {
			return contract.NewRefusal(contract.RefusalConfigInvalid, fmt.Sprintf("%s.binary is required for kind \"command\"", prefix))
		}
		if r.Binary != "" {
			if err := validateBinaryPath(r.Binary, prefix+".binary"); err != nil {
				return err
			}
		}
		for i, arg := range r.Args {
			if strings.ContainsRune(arg, 0) {
				return contract.NewRefusal(contract.RefusalConfigInvalid, fmt.Sprintf("%s.args[%d] contains NUL byte", prefix, i))
			}
		}
		return nil
	default:
		return contract.NewRefusal(contract.RefusalConfigInvalid, fmt.Sprintf("%s.kind %q is invalid", prefix, r.Kind))
	}
}

func (p *PolicyConfig) validate() error {
	if err := requirePositiveInt64IfSet(p.MaxDiffBytes, "policy.max_diff_bytes"); err != nil {
		return err
	}
	if err := requirePositiveInt64IfSet(p.OrdinaryMaxDiffBytes, "policy.ordinary_max_diff_bytes"); err != nil {
		return err
	}
	if err := requirePositiveIntIfSet(p.BudgetSeconds, "policy.budget_seconds"); err != nil {
		return err
	}
	if err := requirePositiveIntIfSet(p.StepTimeoutSeconds, "policy.step_timeout_seconds"); err != nil {
		return err
	}
	if err := requirePositiveIntIfSet(p.FallbackMarginSeconds, "policy.fallback_margin_seconds"); err != nil {
		return err
	}
	if err := requirePositiveIntIfSet(p.TimeoutSeconds, "policy.timeout_seconds"); err != nil {
		return err
	}
	if err := requirePositiveIntIfSet(p.FirstProgressTimeoutSeconds, "policy.first_progress_timeout_seconds"); err != nil {
		return err
	}
	if err := requirePositiveIntIfSet(p.IdleTimeoutSeconds, "policy.idle_timeout_seconds"); err != nil {
		return err
	}

	if p.MaxDiffBytes == nil {
		v := defaultMaxDiffBytes
		p.MaxDiffBytes = &v
	}
	if p.OrdinaryMaxDiffBytes == nil {
		v := min(defaultOrdinaryDiffBytes, *p.MaxDiffBytes)
		p.OrdinaryMaxDiffBytes = &v
	}
	if p.BudgetSeconds == nil {
		v := defaultBudgetSeconds
		p.BudgetSeconds = &v
	}
	if p.StepTimeoutSeconds == nil {
		v := min(defaultStepTimeoutSec, *p.BudgetSeconds)
		p.StepTimeoutSeconds = &v
	}
	if p.FallbackMarginSeconds == nil {
		if *p.BudgetSeconds <= 1 {
			return contract.NewRefusal(contract.RefusalConfigInvalid, "policy.budget_seconds must be at least 2 when fallback_margin_seconds is omitted")
		}
		v := min(defaultFallbackMarginSec, *p.BudgetSeconds-1)
		p.FallbackMarginSeconds = &v
	}
	if p.TimeoutSeconds == nil {
		v := defaultTimeoutSeconds
		p.TimeoutSeconds = &v
	}
	if p.FirstProgressTimeoutSeconds == nil {
		v := min(defaultFirstProgressSec, *p.TimeoutSeconds)
		p.FirstProgressTimeoutSeconds = &v
	}
	if p.IdleTimeoutSeconds == nil {
		v := min(defaultIdleTimeoutSec, *p.TimeoutSeconds)
		p.IdleTimeoutSeconds = &v
	}

	if *p.FirstProgressTimeoutSeconds > *p.TimeoutSeconds {
		return contract.NewRefusal(contract.RefusalConfigInvalid, "policy.first_progress_timeout_seconds must be <= policy.timeout_seconds")
	}
	if *p.IdleTimeoutSeconds > *p.TimeoutSeconds {
		return contract.NewRefusal(contract.RefusalConfigInvalid, "policy.idle_timeout_seconds must be <= policy.timeout_seconds")
	}
	if *p.StepTimeoutSeconds > *p.BudgetSeconds {
		return contract.NewRefusal(contract.RefusalConfigInvalid, "policy.step_timeout_seconds must be <= policy.budget_seconds")
	}
	if *p.FallbackMarginSeconds >= *p.BudgetSeconds {
		return contract.NewRefusal(contract.RefusalConfigInvalid, "policy.fallback_margin_seconds must be < policy.budget_seconds")
	}
	if *p.OrdinaryMaxDiffBytes > *p.MaxDiffBytes {
		return contract.NewRefusal(contract.RefusalConfigInvalid, "policy.ordinary_max_diff_bytes must be <= policy.max_diff_bytes")
	}
	return nil
}

func (c *Config) validateRoutingAndPolicyRefs() error {
	routeRefs := []struct {
		field string
		name  string
	}{
		{"routing.default_reviewer", c.Routing.DefaultReviewer},
		{"routing.tier_docs", c.Routing.TierDocs},
		{"routing.tier_ordinary", c.Routing.TierOrdinary},
		{"routing.tier_protected_stage1", c.Routing.TierProtectedStage1},
		{"routing.tier_protected_stage2", c.Routing.TierProtectedStage2},
	}
	for _, ref := range routeRefs {
		if ref.name == "" {
			continue
		}
		if _, ok := c.Reviewers[ref.name]; !ok {
			return contract.NewRefusal(contract.RefusalConfigInvalid, fmt.Sprintf("%s references unknown reviewer %q", ref.field, ref.name))
		}
	}
	for i, name := range c.Policy.ForkAllowedReviewers {
		if _, ok := c.Reviewers[name]; !ok {
			return contract.NewRefusal(contract.RefusalConfigInvalid, fmt.Sprintf("policy.fork_allowed_reviewers[%d] references unknown reviewer %q", i, name))
		}
	}
	for i, name := range c.Policy.DocsForbidden {
		if _, ok := c.Reviewers[name]; !ok {
			return contract.NewRefusal(contract.RefusalConfigInvalid, fmt.Sprintf("policy.docs_forbidden[%d] references unknown reviewer %q", i, name))
		}
	}

	effectiveDocs := c.Routing.TierDocs
	if effectiveDocs == "" {
		effectiveDocs = c.Routing.DefaultReviewer
	}
	if effectiveDocs != "" && slices.Contains(c.Policy.DocsForbidden, effectiveDocs) {
		return contract.NewRefusal(contract.RefusalConfigInvalid, fmt.Sprintf("docs tier reviewer %q is listed in policy.docs_forbidden", effectiveDocs))
	}
	return nil
}

func (cl *ClassifierConfig) validate() error {
	switch cl.Mode {
	case "", "off":
		if cl.PrimaryURL != "" {
			if err := validateBaseURL(cl.PrimaryURL, "classifier.primary_url"); err != nil {
				return err
			}
		}
		if err := validateThresholdIfSet(cl.Threshold); err != nil {
			return err
		}
		if err := requirePositiveIntIfSet(cl.MaxStateChars, "classifier.max_state_chars"); err != nil {
			return err
		}
		return requirePositiveIntIfSet(cl.TimeoutSeconds, "classifier.timeout_seconds")
	case "shadow", "escalate_only":
		if err := validateBaseURL(cl.PrimaryURL, "classifier.primary_url"); err != nil {
			return err
		}
		if cl.Threshold == nil {
			v := defaultClassifierThresh
			cl.Threshold = &v
		}
		if err := validateThresholdIfSet(cl.Threshold); err != nil {
			return err
		}
		if cl.MaxStateChars == nil {
			v := defaultClassifierChars
			cl.MaxStateChars = &v
		}
		if err := requirePositiveIntIfSet(cl.MaxStateChars, "classifier.max_state_chars"); err != nil {
			return err
		}
		if cl.TimeoutSeconds == nil {
			v := defaultClassifierTimeout
			cl.TimeoutSeconds = &v
		}
		return requirePositiveIntIfSet(cl.TimeoutSeconds, "classifier.timeout_seconds")
	default:
		return contract.NewRefusal(contract.RefusalConfigInvalid, fmt.Sprintf("classifier.mode %q is invalid", cl.Mode))
	}
}

func (s StopRuleConfig) validate() error {
	if s.Enabled && s.MaxRejections < 1 {
		return contract.NewRefusal(contract.RefusalConfigInvalid, "stop_rule.max_rejections must be >= 1 when enabled")
	}
	return nil
}

func (t TriggersConfig) validate() error {
	if t.WebhookSecretEnv != "" && t.WebhookSecretFile != "" {
		return contract.NewRefusal(contract.RefusalConfigInvalid, "triggers allows only one of webhook_secret_env or webhook_secret_file")
	}
	if t.WebhookSecretEnv != "" {
		if isInlinePEM(t.WebhookSecretEnv) {
			return contract.NewRefusal(contract.RefusalAppKeyInvalid, "triggers.webhook_secret_env must not contain inline key material")
		}
		return validateEnvVarName(t.WebhookSecretEnv, "triggers.webhook_secret_env")
	}
	if t.WebhookSecretFile != "" {
		return validatePrivateFilePath(t.WebhookSecretFile, "triggers.webhook_secret_file")
	}
	return nil
}

func checkNoCaseCollidingKeys(m map[string]any, prefix string) error {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	slices.Sort(keys)

	seen := make(map[string]string, len(keys))
	for _, k := range keys {
		lower := strings.ToLower(k)
		if prev, ok := seen[lower]; ok {
			full := k
			if prefix != "" {
				full = prefix + "." + k
			}
			return contract.NewRefusal(contract.RefusalConfigInvalid, fmt.Sprintf("key %q collides case-insensitively with %q", full, prev))
		}
		seen[lower] = k

		nextPrefix := k
		if prefix != "" {
			nextPrefix = prefix + "." + k
		}
		if err := checkNoCaseCollidingValue(m[k], nextPrefix); err != nil {
			return err
		}
	}
	return nil
}

func checkNoCaseCollidingValue(v any, prefix string) error {
	switch tv := v.(type) {
	case map[string]any:
		return checkNoCaseCollidingKeys(tv, prefix)
	case []any:
		for i, elem := range tv {
			if err := checkNoCaseCollidingValue(elem, fmt.Sprintf("%s[%d]", prefix, i)); err != nil {
				return err
			}
		}
	}
	return nil
}

func isInlinePEM(s string) bool {
	upper := strings.ToUpper(s)
	return strings.Contains(upper, "-----BEGIN") || strings.Contains(upper, "PRIVATE KEY")
}

func isTokenLike(s string) bool {
	if isInlinePEM(s) {
		return true
	}
	lower := strings.ToLower(strings.TrimSpace(s))
	for _, prefix := range []string{"sk-", "ghp_", "gho_", "ghu_", "ghs_", "ghr_", "github_pat_", "xox", "akia", "bearer "} {
		if strings.HasPrefix(lower, prefix) {
			return true
		}
	}
	return false
}

func validateEnvVarName(val, field string) error {
	if isTokenLike(val) {
		return contract.NewRefusal(contract.RefusalConfigInvalid, fmt.Sprintf("%s must be an environment variable name, not inline key/token material", field))
	}
	if !envNameRe.MatchString(val) {
		return contract.NewRefusal(contract.RefusalConfigInvalid, fmt.Sprintf("%s %q must match %s", field, val, envNameRe.String()))
	}
	return nil
}

func validatePrivateFilePath(path, field string) error {
	if isInlinePEM(path) {
		return contract.NewRefusal(contract.RefusalAppKeyInvalid, fmt.Sprintf("%s must not contain inline PEM material", field))
	}
	if strings.ContainsRune(path, 0) {
		return contract.NewRefusal(contract.RefusalAppConfigUnsafe, fmt.Sprintf("%s contains NUL byte", field))
	}
	if strings.TrimSpace(path) != path {
		return contract.NewRefusal(contract.RefusalAppConfigUnsafe, fmt.Sprintf("%s must not have leading or trailing whitespace", field))
	}
	if !filepath.IsAbs(path) {
		return contract.NewRefusal(contract.RefusalAppConfigUnsafe, fmt.Sprintf("%s %q must be an absolute path", field, path))
	}
	if hasParentTraversal(path) {
		return contract.NewRefusal(contract.RefusalAppConfigUnsafe, fmt.Sprintf("%s %q must not contain '..' segments", field, path))
	}
	return nil
}

func hasParentTraversal(path string) bool {
	parts := strings.FieldsFunc(path, func(r rune) bool {
		return r == '/' || r == '\\'
	})
	return slices.Contains(parts, "..")
}

func validateBaseURL(raw, field string) error {
	if raw == "" || strings.TrimSpace(raw) != raw {
		return contract.NewRefusal(contract.RefusalConfigInvalid, fmt.Sprintf("%s must be a non-empty URL without surrounding whitespace", field))
	}
	if strings.ContainsRune(raw, 0) {
		return contract.NewRefusal(contract.RefusalConfigInvalid, fmt.Sprintf("%s contains NUL byte", field))
	}
	u, err := url.Parse(raw)
	if err != nil {
		return contract.WrapRefusal(contract.RefusalConfigInvalid, fmt.Sprintf("%s is not a valid URL", field), err)
	}
	if u.User != nil {
		return contract.NewRefusal(contract.RefusalConfigInvalid, fmt.Sprintf("%s must not contain userinfo", field))
	}
	if u.Fragment != "" {
		return contract.NewRefusal(contract.RefusalConfigInvalid, fmt.Sprintf("%s must not contain a fragment", field))
	}
	host := u.Hostname()
	if u.Host == "" || host == "" {
		return contract.NewRefusal(contract.RefusalConfigInvalid, fmt.Sprintf("%s must include a host", field))
	}
	switch strings.ToLower(u.Scheme) {
	case "https":
		return nil
	case "http":
		if isLoopbackHost(host) {
			return nil
		}
		return contract.NewRefusal(contract.RefusalConfigInvalid, fmt.Sprintf("%s must use https:// (or http:// on loopback only)", field))
	default:
		return contract.NewRefusal(contract.RefusalConfigInvalid, fmt.Sprintf("%s scheme %q is not allowed", field, u.Scheme))
	}
}

func isLoopbackHost(host string) bool {
	if strings.EqualFold(host, "localhost") {
		return true
	}
	addr, err := netip.ParseAddr(host)
	return err == nil && addr.IsLoopback()
}

func validateBinaryPath(bin, field string) error {
	if strings.ContainsAny(bin, " \t\r\n\x00;&|$()<>'\"`") {
		return contract.NewRefusal(contract.RefusalConfigInvalid, fmt.Sprintf("%s must not contain whitespace, NUL, or shell metacharacters", field))
	}
	if strings.ContainsAny(bin, `/\`) {
		if !filepath.IsAbs(bin) {
			return contract.NewRefusal(contract.RefusalConfigInvalid, fmt.Sprintf("%s %q with path separators must be absolute", field, bin))
		}
		if hasParentTraversal(bin) {
			return contract.NewRefusal(contract.RefusalConfigInvalid, fmt.Sprintf("%s %q must not contain '..' segments", field, bin))
		}
		return nil
	}
	if !bareBinaryRe.MatchString(bin) {
		return contract.NewRefusal(contract.RefusalConfigInvalid, fmt.Sprintf("%s %q must be an absolute path or bare binary name", field, bin))
	}
	return nil
}

func requirePositiveIntIfSet(v *int, field string) error {
	if v != nil && *v <= 0 {
		return contract.NewRefusal(contract.RefusalConfigInvalid, fmt.Sprintf("%s must be positive", field))
	}
	return nil
}

func requirePositiveInt64IfSet(v *int64, field string) error {
	if v != nil && *v <= 0 {
		return contract.NewRefusal(contract.RefusalConfigInvalid, fmt.Sprintf("%s must be positive", field))
	}
	return nil
}

func validateThresholdIfSet(t *float64) error {
	if t == nil {
		return nil
	}
	if math.IsNaN(*t) || math.IsInf(*t, 0) || *t < 0 || *t > 1 {
		return contract.NewRefusal(contract.RefusalConfigInvalid, "classifier.threshold must be between 0 and 1")
	}
	return nil
}
