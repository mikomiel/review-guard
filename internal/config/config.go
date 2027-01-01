// Package config parses and validates strict TOML configuration for review-guard.
package config

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/pelletier/go-toml/v2"

	"github.com/mikomiel/review-guard/internal/contract"
	"github.com/mikomiel/review-guard/internal/stoprule"
)

const (
	// MaxConfigBytes bounds the size of a TOML configuration file (1 MiB).
	MaxConfigBytes = 1 << 20

	defaultGitHubAPIBaseURL       = "https://api.github.com"
	defaultGitHubRemoteBase       = "https://github.com"
	defaultDirectMaxTurns         = 20
	maxDirectTurns                = 100
	maxReviewerTokens             = 1_000_000
	defaultMaxDiffBytes           = int64(2 << 20)
	defaultOrdinaryDiffBytes      = int64(512 << 10)
	defaultOrdinaryMaxFiles       = 25
	defaultStage1Rejection        = "final"
	defaultBudgetSeconds          = 600
	defaultStepTimeoutSec         = 300
	defaultFallbackMarginSec      = 60
	defaultTimeoutSeconds         = 300
	defaultFirstProgressSec       = 180
	defaultIdleTimeoutSec         = 120
	defaultClassifierThresh       = 0.5
	defaultClassifierChars        = 16384
	defaultClassifierTimeout      = 10
	defaultClassifierHealthPath   = "/health"
	defaultClassifierClassifyPath = "/v1/systemone"
	defaultClassifierMaxQueued    = 3
	defaultClassifierHealthSec    = 2
	defaultClassifierCooldownSec  = 60
	defaultMaxReviewsPerPass      = 5
	defaultMaxRetriesPerHead      = 2
	defaultPollIntervalSec        = 60
	maxTriggerLabelLen            = 50
	maxSkipLabels                 = 20
	maxPollRepositories           = 25
	defaultWebhookListenAddr      = "127.0.0.1:8080"
	defaultWebhookMaxConcurrent   = 2
	maxWebhookMaxConcurrent       = 64
	defaultWebhookMaxBodyBytes    = int64(1 << 20)
	minWebhookMaxBodyBytes        = int64(1024)
	maxWebhookMaxBodyBytes        = int64(10 << 20)
	defaultWebhookDedupMaxEntries = 4096
	minWebhookDedupMaxEntries     = 64
	maxWebhookDedupMaxEntries     = 100000
	maxCommandPrefixLen           = 64
)

var (
	reviewerNameRe = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,63}$`)
	envNameRe      = regexp.MustCompile(`^[A-Z][A-Z0-9_]{0,127}$`)
	identityRe     = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,99}(\[bot\])?$`)
	bareBinaryRe   = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]*$`)
	repoSlugRe     = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]*/[A-Za-z0-9._-]+$`)
	effortRe       = regexp.MustCompile(`^[a-z0-9_-]{1,32}$`)
)

// Config is the validated top-level configuration for review-guard.
type Config struct {
	PromptsFile string `toml:"prompts_file"`

	Forge      ForgeConfig               `toml:"forge"`
	Policy     PolicyConfig              `toml:"policy"`
	Reviewers  map[string]ReviewerConfig `toml:"reviewers"`
	Routing    RoutingConfig             `toml:"routing"`
	Classifier ClassifierConfig          `toml:"classifier"`
	StopRule   StopRuleConfig            `toml:"stop_rule"`
	State      StateConfig               `toml:"state"`
	Triggers   TriggersConfig            `toml:"triggers"`
	PreReview  PreReviewConfig           `toml:"pre_review"`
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
	Enabled           *bool    `toml:"enabled"`
	BaseURL           string   `toml:"base_url"`
	Identity          string   `toml:"identity"`
	TokenEnv          string   `toml:"token_env"`
	TokenFile         string   `toml:"token_file"`
	LocalBareRepoRoot string   `toml:"local_bare_repo_root"`
	PrivatePathGlobs  []string `toml:"private_path_globs"`
}

func (f ForgejoConfig) anyFieldSet() bool {
	return f.BaseURL != "" ||
		f.Identity != "" ||
		f.TokenEnv != "" ||
		f.TokenFile != "" ||
		f.LocalBareRepoRoot != "" ||
		len(f.PrivatePathGlobs) > 0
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
	Effort    string   `toml:"effort"`
	MaxTokens int      `toml:"max_tokens"`
	Sandbox   string   `toml:"sandbox"`
	Binary    string   `toml:"binary"`
	Args      []string `toml:"args"`
}

// PolicyConfig sets diff limits, timeouts, budgets, and tier/fork guardrails.
type PolicyConfig struct {
	MaxDiffBytes                *int64   `toml:"max_diff_bytes"`
	OrdinaryMaxDiffBytes        *int64   `toml:"ordinary_max_diff_bytes"`
	OrdinaryMaxFiles            *int     `toml:"ordinary_max_files"`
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
	ForkReviewRepositories      []string `toml:"fork_review_repositories"`
	Stage1Rejection             string   `toml:"stage1_rejection"`
	DocsForbidden               []string `toml:"docs_forbidden"`
}

// RoutingConfig maps review tiers and stages to named reviewers or fallback chains.
type RoutingConfig struct {
	DefaultReviewer          string   `toml:"default_reviewer"`
	TierDocs                 string   `toml:"tier_docs"`
	TierDocsChain            []string `toml:"tier_docs_chain"`
	TierOrdinary             string   `toml:"tier_ordinary"`
	TierOrdinaryChain        []string `toml:"tier_ordinary_chain"`
	TierProtectedStage1      string   `toml:"tier_protected_stage1"`
	TierProtectedStage1Chain []string `toml:"tier_protected_stage1_chain"`
	TierProtectedStage2      string   `toml:"tier_protected_stage2"`
	TierProtectedStage2Chain []string `toml:"tier_protected_stage2_chain"`
}

// DocsChain returns a cloned ordered reviewer chain for the docs tier.
func (rc RoutingConfig) DocsChain() []string {
	return resolveChain(rc.TierDocsChain, rc.TierDocs, rc.DefaultReviewer)
}

// OrdinaryChain returns a cloned ordered reviewer chain for the ordinary tier.
func (rc RoutingConfig) OrdinaryChain() []string {
	return resolveChain(rc.TierOrdinaryChain, rc.TierOrdinary, rc.DefaultReviewer)
}

// ProtectedStage1Chain returns a cloned ordered reviewer chain for protected stage 1.
func (rc RoutingConfig) ProtectedStage1Chain() []string {
	return resolveChain(rc.TierProtectedStage1Chain, rc.TierProtectedStage1, rc.DefaultReviewer)
}

// ProtectedStage2Chain returns a cloned ordered reviewer chain for protected stage 2.
func (rc RoutingConfig) ProtectedStage2Chain() []string {
	return resolveChain(rc.TierProtectedStage2Chain, rc.TierProtectedStage2, rc.DefaultReviewer)
}

func resolveChain(chain []string, single, fallback string) []string {
	if len(chain) > 0 {
		return slices.Clone(chain)
	}
	if single != "" {
		return []string{single}
	}
	if fallback != "" {
		return []string{fallback}
	}
	return nil
}

// ClassifierBackendConfig configures a single external classifier HTTP endpoint.
type ClassifierBackendConfig struct {
	Name             string `toml:"name"`
	URL              string `toml:"url"`
	Model            string `toml:"model"`
	APIKeyEnv        string `toml:"api_key_env"`
	APIKeyFile       string `toml:"api_key_file"`
	HealthCheck      *bool  `toml:"health_check"`
	HealthPath       string `toml:"health_path"`
	ClassifyPath     string `toml:"classify_path"`
	MaxQueued        *int   `toml:"max_queued"`
	HealthTimeoutSec *int   `toml:"health_timeout_seconds"`
	CooldownSeconds  *int   `toml:"cooldown_seconds"`
	TimeoutSeconds   *int   `toml:"timeout_seconds"`
}

func (b ClassifierBackendConfig) isConfigured() bool {
	return b.Name != "" || b.URL != "" || b.Model != "" || b.APIKeyEnv != "" || b.APIKeyFile != "" ||
		b.HealthCheck != nil || b.HealthPath != "" || b.ClassifyPath != "" ||
		b.MaxQueued != nil || b.HealthTimeoutSec != nil || b.CooldownSeconds != nil || b.TimeoutSeconds != nil
}

// ClassifierTaskConfig configures a single classifier task (tier or severity).
type ClassifierTaskConfig struct {
	Enabled       *bool    `toml:"enabled"`
	Mode          string   `toml:"mode"`
	Threshold     *float64 `toml:"threshold"`
	MaxStateChars *int     `toml:"max_state_chars"`
}

// ClassifierConfig configures optional escalation and severity classification.
type ClassifierConfig struct {
	Mode           string                  `toml:"mode"`
	PrimaryURL     string                  `toml:"primary_url"`
	Threshold      *float64                `toml:"threshold"`
	MaxStateChars  *int                    `toml:"max_state_chars"`
	TimeoutSeconds *int                    `toml:"timeout_seconds"`
	Primary        ClassifierBackendConfig `toml:"primary"`
	Failover       ClassifierBackendConfig `toml:"failover"`
	Tier           ClassifierTaskConfig    `toml:"tier"`
	Severity       ClassifierTaskConfig    `toml:"severity"`
}

// EffectiveTierMode returns the active tier classification mode, or "off".
func (cl ClassifierConfig) EffectiveTierMode() string {
	if cl.Tier.Enabled != nil && !*cl.Tier.Enabled {
		return "off"
	}
	if cl.Tier.Mode != "" {
		return cl.Tier.Mode
	}
	if cl.Mode != "" {
		return cl.Mode
	}
	return "off"
}

// EffectiveSeverityMode returns the active severity classification mode, or "off".
func (cl ClassifierConfig) EffectiveSeverityMode() string {
	if cl.Severity.Enabled == nil || !*cl.Severity.Enabled || cl.Severity.Mode == "" {
		return "off"
	}
	return cl.Severity.Mode
}

// EffectivePrimary returns the resolved primary backend configuration, falling
// back to legacy top-level primary_url and timeout_seconds when unset.
func (cl ClassifierConfig) EffectivePrimary() ClassifierBackendConfig {
	p := cl.Primary
	if p.URL == "" && cl.PrimaryURL != "" {
		p.URL = cl.PrimaryURL
	}
	if p.TimeoutSeconds == nil && cl.TimeoutSeconds != nil {
		v := *cl.TimeoutSeconds
		p.TimeoutSeconds = &v
	}
	return p
}

// HasFailover reports whether a failover classifier backend URL is configured.
func (cl ClassifierConfig) HasFailover() bool {
	return cl.Failover.URL != ""
}

// StopRuleConfig configures repeated-rejection stop limits.
type StopRuleConfig struct {
	Enabled       bool `toml:"enabled"`
	MaxRejections int  `toml:"max_rejections"`
}

// StateConfig names the private directory of review receipts and rejection
// streaks. Without a directory no receipt is written.
type StateConfig struct {
	Dir string `toml:"dir"`
}

const maxSecretScanTimeoutSeconds = 300

// PreReviewConfig configures local worktree pre-review execution.
type PreReviewConfig struct {
	SecretScanCmd            []string `toml:"secret_scan_cmd"`
	SecretScanTimeoutSeconds *int     `toml:"secret_scan_timeout_seconds"`
	AllowedRoots             []string `toml:"allowed_roots"`
}

func (p *PreReviewConfig) validate() error {
	if p.SecretScanCmd != nil {
		if len(p.SecretScanCmd) == 0 || strings.TrimSpace(p.SecretScanCmd[0]) == "" {
			return contract.NewRefusal(contract.RefusalConfigInvalid, "pre_review.secret_scan_cmd must be non-empty with non-empty argv[0]")
		}
		if err := validateBinaryPath(p.SecretScanCmd[0], "pre_review.secret_scan_cmd[0]"); err != nil {
			return err
		}
		for i, arg := range p.SecretScanCmd {
			if strings.ContainsRune(arg, 0) {
				return contract.NewRefusal(contract.RefusalConfigInvalid, fmt.Sprintf("pre_review.secret_scan_cmd[%d] contains NUL byte", i))
			}
		}
	}
	if err := requirePositiveIntIfSet(p.SecretScanTimeoutSeconds, "pre_review.secret_scan_timeout_seconds"); err != nil {
		return err
	}
	if p.SecretScanTimeoutSeconds != nil && *p.SecretScanTimeoutSeconds > maxSecretScanTimeoutSeconds {
		return contract.NewRefusal(contract.RefusalConfigInvalid, fmt.Sprintf("pre_review.secret_scan_timeout_seconds must not exceed %d", maxSecretScanTimeoutSeconds))
	}
	seen := make(map[string]bool, len(p.AllowedRoots))
	for i, root := range p.AllowedRoots {
		field := fmt.Sprintf("pre_review.allowed_roots[%d]", i)
		if root == "" || strings.TrimSpace(root) != root || strings.ContainsRune(root, 0) {
			return contract.NewRefusal(contract.RefusalConfigInvalid, field+" must be non-empty without surrounding whitespace or NUL bytes")
		}
		if !filepath.IsAbs(root) || hasParentTraversal(root) || filepath.Clean(root) != root {
			return contract.NewRefusal(contract.RefusalConfigInvalid, field+" must be a clean absolute path without '..'")
		}
		if seen[root] {
			return contract.NewRefusal(contract.RefusalConfigInvalid, field+" duplicates an earlier allowed root")
		}
		seen[root] = true
	}
	return nil
}

// TriggersConfig configures webhook secret references and polling triggers.
type TriggersConfig struct {
	WebhookSecretEnv    string   `toml:"webhook_secret_env"`
	WebhookSecretFile   string   `toml:"webhook_secret_file"`
	Repositories        []string `toml:"repositories"`
	Label               string   `toml:"label"`
	SkipLabels          []string `toml:"skip_labels"`
	AllowedRequesters   []string `toml:"allowed_requesters"`
	AllowDrafts         bool     `toml:"allow_drafts"`
	MaxReviewsPerPass   *int     `toml:"max_reviews_per_pass"`
	MaxRetriesPerHead   *int     `toml:"max_retries_per_head"`
	AutoRefreshApproved bool     `toml:"auto_refresh_approved"`
	RemoveLabelOnPost   bool     `toml:"remove_label_on_post"`
	PollIntervalSeconds *int     `toml:"poll_interval_seconds"`
	ListenAddr          string   `toml:"listen_addr"`
	MaxConcurrent       *int     `toml:"max_concurrent"`
	WebhookMaxBodyBytes *int64   `toml:"webhook_max_body_bytes"`
	DedupMaxEntries     *int     `toml:"dedup_max_entries"`
	CommandPrefix       string   `toml:"command_prefix"`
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
	if cfg.PromptsFile != "" && !filepath.IsAbs(cfg.PromptsFile) {
		cfg.PromptsFile = filepath.Join(filepath.Dir(path), cfg.PromptsFile)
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
	if err := DecodeStrict(data, &cfg, "TOML config"); err != nil {
		return nil, err
	}

	if err := cfg.validate(); err != nil {
		return nil, err
	}
	return &cfg, nil
}

// DecodeStrict decodes TOML into v and refuses unknown keys and keys that
// differ only in case. what names the document in the refusal.
func DecodeStrict(data []byte, v any, what string) error {
	dec := toml.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return contract.WrapRefusal(contract.RefusalConfigInvalid, "parse "+what, err)
	}

	var raw map[string]any
	if err := toml.Unmarshal(data, &raw); err != nil {
		return contract.WrapRefusal(contract.RefusalConfigInvalid, "validate TOML keys", err)
	}
	return checkNoCaseCollidingKeys(raw, "")
}

// ReadOperatorFile reads a non-secret file that the operator controls. It must
// be a regular file, not a symlink, of at most limit bytes. On Unix it must not
// be writable by others and must belong to the current user or root.
func ReadOperatorFile(path string, limit int64) ([]byte, error) {
	refuse := func(detail string, err error) ([]byte, error) {
		return nil, contract.WrapRefusal(contract.RefusalConfigInvalid, fmt.Sprintf("%q %s", path, detail), err)
	}
	before, err := os.Lstat(path)
	if err != nil {
		return refuse("cannot be inspected", err)
	}
	if !before.Mode().IsRegular() {
		return refuse("must be a regular file, not a symlink or directory", nil)
	}
	f, err := os.Open(path)
	if err != nil {
		return refuse("cannot be opened", err)
	}
	defer func() { _ = f.Close() }()
	info, err := f.Stat()
	if err != nil || !os.SameFile(before, info) {
		return refuse("changed while it was opened", err)
	}
	if err := validateOperatorFilePlatform(path, info); err != nil {
		return nil, err
	}
	data, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		return refuse("cannot be read", err)
	}
	if int64(len(data)) > limit {
		return refuse(fmt.Sprintf("exceeds %d bytes", limit), nil)
	}
	return data, nil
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
	if c.Classifier.Primary.APIKeyFile != "" {
		if err := ValidatePrivateFile(c.Classifier.Primary.APIKeyFile); err != nil {
			return err
		}
	}
	if c.Classifier.Failover.APIKeyFile != "" {
		if err := ValidatePrivateFile(c.Classifier.Failover.APIKeyFile); err != nil {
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
	if p := c.PromptsFile; strings.ContainsRune(p, 0) || strings.TrimSpace(p) != p || hasParentTraversal(p) {
		return contract.NewRefusal(contract.RefusalConfigInvalid, "prompts_file must not contain '..' segments, NUL bytes, or surrounding whitespace")
	}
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
	if c.State.Dir != "" {
		if err := validatePrivateFilePath(c.State.Dir, "state.dir"); err != nil {
			return err
		}
	} else if c.StopRule.Enabled {
		return contract.NewRefusal(contract.RefusalConfigInvalid, "stop_rule needs state.dir when enabled")
	}
	if err := c.Triggers.validate(); err != nil {
		return err
	}
	return c.PreReview.validate()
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
		if err := validateEnvVarName(f.TokenEnv, "forge.forgejo.token_env"); err != nil {
			return err
		}
	} else {
		if err := validatePrivateFilePath(f.TokenFile, "forge.forgejo.token_file"); err != nil {
			return err
		}
	}
	if f.LocalBareRepoRoot != "" {
		if err := validatePrivateFilePath(f.LocalBareRepoRoot, "forge.forgejo.local_bare_repo_root"); err != nil {
			return err
		}
		if filepath.Clean(f.LocalBareRepoRoot) != f.LocalBareRepoRoot {
			return contract.NewRefusal(contract.RefusalConfigInvalid, fmt.Sprintf("forge.forgejo.local_bare_repo_root %q must be a clean absolute path", f.LocalBareRepoRoot))
		}
	}
	for i, glob := range f.PrivatePathGlobs {
		if strings.TrimSpace(glob) == "" {
			return contract.NewRefusal(contract.RefusalConfigInvalid, fmt.Sprintf("forge.forgejo.private_path_globs[%d] must not be empty", i))
		}
		if strings.ContainsRune(glob, 0) {
			return contract.NewRefusal(contract.RefusalConfigInvalid, fmt.Sprintf("forge.forgejo.private_path_globs[%d] contains NUL byte", i))
		}
	}
	return nil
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
	if r.Effort != "" && !effortRe.MatchString(r.Effort) {
		return contract.NewRefusal(contract.RefusalConfigInvalid, fmt.Sprintf("%s.effort %q must match %s", prefix, r.Effort, effortRe.String()))
	}
	if r.MaxTokens < 0 || r.MaxTokens > maxReviewerTokens {
		return contract.NewRefusal(contract.RefusalConfigInvalid, fmt.Sprintf("%s.max_tokens must be between 0 and %d", prefix, maxReviewerTokens))
	}
	switch r.Sandbox {
	case "", "none", "bwrap":
	default:
		return contract.NewRefusal(contract.RefusalConfigInvalid, fmt.Sprintf("%s.sandbox %q must be \"none\" or \"bwrap\"", prefix, r.Sandbox))
	}
	switch r.Kind {
	case "direct":
		if r.Sandbox != "" {
			return contract.NewRefusal(contract.RefusalConfigInvalid, fmt.Sprintf("%s.sandbox is not valid for kind \"direct\"", prefix))
		}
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
		if r.MaxTurns < 0 || r.MaxTurns > maxDirectTurns {
			return contract.NewRefusal(contract.RefusalConfigInvalid, fmt.Sprintf("%s.max_turns must be between 0 and %d", prefix, maxDirectTurns))
		}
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
	if err := requirePositiveIntIfSet(p.OrdinaryMaxFiles, "policy.ordinary_max_files"); err != nil {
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
	if p.OrdinaryMaxFiles == nil {
		v := defaultOrdinaryMaxFiles
		p.OrdinaryMaxFiles = &v
	}
	switch p.Stage1Rejection {
	case "":
		p.Stage1Rejection = defaultStage1Rejection
	case "final", "confirm", "confirm_single_important":
	default:
		return contract.NewRefusal(contract.RefusalConfigInvalid, fmt.Sprintf("policy.stage1_rejection %q is invalid", p.Stage1Rejection))
	}
	for i, repo := range p.ForkReviewRepositories {
		if err := validateRepoSlug(repo, fmt.Sprintf("policy.fork_review_repositories[%d]", i)); err != nil {
			return err
		}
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
	if c.Routing.DefaultReviewer != "" {
		if _, ok := c.Reviewers[c.Routing.DefaultReviewer]; !ok {
			return contract.NewRefusal(contract.RefusalConfigInvalid, fmt.Sprintf("routing.default_reviewer references unknown reviewer %q", c.Routing.DefaultReviewer))
		}
	}

	tiers := []struct {
		field      string
		single     string
		chainField string
		chain      []string
	}{
		{"routing.tier_docs", c.Routing.TierDocs, "routing.tier_docs_chain", c.Routing.TierDocsChain},
		{"routing.tier_ordinary", c.Routing.TierOrdinary, "routing.tier_ordinary_chain", c.Routing.TierOrdinaryChain},
		{"routing.tier_protected_stage1", c.Routing.TierProtectedStage1, "routing.tier_protected_stage1_chain", c.Routing.TierProtectedStage1Chain},
		{"routing.tier_protected_stage2", c.Routing.TierProtectedStage2, "routing.tier_protected_stage2_chain", c.Routing.TierProtectedStage2Chain},
	}
	for _, tier := range tiers {
		if tier.single != "" && tier.chain != nil {
			return contract.NewRefusal(contract.RefusalConfigInvalid, fmt.Sprintf("%s and %s cannot both be set", tier.field, tier.chainField))
		}
		if tier.single != "" {
			if _, ok := c.Reviewers[tier.single]; !ok {
				return contract.NewRefusal(contract.RefusalConfigInvalid, fmt.Sprintf("%s references unknown reviewer %q", tier.field, tier.single))
			}
		}
		seen := make(map[string]bool, len(tier.chain))
		for i, name := range tier.chain {
			if strings.TrimSpace(name) == "" {
				return contract.NewRefusal(contract.RefusalConfigInvalid, fmt.Sprintf("%s[%d] must not be empty", tier.chainField, i))
			}
			if _, ok := c.Reviewers[name]; !ok {
				return contract.NewRefusal(contract.RefusalConfigInvalid, fmt.Sprintf("%s[%d] references unknown reviewer %q", tier.chainField, i, name))
			}
			if seen[name] {
				return contract.NewRefusal(contract.RefusalConfigInvalid, fmt.Sprintf("%s[%d] duplicates reviewer %q", tier.chainField, i, name))
			}
			seen[name] = true
		}
	}

	for i, name := range c.Policy.ForkAllowedReviewers {
		rev, ok := c.Reviewers[name]
		if !ok {
			return contract.NewRefusal(contract.RefusalConfigInvalid, fmt.Sprintf("policy.fork_allowed_reviewers[%d] references unknown reviewer %q", i, name))
		}
		if rev.Kind != "direct" && rev.Sandbox != "bwrap" {
			return contract.NewRefusal(contract.RefusalConfigInvalid, fmt.Sprintf("policy.fork_allowed_reviewers[%d] reviewer %q must use kind \"direct\" or sandbox \"bwrap\"", i, name))
		}
	}
	for i, name := range c.Policy.DocsForbidden {
		if _, ok := c.Reviewers[name]; !ok {
			return contract.NewRefusal(contract.RefusalConfigInvalid, fmt.Sprintf("policy.docs_forbidden[%d] references unknown reviewer %q", i, name))
		}
	}

	for _, name := range c.Routing.DocsChain() {
		if slices.Contains(c.Policy.DocsForbidden, name) {
			return contract.NewRefusal(contract.RefusalConfigInvalid, fmt.Sprintf("docs tier reviewer %q is listed in policy.docs_forbidden", name))
		}
	}
	return nil
}

func validateRepoSlug(repo, field string) error {
	if repo == "" || strings.Contains(repo, "..") || !repoSlugRe.MatchString(repo) {
		return contract.NewRefusal(contract.RefusalConfigInvalid, fmt.Sprintf("%s %q must be owner/name without spaces, control characters, or '..'", field, repo))
	}
	_, name, _ := strings.Cut(repo, "/")
	if name == "." {
		return contract.NewRefusal(contract.RefusalConfigInvalid, fmt.Sprintf("%s %q must be owner/name", field, repo))
	}
	return nil
}

func (cl *ClassifierConfig) validate() error {
	switch cl.Mode {
	case "", "off", "shadow", "advise", "escalate_only":
	default:
		return contract.NewRefusal(contract.RefusalConfigInvalid, fmt.Sprintf("classifier.mode %q is invalid", cl.Mode))
	}
	switch cl.Tier.Mode {
	case "", "off", "shadow", "advise", "escalate_only":
	default:
		return contract.NewRefusal(contract.RefusalConfigInvalid, fmt.Sprintf("classifier.tier.mode %q is invalid", cl.Tier.Mode))
	}
	switch cl.Severity.Mode {
	case "", "off", "shadow", "advise":
	default:
		return contract.NewRefusal(contract.RefusalConfigInvalid, fmt.Sprintf("classifier.severity.mode %q is invalid", cl.Severity.Mode))
	}
	if cl.Severity.Enabled != nil && *cl.Severity.Enabled {
		if cl.Severity.Mode != "shadow" && cl.Severity.Mode != "advise" {
			return contract.NewRefusal(contract.RefusalConfigInvalid, "classifier.severity.mode must be 'shadow' or 'advise' when severity.enabled is true")
		}
	} else if cl.Severity.Mode == "shadow" || cl.Severity.Mode == "advise" {
		return contract.NewRefusal(contract.RefusalConfigInvalid, "classifier.severity.enabled must be true when severity.mode is active")
	}

	if cl.PrimaryURL != "" && cl.Primary.URL != "" {
		return contract.NewRefusal(contract.RefusalConfigInvalid, "classifier allows only one of primary_url or primary.url")
	}
	if cl.PrimaryURL != "" {
		if err := validateBaseURL(cl.PrimaryURL, "classifier.primary_url"); err != nil {
			return err
		}
	}
	if cl.Primary.isConfigured() {
		if err := validateClassifierBackend(cl.EffectivePrimary(), "classifier.primary"); err != nil {
			return err
		}
	}
	hasPrimary := cl.PrimaryURL != "" || cl.Primary.URL != ""
	if cl.Failover.isConfigured() {
		if !hasPrimary {
			return contract.NewRefusal(contract.RefusalConfigInvalid, "classifier.failover requires a primary backend")
		}
		if err := validateClassifierBackend(cl.Failover, "classifier.failover"); err != nil {
			return err
		}
	}

	if cl.Mode == "shadow" || cl.Mode == "advise" || cl.Mode == "escalate_only" {
		if !hasPrimary {
			return contract.NewRefusal(contract.RefusalConfigInvalid, "classifier primary URL is required when classifier.mode is active")
		}
		if cl.Threshold == nil {
			v := defaultClassifierThresh
			cl.Threshold = &v
		}
		if cl.MaxStateChars == nil {
			v := defaultClassifierChars
			cl.MaxStateChars = &v
		}
		if cl.TimeoutSeconds == nil {
			v := defaultClassifierTimeout
			cl.TimeoutSeconds = &v
		}
	}
	if (cl.EffectiveTierMode() != "off" || cl.EffectiveSeverityMode() != "off") && !hasPrimary {
		return contract.NewRefusal(contract.RefusalConfigInvalid, "classifier primary URL is required when tier or severity classification is active")
	}

	for _, err := range []error{
		validateThresholdIfSet(cl.Threshold),
		requirePositiveIntIfSet(cl.MaxStateChars, "classifier.max_state_chars"),
		requirePositiveIntIfSet(cl.TimeoutSeconds, "classifier.timeout_seconds"),
		validateThresholdIfSet(cl.Tier.Threshold),
		requirePositiveIntIfSet(cl.Tier.MaxStateChars, "classifier.tier.max_state_chars"),
		validateThresholdIfSet(cl.Severity.Threshold),
		requirePositiveIntIfSet(cl.Severity.MaxStateChars, "classifier.severity.max_state_chars"),
	} {
		if err != nil {
			return err
		}
	}
	return nil
}

func validateClassifierBackend(b ClassifierBackendConfig, field string) error {
	if b.Name != "" && !reviewerNameRe.MatchString(b.Name) {
		return contract.NewRefusal(contract.RefusalConfigInvalid, fmt.Sprintf("%s.name %q must match %s", field, b.Name, reviewerNameRe.String()))
	}
	if err := validateBaseURL(b.URL, field+".url"); err != nil {
		return err
	}
	if b.APIKeyEnv != "" && b.APIKeyFile != "" {
		return contract.NewRefusal(contract.RefusalConfigInvalid, fmt.Sprintf("%s allows only one of api_key_env or api_key_file", field))
	}
	if b.APIKeyEnv != "" {
		if err := validateEnvVarName(b.APIKeyEnv, field+".api_key_env"); err != nil {
			return err
		}
	}
	if b.APIKeyFile != "" {
		if err := validatePrivateFilePath(b.APIKeyFile, field+".api_key_file"); err != nil {
			return err
		}
	}
	if b.HealthPath != "" {
		if err := validateClassifierPath(b.HealthPath, field+".health_path"); err != nil {
			return err
		}
	}
	if b.ClassifyPath != "" {
		if err := validateClassifierPath(b.ClassifyPath, field+".classify_path"); err != nil {
			return err
		}
	}
	if err := requirePositiveIntIfSet(b.MaxQueued, field+".max_queued"); err != nil {
		return err
	}
	if err := requirePositiveIntIfSet(b.HealthTimeoutSec, field+".health_timeout_seconds"); err != nil {
		return err
	}
	if err := requirePositiveIntIfSet(b.TimeoutSeconds, field+".timeout_seconds"); err != nil {
		return err
	}
	if b.CooldownSeconds != nil && *b.CooldownSeconds < 0 {
		return contract.NewRefusal(contract.RefusalConfigInvalid, fmt.Sprintf("%s.cooldown_seconds must be non-negative", field))
	}
	return nil
}

func validateClassifierPath(p, field string) error {
	if !strings.HasPrefix(p, "/") || strings.ContainsAny(p, "?#") {
		return contract.NewRefusal(contract.RefusalConfigInvalid, fmt.Sprintf("%s must start with '/' and omit query/fragment", field))
	}
	for i := range len(p) {
		if p[i] <= 0x20 || p[i] == 0x7f {
			return contract.NewRefusal(contract.RefusalConfigInvalid, fmt.Sprintf("%s must not contain whitespace or control characters", field))
		}
	}
	if slices.Contains(strings.Split(p, "/"), "..") {
		return contract.NewRefusal(contract.RefusalConfigInvalid, fmt.Sprintf("%s must not contain '..' segments", field))
	}
	return nil
}

func (s StopRuleConfig) validate() error {
	if s.Enabled && (s.MaxRejections < 1 || s.MaxRejections > stoprule.MaxMaxRejections) {
		return contract.NewRefusal(contract.RefusalConfigInvalid, fmt.Sprintf("stop_rule.max_rejections must be between 1 and %d when enabled", stoprule.MaxMaxRejections))
	}
	return nil
}

func (t *TriggersConfig) validate() error {
	if t.WebhookSecretEnv != "" && t.WebhookSecretFile != "" {
		return contract.NewRefusal(contract.RefusalConfigInvalid, "triggers allows only one of webhook_secret_env or webhook_secret_file")
	}
	if t.WebhookSecretEnv != "" {
		if isInlinePEM(t.WebhookSecretEnv) {
			return contract.NewRefusal(contract.RefusalAppKeyInvalid, "triggers.webhook_secret_env must not contain inline key material")
		}
		if err := validateEnvVarName(t.WebhookSecretEnv, "triggers.webhook_secret_env"); err != nil {
			return err
		}
	}
	if t.WebhookSecretFile != "" {
		if err := validatePrivateFilePath(t.WebhookSecretFile, "triggers.webhook_secret_file"); err != nil {
			return err
		}
	}
	if len(t.Repositories) > maxPollRepositories {
		return contract.NewRefusal(contract.RefusalConfigInvalid, fmt.Sprintf("triggers.repositories exceeds maximum of %d", maxPollRepositories))
	}
	seenRepos := make(map[string]bool, len(t.Repositories))
	for i, repo := range t.Repositories {
		field := fmt.Sprintf("triggers.repositories[%d]", i)
		if err := validateRepoSlug(repo, field); err != nil {
			return err
		}
		key := strings.ToLower(repo)
		if seenRepos[key] {
			return contract.NewRefusal(contract.RefusalConfigInvalid, fmt.Sprintf("duplicate repository %q in triggers.repositories", repo))
		}
		seenRepos[key] = true
	}
	if t.Label != "" {
		if err := validateTriggerLabel(t.Label, "triggers.label"); err != nil {
			return err
		}
	}
	if len(t.SkipLabels) > maxSkipLabels {
		return contract.NewRefusal(contract.RefusalConfigInvalid, fmt.Sprintf("triggers.skip_labels exceeds maximum of %d", maxSkipLabels))
	}
	seenSkip := make(map[string]bool, len(t.SkipLabels))
	for i, lbl := range t.SkipLabels {
		if err := validateTriggerLabel(lbl, fmt.Sprintf("triggers.skip_labels[%d]", i)); err != nil {
			return err
		}
		if seenSkip[lbl] {
			return contract.NewRefusal(contract.RefusalConfigInvalid, fmt.Sprintf("duplicate label %q in triggers.skip_labels", lbl))
		}
		if t.Label != "" && lbl == t.Label {
			return contract.NewRefusal(contract.RefusalConfigInvalid, fmt.Sprintf("triggers.skip_labels[%d] must not equal triggers.label %q", i, t.Label))
		}
		seenSkip[lbl] = true
	}
	seenActors := make(map[string]bool, len(t.AllowedRequesters))
	for i, actor := range t.AllowedRequesters {
		if actor == "" || strings.TrimSpace(actor) != actor || !identityRe.MatchString(actor) {
			return contract.NewRefusal(contract.RefusalConfigInvalid, fmt.Sprintf("triggers.allowed_requesters[%d] %q is not a valid identity", i, actor))
		}
		key := strings.ToLower(actor)
		if seenActors[key] {
			return contract.NewRefusal(contract.RefusalConfigInvalid, fmt.Sprintf("duplicate requester %q in triggers.allowed_requesters", actor))
		}
		seenActors[key] = true
	}
	if t.MaxReviewsPerPass == nil {
		v := defaultMaxReviewsPerPass
		t.MaxReviewsPerPass = &v
	} else if err := requirePositiveIntIfSet(t.MaxReviewsPerPass, "triggers.max_reviews_per_pass"); err != nil {
		return err
	}
	if t.MaxRetriesPerHead == nil {
		v := defaultMaxRetriesPerHead
		t.MaxRetriesPerHead = &v
	} else if err := requirePositiveIntIfSet(t.MaxRetriesPerHead, "triggers.max_retries_per_head"); err != nil {
		return err
	}
	if t.PollIntervalSeconds == nil {
		v := defaultPollIntervalSec
		t.PollIntervalSeconds = &v
	} else if err := requirePositiveIntIfSet(t.PollIntervalSeconds, "triggers.poll_interval_seconds"); err != nil {
		return err
	}
	if t.ListenAddr == "" {
		t.ListenAddr = defaultWebhookListenAddr
	} else if err := validateListenAddr(t.ListenAddr, "triggers.listen_addr"); err != nil {
		return err
	}
	if t.MaxConcurrent == nil {
		v := defaultWebhookMaxConcurrent
		t.MaxConcurrent = &v
	} else if *t.MaxConcurrent < 1 || *t.MaxConcurrent > maxWebhookMaxConcurrent {
		return contract.NewRefusal(contract.RefusalConfigInvalid, fmt.Sprintf("triggers.max_concurrent must be between 1 and %d", maxWebhookMaxConcurrent))
	}
	if t.WebhookMaxBodyBytes == nil {
		v := defaultWebhookMaxBodyBytes
		t.WebhookMaxBodyBytes = &v
	} else if *t.WebhookMaxBodyBytes < minWebhookMaxBodyBytes || *t.WebhookMaxBodyBytes > maxWebhookMaxBodyBytes {
		return contract.NewRefusal(contract.RefusalConfigInvalid, fmt.Sprintf("triggers.webhook_max_body_bytes must be between %d and %d", minWebhookMaxBodyBytes, maxWebhookMaxBodyBytes))
	}
	if t.DedupMaxEntries == nil {
		v := defaultWebhookDedupMaxEntries
		t.DedupMaxEntries = &v
	} else if *t.DedupMaxEntries < minWebhookDedupMaxEntries || *t.DedupMaxEntries > maxWebhookDedupMaxEntries {
		return contract.NewRefusal(contract.RefusalConfigInvalid, fmt.Sprintf("triggers.dedup_max_entries must be between %d and %d", minWebhookDedupMaxEntries, maxWebhookDedupMaxEntries))
	}
	if t.CommandPrefix != "" {
		if err := validateCommandPrefix(t.CommandPrefix, "triggers.command_prefix"); err != nil {
			return err
		}
	}
	return nil
}

func validateTriggerLabel(label, field string) error {
	if label == "" || strings.TrimSpace(label) != label || len(label) > maxTriggerLabelLen {
		return contract.NewRefusal(contract.RefusalConfigInvalid, fmt.Sprintf("%s must be 1-%d characters without surrounding whitespace", field, maxTriggerLabelLen))
	}
	for i := range len(label) {
		if label[i] < 0x20 || label[i] == 0x7f {
			return contract.NewRefusal(contract.RefusalConfigInvalid, fmt.Sprintf("%s must not contain control characters", field))
		}
	}
	return nil
}

func validateListenAddr(addr, field string) error {
	if strings.TrimSpace(addr) != addr {
		return contract.NewRefusal(contract.RefusalConfigInvalid, fmt.Sprintf("%s must not have surrounding whitespace", field))
	}
	for i := range len(addr) {
		c := addr[i]
		if c < 0x20 || c == 0x7f {
			return contract.NewRefusal(contract.RefusalConfigInvalid, fmt.Sprintf("%s must not contain control characters", field))
		}
	}
	_, portStr, err := net.SplitHostPort(addr)
	if err != nil {
		return contract.WrapRefusal(contract.RefusalConfigInvalid, fmt.Sprintf("%s must be a valid host:port", field), err)
	}
	if len(portStr) == 0 {
		return contract.NewRefusal(contract.RefusalConfigInvalid, fmt.Sprintf("%s port must be between 1 and 65535", field))
	}
	for i := range len(portStr) {
		if portStr[i] < '0' || portStr[i] > '9' {
			return contract.NewRefusal(contract.RefusalConfigInvalid, fmt.Sprintf("%s port must be between 1 and 65535", field))
		}
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 1 || port > 65535 {
		return contract.NewRefusal(contract.RefusalConfigInvalid, fmt.Sprintf("%s port must be between 1 and 65535", field))
	}
	return nil
}

func validateCommandPrefix(prefix, field string) error {
	if len(prefix) < 2 || len(prefix) > maxCommandPrefixLen || !strings.HasPrefix(prefix, "/") {
		return contract.NewRefusal(contract.RefusalConfigInvalid, fmt.Sprintf("%s must start with '/' and be 2-%d characters", field, maxCommandPrefixLen))
	}
	for i := range len(prefix) {
		c := prefix[i]
		if c <= 0x20 || c == 0x7f {
			return contract.NewRefusal(contract.RefusalConfigInvalid, fmt.Sprintf("%s must not contain whitespace or control characters", field))
		}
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
