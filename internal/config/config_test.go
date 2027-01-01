package config

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/mikomiel/review-guard/internal/contract"
)

const minimalValidTOML = `
[forge.github]
enabled = true
app_id = 123
installation_id = 456
identity = "my-reviewer[bot]"
private_key_env = "GITHUB_APP_PRIVATE_KEY"

[reviewers.primary]
kind = "direct"
api_family = "openai"
base_url = "https://api.openai.com/v1"
model = "gpt-5"
api_key_env = "OPENAI_API_KEY"

[routing]
default_reviewer = "primary"
`

func assertRefusal(t *testing.T, err error, want contract.RefusalCode) {
	t.Helper()
	if err == nil {
		t.Fatalf("err = nil, want refusal %s", want)
	}
	ref, ok := errors.AsType[*contract.RefusalError](err)
	if !ok {
		t.Fatalf("err = %T (%v), want *contract.RefusalError(%s)", err, err, want)
	}
	if ref.Code != want {
		t.Fatalf("refusal code = %s, want %s (detail: %s)", ref.Code, want, ref.Error())
	}
}

func TestParseValidConfigs(t *testing.T) {
	t.Parallel()

	absKey := filepath.Join(t.TempDir(), "app.pem")
	absBin := filepath.Join(t.TempDir(), "reviewer-bin")

	tests := []struct {
		name  string
		toml  string
		check func(t *testing.T, cfg *Config)
	}{
		{
			name: "minimal github direct config applies defaults",
			toml: minimalValidTOML,
			check: func(t *testing.T, cfg *Config) {
				if cfg.Forge.GitHub.APIBaseURL != "https://api.github.com" {
					t.Fatalf("APIBaseURL = %q, want default", cfg.Forge.GitHub.APIBaseURL)
				}
				if cfg.Forge.GitHub.GitRemoteBase != "https://github.com" {
					t.Fatalf("GitRemoteBase = %q, want default", cfg.Forge.GitHub.GitRemoteBase)
				}
				if cfg.Reviewers["primary"].MaxTurns != 20 {
					t.Fatalf("MaxTurns = %d, want 20", cfg.Reviewers["primary"].MaxTurns)
				}
				if *cfg.Policy.MaxDiffBytes != 2<<20 {
					t.Fatalf("MaxDiffBytes = %d, want %d", *cfg.Policy.MaxDiffBytes, 2<<20)
				}
				if *cfg.Policy.OrdinaryMaxFiles != 25 {
					t.Fatalf("OrdinaryMaxFiles = %d, want 25", *cfg.Policy.OrdinaryMaxFiles)
				}
				if cfg.Policy.Stage1Rejection != "final" {
					t.Fatalf("Stage1Rejection = %q, want final", cfg.Policy.Stage1Rejection)
				}
				if *cfg.Policy.FirstProgressTimeoutSeconds != 180 {
					t.Fatalf("FirstProgressTimeoutSeconds = %d, want 180", *cfg.Policy.FirstProgressTimeoutSeconds)
				}
			},
		},
		{
			name: "effort max_tokens chains ordinary_max_files stage1_rejection and fork repos",
			toml: `
[reviewers.fast]
kind = "direct"
api_family = "openai"
base_url = "https://api.openai.com/v1"
model = "gpt-5-mini"
api_key_env = "OPENAI_API_KEY"
effort = "xhigh"
max_tokens = 1000000

[reviewers.deep]
kind = "direct"
api_family = "anthropic"
base_url = "https://api.anthropic.com"
model = "claude-sonnet-4-5"
api_key_env = "ANTHROPIC_API_KEY"
effort = "max"
max_tokens = 16384

[routing]
default_reviewer = "fast"
tier_docs_chain = ["fast"]
tier_ordinary_chain = ["fast", "deep"]
tier_protected_stage1_chain = ["fast"]
tier_protected_stage2_chain = ["deep", "fast"]

[policy]
ordinary_max_files = 12
stage1_rejection = "confirm_single_important"
fork_review_repositories = ["example-org/example-repo"]
docs_forbidden = ["deep"]
`,
			check: func(t *testing.T, cfg *Config) {
				if cfg.Reviewers["fast"].Effort != "xhigh" || cfg.Reviewers["fast"].MaxTokens != 1_000_000 {
					t.Fatalf("fast effort/max_tokens = %+v", cfg.Reviewers["fast"])
				}
				if cfg.Reviewers["deep"].Effort != "max" {
					t.Fatalf("deep effort = %q, want max", cfg.Reviewers["deep"].Effort)
				}
				if *cfg.Policy.OrdinaryMaxFiles != 12 {
					t.Fatalf("OrdinaryMaxFiles = %d, want 12", *cfg.Policy.OrdinaryMaxFiles)
				}
				if cfg.Policy.Stage1Rejection != "confirm_single_important" {
					t.Fatalf("Stage1Rejection = %q", cfg.Policy.Stage1Rejection)
				}
				ord := cfg.Routing.OrdinaryChain()
				if len(ord) != 2 || ord[0] != "fast" || ord[1] != "deep" {
					t.Fatalf("OrdinaryChain = %+v, want [fast deep]", ord)
				}
				ord[0] = "mutated"
				if cfg.Routing.OrdinaryChain()[0] != "fast" {
					t.Fatalf("OrdinaryChain did not return a cloned slice")
				}
				s2 := cfg.Routing.ProtectedStage2Chain()
				if len(s2) != 2 || s2[0] != "deep" || s2[1] != "fast" {
					t.Fatalf("ProtectedStage2Chain = %+v, want [deep fast]", s2)
				}
				empty := (RoutingConfig{}).DocsChain()
				if empty != nil {
					t.Fatalf("empty DocsChain = %#v, want nil", empty)
				}
			},
		},
		{
			name: "private_key_file parses purely without touching disk",
			toml: `
[forge.github]
app_id = 1
installation_id = 2
identity = "my-reviewer[bot]"
private_key_file = '` + absKey + `'

[reviewers.primary]
kind = "direct"
api_family = "anthropic"
base_url = "https://api.anthropic.com"
model = "claude-sonnet-4-5"
api_key_env = "ANTHROPIC_API_KEY"
max_turns = 100
`,
		},
		{
			name: "private_key_cmd and loopback URLs",
			toml: `
[forge.github]
app_id = 1
installation_id = 2
identity = "my-reviewer[bot]"
private_key_cmd = ["cat-key", "--profile", "ci"]
api_base_url = "http://127.0.0.1:8080/api/v3"
git_remote_base = "http://localhost:3000"

[reviewers.local_v6]
kind = "direct"
api_family = "openai"
base_url = "http://[::1]:8081/v1"
model = "local-model"
api_key_env = "LOCAL_API_KEY"
`,
		},
		{
			name: "forgejo-only config with cli adapters",
			toml: `
[forge.forgejo]
enabled = true
base_url = "https://forge.example.test"
identity = "review-bot"
token_env = "FORGEJO_TOKEN"
local_bare_repo_root = '` + filepath.Dir(absBin) + `'
private_path_globs = ["secrets/**", "*.env"]

[reviewers.pi_rev]
kind = "pi"

[reviewers.vibe_rev]
kind = "vibe"

[reviewers.claude_rev]
kind = "claude"
binary = "claude"

[reviewers.codex_rev]
kind = "codex"
binary = "codex"

[reviewers.cmd_rev]
kind = "command"
binary = '` + absBin + `'
args = ["--json"]

[routing]
default_reviewer = "cmd_rev"

[classifier]
mode = "shadow"
primary_url = "https://classifier.example.test/score"
threshold = 0.75

[stop_rule]
enabled = true
max_rejections = 2

[state]
dir = "/var/lib/review-guard/state"
`,
		},
		{
			name: "stop_rule at the limit with a state dir",
			toml: minimalValidTOML + "\n[stop_rule]\nenabled = true\nmax_rejections = 999\n[state]\ndir = \"/var/lib/review-guard/state\"\n",
		},
		{
			name: "docs_forbidden allows distinct tier_docs reviewer",
			toml: `
[reviewers.docs]
kind = "direct"
api_family = "openai"
base_url = "https://api.openai.com/v1"
model = "gpt-5-mini"
api_key_env = "OPENAI_API_KEY"

[reviewers.deep]
kind = "direct"
api_family = "anthropic"
base_url = "https://api.anthropic.com"
model = "claude-sonnet-4-5"
api_key_env = "ANTHROPIC_API_KEY"

[routing]
default_reviewer = "deep"
tier_docs = "docs"
tier_ordinary = "deep"

[policy]
docs_forbidden = ["deep"]
`,
		},
		{
			name: "disabled github section is ignored",
			toml: `
[forge.github]
enabled = false

[reviewers.primary]
kind = "claude"
`,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			cfg, err := Parse([]byte(tc.toml))
			if err != nil {
				t.Fatalf("Parse() unexpected error: %v", err)
			}
			if tc.check != nil {
				tc.check(t, cfg)
			}
		})
	}
}

func TestParseInvalidConfigs(t *testing.T) {
	t.Parallel()

	fakePEM := "-----" + "BEGIN " + "PRIVATE KEY-----"
	fakeSK := "sk" + "-example-not-real"
	relKey := filepath.Join("relative", "key.pem")
	traversalKey := t.TempDir() + string(os.PathSeparator) + ".." + string(os.PathSeparator) + "escape.pem"

	tests := []struct {
		name string
		toml string
		want contract.RefusalCode
	}{
		{
			name: "unknown top-level field",
			toml: minimalValidTOML + "\nextra_field = true\n",
			want: contract.RefusalConfigInvalid,
		},
		{
			name: "unknown inline api_key rejected",
			toml: strings.Replace(minimalValidTOML, `api_key_env = "OPENAI_API_KEY"`, `api_key = "`+fakeSK+`"`, 1),
			want: contract.RefusalConfigInvalid,
		},
		{
			name: "trailing tokens rejected",
			toml: minimalValidTOML + "\n[routing] trailing\n",
			want: contract.RefusalConfigInvalid,
		},
		{
			name: "case-insensitive duplicate reviewer names",
			toml: minimalValidTOML + `
[reviewers.Primary]
kind = "claude"
`,
			want: contract.RefusalConfigInvalid,
		},
		{
			name: "case-colliding struct keys",
			toml: strings.Replace(minimalValidTOML, "app_id = 123", "app_id = 123\nAPP_ID = 999", 1),
			want: contract.RefusalConfigInvalid,
		},
		{
			name: "invalid reviewer name syntax",
			toml: strings.ReplaceAll(minimalValidTOML, "primary", "Bad.Name"),
			want: contract.RefusalConfigInvalid,
		},
		{
			name: "missing reviewers section",
			toml: `
[forge.github]
enabled = false
`,
			want: contract.RefusalConfigInvalid,
		},
		{
			name: "missing github key source",
			toml: strings.Replace(minimalValidTOML, `private_key_env = "GITHUB_APP_PRIVATE_KEY"`+"\n", "", 1),
			want: contract.RefusalAppConfigMissing,
		},
		{
			name: "multiple github key sources",
			toml: strings.Replace(
				minimalValidTOML,
				`private_key_env = "GITHUB_APP_PRIVATE_KEY"`,
				"private_key_env = \"GITHUB_APP_PRIVATE_KEY\"\nprivate_key_file = '/var/lib/review-guard/key.pem'",
				1,
			),
			want: contract.RefusalConfigInvalid,
		},
		{
			name: "empty private_key_cmd slice",
			toml: strings.Replace(minimalValidTOML, `private_key_env = "GITHUB_APP_PRIVATE_KEY"`, `private_key_cmd = []`, 1),
			want: contract.RefusalConfigInvalid,
		},
		{
			name: "inline PEM in private_key_file",
			toml: strings.Replace(minimalValidTOML, `private_key_env = "GITHUB_APP_PRIVATE_KEY"`, `private_key_file = "`+fakePEM+`"`, 1),
			want: contract.RefusalAppKeyInvalid,
		},
		{
			name: "inline PEM in private_key_env",
			toml: strings.Replace(minimalValidTOML, `private_key_env = "GITHUB_APP_PRIVATE_KEY"`, `private_key_env = "`+fakePEM+`"`, 1),
			want: contract.RefusalAppKeyInvalid,
		},
		{
			name: "inline PEM in private_key_cmd",
			toml: strings.Replace(minimalValidTOML, `private_key_env = "GITHUB_APP_PRIVATE_KEY"`, `private_key_cmd = ["echo", "`+fakePEM+`"]`, 1),
			want: contract.RefusalAppKeyInvalid,
		},
		{
			name: "token-like value in api_key_env",
			toml: strings.Replace(minimalValidTOML, `api_key_env = "OPENAI_API_KEY"`, `api_key_env = "`+fakeSK+`"`, 1),
			want: contract.RefusalConfigInvalid,
		},
		{
			name: "relative private_key_file rejected",
			toml: strings.Replace(minimalValidTOML, `private_key_env = "GITHUB_APP_PRIVATE_KEY"`, `private_key_file = '`+relKey+`'`, 1),
			want: contract.RefusalAppConfigUnsafe,
		},
		{
			name: "parent traversal private_key_file rejected",
			toml: strings.Replace(minimalValidTOML, `private_key_env = "GITHUB_APP_PRIVATE_KEY"`, `private_key_file = '`+traversalKey+`'`, 1),
			want: contract.RefusalAppConfigUnsafe,
		},
		{
			name: "non-positive app_id",
			toml: strings.Replace(minimalValidTOML, "app_id = 123", "app_id = 0", 1),
			want: contract.RefusalConfigInvalid,
		},
		{
			name: "invalid github identity",
			toml: strings.Replace(minimalValidTOML, `identity = "my-reviewer[bot]"`, `identity = "bad identity!"`, 1),
			want: contract.RefusalAppIdentityInvalid,
		},
		{
			name: "non-https non-loopback reviewer base_url",
			toml: strings.Replace(minimalValidTOML, `https://api.openai.com/v1`, `http://example.test/v1`, 1),
			want: contract.RefusalConfigInvalid,
		},
		{
			name: "base_url with userinfo",
			toml: strings.Replace(minimalValidTOML, `https://api.openai.com/v1`, `https://user:pass@example.test/v1`, 1),
			want: contract.RefusalConfigInvalid,
		},
		{
			name: "base_url with fragment",
			toml: strings.Replace(minimalValidTOML, `https://api.openai.com/v1`, `https://example.test/v1#frag`, 1),
			want: contract.RefusalConfigInvalid,
		},
		{
			name: "invalid reviewer kind",
			toml: strings.Replace(minimalValidTOML, `kind = "direct"`, `kind = "magic"`, 1),
			want: contract.RefusalConfigInvalid,
		},
		{
			name: "invalid direct api_family",
			toml: strings.Replace(minimalValidTOML, `api_family = "openai"`, `api_family = "other"`, 1),
			want: contract.RefusalConfigInvalid,
		},
		{
			name: "direct max_turns out of range",
			toml: strings.Replace(minimalValidTOML, `api_key_env = "OPENAI_API_KEY"`, "api_key_env = \"OPENAI_API_KEY\"\nmax_turns = 101", 1),
			want: contract.RefusalConfigInvalid,
		},
		{
			name: "command reviewer missing binary",
			toml: `
[reviewers.cmd]
kind = "command"
`,
			want: contract.RefusalConfigInvalid,
		},
		{
			name: "command reviewer shell metacharacters in binary",
			toml: `
[reviewers.cmd]
kind = "command"
binary = "sh;id"
`,
			want: contract.RefusalConfigInvalid,
		},
		{
			name: "command reviewer relative path binary",
			toml: `
[reviewers.cmd]
kind = "command"
binary = "./bin/reviewer"
`,
			want: contract.RefusalConfigInvalid,
		},
		{
			name: "unknown reviewer in routing.tier_protected_stage2",
			toml: minimalValidTOML + `tier_protected_stage2 = "missing"` + "\n",
			want: contract.RefusalConfigInvalid,
		},
		{
			name: "unknown reviewer in policy.fork_allowed_reviewers",
			toml: minimalValidTOML + "\n[policy]\nfork_allowed_reviewers = [\"missing\"]\n",
			want: contract.RefusalConfigInvalid,
		},
		{
			name: "docs_forbidden violates explicit tier_docs",
			toml: minimalValidTOML + "tier_docs = \"primary\"\n\n[policy]\ndocs_forbidden = [\"primary\"]\n",
			want: contract.RefusalConfigInvalid,
		},
		{
			name: "docs_forbidden violates implicit default_reviewer docs fallback",
			toml: minimalValidTOML + "\n[policy]\ndocs_forbidden = [\"primary\"]\n",
			want: contract.RefusalConfigInvalid,
		},
		{
			name: "explicit zero timeout rejected",
			toml: minimalValidTOML + "\n[policy]\ntimeout_seconds = 0\n",
			want: contract.RefusalConfigInvalid,
		},
		{
			name: "first_progress_timeout_seconds > timeout_seconds",
			toml: minimalValidTOML + "\n[policy]\ntimeout_seconds = 30\nfirst_progress_timeout_seconds = 31\n",
			want: contract.RefusalConfigInvalid,
		},
		{
			name: "idle_timeout_seconds > timeout_seconds",
			toml: minimalValidTOML + "\n[policy]\ntimeout_seconds = 30\nidle_timeout_seconds = 31\n",
			want: contract.RefusalConfigInvalid,
		},
		{
			name: "step_timeout_seconds > budget_seconds",
			toml: minimalValidTOML + "\n[policy]\nbudget_seconds = 60\nstep_timeout_seconds = 61\n",
			want: contract.RefusalConfigInvalid,
		},
		{
			name: "fallback_margin_seconds >= budget_seconds",
			toml: minimalValidTOML + "\n[policy]\nbudget_seconds = 60\nfallback_margin_seconds = 60\n",
			want: contract.RefusalConfigInvalid,
		},
		{
			name: "budget_seconds = 1 without fallback_margin_seconds",
			toml: minimalValidTOML + "\n[policy]\nbudget_seconds = 1\n",
			want: contract.RefusalConfigInvalid,
		},
		{
			name: "ordinary_max_diff_bytes > max_diff_bytes",
			toml: minimalValidTOML + "\n[policy]\nmax_diff_bytes = 100\nordinary_max_diff_bytes = 101\n",
			want: contract.RefusalConfigInvalid,
		},
		{
			name: "invalid classifier mode",
			toml: minimalValidTOML + "\n[classifier]\nmode = \"auto\"\n",
			want: contract.RefusalConfigInvalid,
		},
		{
			name: "active classifier missing primary_url",
			toml: minimalValidTOML + "\n[classifier]\nmode = \"escalate_only\"\n",
			want: contract.RefusalConfigInvalid,
		},
		{
			name: "classifier threshold out of range",
			toml: minimalValidTOML + "\n[classifier]\nmode = \"shadow\"\nprimary_url = \"https://example.test\"\nthreshold = 1.1\n",
			want: contract.RefusalConfigInvalid,
		},
		{
			name: "stop_rule enabled with zero max_rejections",
			toml: minimalValidTOML + "\n[stop_rule]\nenabled = true\nmax_rejections = 0\n",
			want: contract.RefusalConfigInvalid,
		},
		{
			name: "stop_rule max_rejections over the limit",
			toml: minimalValidTOML + "\n[stop_rule]\nenabled = true\nmax_rejections = 1000\n[state]\ndir = '/var/lib/review-guard/state'\n",
			want: contract.RefusalConfigInvalid,
		},
		{
			name: "stop_rule enabled without state dir",
			toml: minimalValidTOML + "\n[stop_rule]\nenabled = true\nmax_rejections = 3\n",
			want: contract.RefusalConfigInvalid,
		},
		{
			name: "relative state dir",
			toml: minimalValidTOML + "\n[state]\ndir = \"state\"\n",
			want: contract.RefusalAppConfigUnsafe,
		},
		{
			name: "triggers with both secret env and file",
			toml: minimalValidTOML + "\n[triggers]\nwebhook_secret_env = \"HOOK_SECRET\"\nwebhook_secret_file = '/var/lib/review-guard/hook'\n",
			want: contract.RefusalConfigInvalid,
		},
		{
			name: "triggers invalid repo slug",
			toml: minimalValidTOML + "\n[triggers]\nrepositories = [\"not-a-slug\"]\n",
			want: contract.RefusalConfigInvalid,
		},
		{
			name: "triggers duplicate repo slug",
			toml: minimalValidTOML + "\n[triggers]\nrepositories = [\"example-org/repo\", \"EXAMPLE-ORG/REPO\"]\n",
			want: contract.RefusalConfigInvalid,
		},
		{
			name: "triggers label surrounding whitespace",
			toml: minimalValidTOML + "\n[triggers]\nlabel = \" review-guard \"\n",
			want: contract.RefusalConfigInvalid,
		},
		{
			name: "triggers duplicate allowed requester",
			toml: minimalValidTOML + "\n[triggers]\nallowed_requesters = [\"alice\", \"ALICE\"]\n",
			want: contract.RefusalConfigInvalid,
		},
		{
			name: "triggers zero max_reviews_per_pass",
			toml: minimalValidTOML + "\n[triggers]\nmax_reviews_per_pass = 0\n",
			want: contract.RefusalConfigInvalid,
		},
		{
			name: "triggers zero max_retries_per_head",
			toml: minimalValidTOML + "\n[triggers]\nmax_retries_per_head = 0\n",
			want: contract.RefusalConfigInvalid,
		},
		{
			name: "triggers zero poll_interval_seconds",
			toml: minimalValidTOML + "\n[triggers]\npoll_interval_seconds = 0\n",
			want: contract.RefusalConfigInvalid,
		},
		{
			name: "forgejo missing token source",
			toml: minimalValidTOML + "\n[forge.forgejo]\nbase_url = \"https://forge.example.test\"\nidentity = \"bot\"\n",
			want: contract.RefusalAppConfigMissing,
		},
		{
			name: "forgejo both token sources",
			toml: minimalValidTOML + "\n[forge.forgejo]\nbase_url = \"https://forge.example.test\"\nidentity = \"bot\"\ntoken_env = \"TOK\"\ntoken_file = '/var/lib/review-guard/tok'\n",
			want: contract.RefusalConfigInvalid,
		},
		{
			name: "forgejo relative local_bare_repo_root",
			toml: minimalValidTOML + "\n[forge.forgejo]\nbase_url = \"https://forge.example.test\"\nidentity = \"bot\"\ntoken_env = \"TOK\"\nlocal_bare_repo_root = \"repos/bare\"\n",
			want: contract.RefusalAppConfigUnsafe,
		},
		{
			name: "forgejo parent traversal local_bare_repo_root",
			toml: minimalValidTOML + "\n[forge.forgejo]\nbase_url = \"https://forge.example.test\"\nidentity = \"bot\"\ntoken_env = \"TOK\"\nlocal_bare_repo_root = '/var/lib/../repos'\n",
			want: contract.RefusalAppConfigUnsafe,
		},
		{
			name: "forgejo unclean local_bare_repo_root",
			toml: minimalValidTOML + "\n[forge.forgejo]\nbase_url = \"https://forge.example.test\"\nidentity = \"bot\"\ntoken_env = \"TOK\"\nlocal_bare_repo_root = '" + filepath.Join(t.TempDir(), "bare") + string(filepath.Separator) + "'\n",
			want: contract.RefusalConfigInvalid,
		},
		{
			name: "forgejo empty private_path_glob",
			toml: minimalValidTOML + "\n[forge.forgejo]\nbase_url = \"https://forge.example.test\"\nidentity = \"bot\"\ntoken_env = \"TOK\"\nprivate_path_globs = [\"  \"]\n",
			want: contract.RefusalConfigInvalid,
		},
		{
			name: "forgejo NUL private_path_glob",
			toml: minimalValidTOML + "\n[forge.forgejo]\nbase_url = \"https://forge.example.test\"\nidentity = \"bot\"\ntoken_env = \"TOK\"\nprivate_path_globs = [\"bad\\u0000glob\"]\n",
			want: contract.RefusalConfigInvalid,
		},
		{
			name: "oversized config rejected",
			toml: minimalValidTOML + "\n# " + strings.Repeat("a", MaxConfigBytes),
			want: contract.RefusalConfigInvalid,
		},
		{
			name: "invalid reviewer effort uppercase",
			toml: strings.Replace(minimalValidTOML, `api_key_env = "OPENAI_API_KEY"`, "api_key_env = \"OPENAI_API_KEY\"\neffort = \"High\"", 1),
			want: contract.RefusalConfigInvalid,
		},
		{
			name: "invalid reviewer effort space",
			toml: strings.Replace(minimalValidTOML, `api_key_env = "OPENAI_API_KEY"`, "api_key_env = \"OPENAI_API_KEY\"\neffort = \"very high\"", 1),
			want: contract.RefusalConfigInvalid,
		},
		{
			name: "invalid reviewer effort metachar",
			toml: strings.Replace(minimalValidTOML, `api_key_env = "OPENAI_API_KEY"`, "api_key_env = \"OPENAI_API_KEY\"\neffort = \"high;id\"", 1),
			want: contract.RefusalConfigInvalid,
		},
		{
			name: "invalid reviewer effort too long",
			toml: strings.Replace(minimalValidTOML, `api_key_env = "OPENAI_API_KEY"`, "api_key_env = \"OPENAI_API_KEY\"\neffort = \""+strings.Repeat("a", 33)+"\"", 1),
			want: contract.RefusalConfigInvalid,
		},
		{
			name: "negative reviewer max_tokens",
			toml: strings.Replace(minimalValidTOML, `api_key_env = "OPENAI_API_KEY"`, "api_key_env = \"OPENAI_API_KEY\"\nmax_tokens = -1", 1),
			want: contract.RefusalConfigInvalid,
		},
		{
			name: "reviewer max_tokens above cap",
			toml: strings.Replace(minimalValidTOML, `api_key_env = "OPENAI_API_KEY"`, "api_key_env = \"OPENAI_API_KEY\"\nmax_tokens = 1000001", 1),
			want: contract.RefusalConfigInvalid,
		},
		{
			name: "zero ordinary_max_files",
			toml: minimalValidTOML + "\n[policy]\nordinary_max_files = 0\n",
			want: contract.RefusalConfigInvalid,
		},
		{
			name: "invalid stage1_rejection",
			toml: minimalValidTOML + "\n[policy]\nstage1_rejection = \"maybe\"\n",
			want: contract.RefusalConfigInvalid,
		},
		{
			name: "fork_review_repositories missing slash",
			toml: minimalValidTOML + "\n[policy]\nfork_review_repositories = [\"example-repo\"]\n",
			want: contract.RefusalConfigInvalid,
		},
		{
			name: "fork_review_repositories with dotdot",
			toml: minimalValidTOML + "\n[policy]\nfork_review_repositories = [\"example-org/../repo\"]\n",
			want: contract.RefusalConfigInvalid,
		},
		{
			name: "fork_review_repositories with space",
			toml: minimalValidTOML + "\n[policy]\nfork_review_repositories = [\"example-org/my repo\"]\n",
			want: contract.RefusalConfigInvalid,
		},
		{
			name: "both single and chain routing key set",
			toml: minimalValidTOML + "tier_ordinary = \"primary\"\ntier_ordinary_chain = [\"primary\"]\n",
			want: contract.RefusalConfigInvalid,
		},
		{
			name: "both single and empty chain routing key set",
			toml: minimalValidTOML + "tier_docs = \"primary\"\ntier_docs_chain = []\n",
			want: contract.RefusalConfigInvalid,
		},
		{
			name: "empty entry in routing chain",
			toml: minimalValidTOML + "tier_ordinary_chain = [\"\"]\n",
			want: contract.RefusalConfigInvalid,
		},
		{
			name: "unknown reviewer in routing chain",
			toml: minimalValidTOML + "tier_ordinary_chain = [\"missing\"]\n",
			want: contract.RefusalConfigInvalid,
		},
		{
			name: "duplicate reviewer in routing chain",
			toml: minimalValidTOML + "tier_ordinary_chain = [\"primary\", \"primary\"]\n",
			want: contract.RefusalConfigInvalid,
		},
		{
			name: "docs_forbidden violates secondary entry in tier_docs_chain",
			toml: minimalValidTOML + `
tier_docs_chain = ["primary", "deep"]

[reviewers.deep]
kind = "claude"

[policy]
docs_forbidden = ["deep"]
`,
			want: contract.RefusalConfigInvalid,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			_, err := Parse([]byte(tc.toml))
			assertRefusal(t, err, tc.want)
		})
	}
}

func TestValidatePrivateFileAndLoadFile(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()

	goodKey := filepath.Join(dir, "good.pem")
	if err := os.WriteFile(goodKey, []byte("synthetic"), 0o600); err != nil {
		t.Fatalf("write goodKey: %v", err)
	}
	if err := ValidatePrivateFile(goodKey); err != nil {
		t.Fatalf("ValidatePrivateFile(goodKey) error = %v", err)
	}

	missingKey := filepath.Join(dir, "missing.pem")
	assertRefusal(t, ValidatePrivateFile(missingKey), contract.RefusalAppConfigMissing)

	t.Run("symlink", func(t *testing.T) {
		symlinkKey := filepath.Join(dir, "link.pem")
		if err := os.Symlink(goodKey, symlinkKey); err != nil {
			if runtime.GOOS == "windows" {
				t.Skipf("symlink unavailable without privilege on Windows: %v", err)
			}
			t.Fatalf("symlink: %v", err)
		}
		assertRefusal(t, ValidatePrivateFile(symlinkKey), contract.RefusalAppConfigUnsafe)
	})

	subDir := filepath.Join(dir, "keydir")
	if err := os.Mkdir(subDir, 0o700); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	assertRefusal(t, ValidatePrivateFile(subDir), contract.RefusalAppConfigUnsafe)

	goodCfg := filepath.Join(dir, "good.toml")
	cfgContent := strings.Replace(minimalValidTOML, `private_key_env = "GITHUB_APP_PRIVATE_KEY"`, `private_key_file = '`+goodKey+`'`, 1)
	if err := os.WriteFile(goodCfg, []byte(cfgContent), 0o644); err != nil {
		t.Fatalf("write goodCfg: %v", err)
	}
	if _, err := LoadFile(goodCfg); err != nil {
		t.Fatalf("LoadFile(goodCfg) error = %v", err)
	}

	dirCfg := filepath.Join(dir, "dir.toml")
	dirContent := strings.Replace(minimalValidTOML, `private_key_env = "GITHUB_APP_PRIVATE_KEY"`, `private_key_file = '`+subDir+`'`, 1)
	if err := os.WriteFile(dirCfg, []byte(dirContent), 0o644); err != nil {
		t.Fatalf("write dirCfg: %v", err)
	}
	_, err := LoadFile(dirCfg)
	assertRefusal(t, err, contract.RefusalAppConfigUnsafe)

	missingCfg := filepath.Join(dir, "missing.toml")
	missingContent := strings.Replace(minimalValidTOML, `private_key_env = "GITHUB_APP_PRIVATE_KEY"`, `private_key_file = '`+missingKey+`'`, 1)
	if err := os.WriteFile(missingCfg, []byte(missingContent), 0o644); err != nil {
		t.Fatalf("write missingCfg: %v", err)
	}
	_, err = LoadFile(missingCfg)
	assertRefusal(t, err, contract.RefusalAppConfigMissing)

	bigCfg := filepath.Join(dir, "big.toml")
	if err := os.WriteFile(bigCfg, []byte(minimalValidTOML+"\n# "+strings.Repeat("x", MaxConfigBytes)), 0o644); err != nil {
		t.Fatalf("write bigCfg: %v", err)
	}
	_, err = LoadFile(bigCfg)
	assertRefusal(t, err, contract.RefusalConfigInvalid)

	_, err = LoadFile(subDir)
	assertRefusal(t, err, contract.RefusalConfigInvalid)
}

func TestStarterAndExampleConfigs(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name        string
		tiered      bool
		examplePath string
	}{
		{
			name:        "minimal",
			tiered:      false,
			examplePath: filepath.Join("..", "..", "examples", "review-guard.toml"),
		},
		{
			name:        "tiered",
			tiered:      true,
			examplePath: filepath.Join("..", "..", "examples", "review-guard-tiered.toml"),
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			starter := StarterTOML(tc.tiered)
			if _, err := Parse([]byte(starter)); err != nil {
				t.Fatalf("Parse(StarterTOML(%v)) error = %v", tc.tiered, err)
			}
			disk, err := os.ReadFile(tc.examplePath)
			if err != nil {
				t.Fatalf("ReadFile(%q) error = %v", tc.examplePath, err)
			}
			if _, err := Parse(disk); err != nil {
				t.Fatalf("Parse(%q) error = %v", tc.examplePath, err)
			}
			if string(disk) != starter {
				t.Fatalf("%s differs from StarterTOML(%v)", tc.examplePath, tc.tiered)
			}
		})
	}
}

func TestTriggersConfigDefaultsAndValues(t *testing.T) {
	t.Parallel()

	cfg, err := Parse([]byte(minimalValidTOML))
	if err != nil {
		t.Fatalf("Parse default: %v", err)
	}
	if cfg.Triggers.MaxReviewsPerPass == nil || *cfg.Triggers.MaxReviewsPerPass != defaultMaxReviewsPerPass {
		t.Fatalf("MaxReviewsPerPass = %v, want %d", cfg.Triggers.MaxReviewsPerPass, defaultMaxReviewsPerPass)
	}
	if cfg.Triggers.MaxRetriesPerHead == nil || *cfg.Triggers.MaxRetriesPerHead != defaultMaxRetriesPerHead {
		t.Fatalf("MaxRetriesPerHead = %v, want %d", cfg.Triggers.MaxRetriesPerHead, defaultMaxRetriesPerHead)
	}
	if cfg.Triggers.PollIntervalSeconds == nil || *cfg.Triggers.PollIntervalSeconds != defaultPollIntervalSec {
		t.Fatalf("PollIntervalSeconds = %v, want %d", cfg.Triggers.PollIntervalSeconds, defaultPollIntervalSec)
	}

	fullTOML := minimalValidTOML + `
[triggers]
repositories = ["example-org/example-repo"]
label = "review-guard"
allowed_requesters = ["maintainer", "release-bot[bot]"]
allow_drafts = false
max_reviews_per_pass = 3
max_retries_per_head = 4
auto_refresh_approved = true
remove_label_on_post = true
poll_interval_seconds = 120
`
	cfg, err = Parse([]byte(fullTOML))
	if err != nil {
		t.Fatalf("Parse full triggers: %v", err)
	}
	if len(cfg.Triggers.Repositories) != 1 || cfg.Triggers.Label != "review-guard" || !cfg.Triggers.AutoRefreshApproved || !cfg.Triggers.RemoveLabelOnPost {
		t.Fatalf("unexpected triggers: %+v", cfg.Triggers)
	}
	if *cfg.Triggers.MaxReviewsPerPass != 3 || *cfg.Triggers.MaxRetriesPerHead != 4 || *cfg.Triggers.PollIntervalSeconds != 120 {
		t.Fatalf("unexpected trigger caps/interval: %+v", cfg.Triggers)
	}
}

func TestReviewerSandboxValidation(t *testing.T) {
	t.Parallel()

	base := `
[forge.github]
enabled = true
app_id = 123
installation_id = 456
identity = "my-reviewer[bot]"
private_key_env = "GITHUB_APP_PRIVATE_KEY"

[routing]
default_reviewer = "r"
`
	cases := []struct {
		name      string
		reviewer  string
		wantError bool
	}{
		{
			name:     "pi with bwrap valid",
			reviewer: "[reviewers.r]\nkind = \"pi\"\nsandbox = \"bwrap\"\n",
		},
		{
			name:     "pi with none valid",
			reviewer: "[reviewers.r]\nkind = \"pi\"\nsandbox = \"none\"\n",
		},
		{
			name:      "direct rejects bwrap",
			reviewer:  "[reviewers.r]\nkind = \"direct\"\napi_family = \"openai\"\nbase_url = \"https://api.openai.com/v1\"\nmodel = \"gpt-5\"\napi_key_env = \"OPENAI_API_KEY\"\nsandbox = \"bwrap\"\n",
			wantError: true,
		},
		{
			name:      "direct rejects none",
			reviewer:  "[reviewers.r]\nkind = \"direct\"\napi_family = \"openai\"\nbase_url = \"https://api.openai.com/v1\"\nmodel = \"gpt-5\"\napi_key_env = \"OPENAI_API_KEY\"\nsandbox = \"none\"\n",
			wantError: true,
		},
		{
			name:      "invalid sandbox value rejected",
			reviewer:  "[reviewers.r]\nkind = \"pi\"\nsandbox = \"docker\"\n",
			wantError: true,
		},
		{
			name:      "fork_allowed_reviewers rejects unconfined cli",
			reviewer:  "[reviewers.r]\nkind = \"pi\"\n\n[policy]\nfork_allowed_reviewers = [\"r\"]\n",
			wantError: true,
		},
		{
			name:      "fork_allowed_reviewers rejects sandbox none cli",
			reviewer:  "[reviewers.r]\nkind = \"claude\"\nsandbox = \"none\"\n\n[policy]\nfork_allowed_reviewers = [\"r\"]\n",
			wantError: true,
		},
		{
			name:     "fork_allowed_reviewers accepts bwrap cli",
			reviewer: "[reviewers.r]\nkind = \"pi\"\nsandbox = \"bwrap\"\n\n[policy]\nfork_allowed_reviewers = [\"r\"]\n",
		},
		{
			name:     "fork_allowed_reviewers accepts direct reviewer",
			reviewer: "[reviewers.r]\nkind = \"direct\"\napi_family = \"openai\"\nbase_url = \"https://api.openai.com/v1\"\nmodel = \"gpt-5\"\napi_key_env = \"OPENAI_API_KEY\"\n\n[policy]\nfork_allowed_reviewers = [\"r\"]\n",
		},
		{
			name:     "cli max_turns zero accepted",
			reviewer: "[reviewers.r]\nkind = \"claude\"\nmax_turns = 0\n",
		},
		{
			name:     "cli max_turns upper bound accepted",
			reviewer: "[reviewers.r]\nkind = \"claude\"\nmax_turns = 100\n",
		},
		{
			name:      "cli negative max_turns rejected",
			reviewer:  "[reviewers.r]\nkind = \"claude\"\nmax_turns = -1\n",
			wantError: true,
		},
		{
			name:      "cli max_turns above cap rejected",
			reviewer:  "[reviewers.r]\nkind = \"claude\"\nmax_turns = 101\n",
			wantError: true,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			_, err := Parse([]byte(base + "\n" + tc.reviewer))
			if tc.wantError {
				assertRefusal(t, err, contract.RefusalConfigInvalid)
				return
			}
			if err != nil {
				t.Fatalf("Parse unexpected error: %v", err)
			}
		})
	}
}

func TestTriggersWebhookConfigDefaultsAndValidation(t *testing.T) {
	t.Parallel()

	cfg, err := Parse([]byte(minimalValidTOML))
	if err != nil {
		t.Fatalf("Parse default: %v", err)
	}
	if cfg.Triggers.ListenAddr != defaultWebhookListenAddr {
		t.Fatalf("ListenAddr = %q, want %q", cfg.Triggers.ListenAddr, defaultWebhookListenAddr)
	}
	if cfg.Triggers.MaxConcurrent == nil || *cfg.Triggers.MaxConcurrent != defaultWebhookMaxConcurrent {
		t.Fatalf("MaxConcurrent = %v, want %d", cfg.Triggers.MaxConcurrent, defaultWebhookMaxConcurrent)
	}
	if cfg.Triggers.WebhookMaxBodyBytes == nil || *cfg.Triggers.WebhookMaxBodyBytes != defaultWebhookMaxBodyBytes {
		t.Fatalf("WebhookMaxBodyBytes = %v, want %d", cfg.Triggers.WebhookMaxBodyBytes, defaultWebhookMaxBodyBytes)
	}
	if cfg.Triggers.DedupMaxEntries == nil || *cfg.Triggers.DedupMaxEntries != defaultWebhookDedupMaxEntries {
		t.Fatalf("DedupMaxEntries = %v, want %d", cfg.Triggers.DedupMaxEntries, defaultWebhookDedupMaxEntries)
	}
	if cfg.Triggers.CommandPrefix != "" {
		t.Fatalf("CommandPrefix = %q, want empty", cfg.Triggers.CommandPrefix)
	}

	validTOML := minimalValidTOML + `
[triggers]
listen_addr = "[::1]:9090"
max_concurrent = 64
webhook_max_body_bytes = 10485760
dedup_max_entries = 100000
command_prefix = "/review-guard"
`
	cfg, err = Parse([]byte(validTOML))
	if err != nil {
		t.Fatalf("Parse valid webhook triggers: %v", err)
	}
	if cfg.Triggers.ListenAddr != "[::1]:9090" || *cfg.Triggers.MaxConcurrent != 64 || *cfg.Triggers.WebhookMaxBodyBytes != 10<<20 || *cfg.Triggers.DedupMaxEntries != 100000 || cfg.Triggers.CommandPrefix != "/review-guard" {
		t.Fatalf("unexpected webhook triggers: %+v", cfg.Triggers)
	}

	var repos26 []string
	for i := range 26 {
		repos26 = append(repos26, `"example-org/repo-`+string(rune('a'+(i%26)))+string(rune('0'+(i/26)))+`"`)
	}
	invalid := []struct {
		name string
		body string
	}{
		{"too-many-repositories", "repositories = [" + strings.Join(repos26, ", ") + "]"},
		{"listen-missing-port", `listen_addr = "127.0.0.1"`},
		{"listen-port-zero", `listen_addr = "127.0.0.1:0"`},
		{"listen-port-plus", `listen_addr = "127.0.0.1:+8080"`},
		{"listen-port-65536", `listen_addr = "127.0.0.1:65536"`},
		{"listen-whitespace", `listen_addr = " 127.0.0.1:8080 "`},
		{"listen-control", "listen_addr = \"127.0.0.1:8080\\u0007\""},
		{"max-concurrent-zero", "max_concurrent = 0"},
		{"max-concurrent-65", "max_concurrent = 65"},
		{"body-too-small", "webhook_max_body_bytes = 1023"},
		{"body-too-large", "webhook_max_body_bytes = 10485761"},
		{"dedup-too-small", "dedup_max_entries = 63"},
		{"dedup-too-large", "dedup_max_entries = 100001"},
		{"prefix-no-slash", `command_prefix = "review-guard"`},
		{"prefix-len-1", `command_prefix = "/"`},
		{"prefix-space", `command_prefix = "/review guard"`},
		{"prefix-control", "command_prefix = \"/review\\u000a\""},
	}
	for _, tc := range invalid {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			_, err := Parse([]byte(minimalValidTOML + "\n[triggers]\n" + tc.body + "\n"))
			assertRefusal(t, err, contract.RefusalConfigInvalid)
		})
	}
}

func TestClassifierExtendedConfigAndRuntimeFiles(t *testing.T) {
	t.Parallel()

	legacy, err := Parse([]byte(minimalValidTOML + "\n[classifier]\nmode = \"shadow\"\nprimary_url = \"https://classifier.example.test\"\n"))
	if err != nil {
		t.Fatalf("legacy Parse: %v", err)
	}
	if legacy.Classifier.EffectiveTierMode() != "shadow" || legacy.Classifier.EffectiveSeverityMode() != "off" || legacy.Classifier.EffectivePrimary().URL != "https://classifier.example.test" || legacy.Classifier.HasFailover() {
		t.Fatalf("unexpected legacy classifier: %+v", legacy.Classifier)
	}

	mixed, err := Parse([]byte(minimalValidTOML + "\n[classifier]\nprimary_url = \"https://classifier.example.test\"\n[classifier.primary]\nhealth_path = \"/health\"\n[classifier.tier]\nmode = \"shadow\"\n"))
	if err != nil {
		t.Fatalf("mixed Parse: %v", err)
	}
	if got := mixed.Classifier.EffectivePrimary(); got.URL != "https://classifier.example.test" || got.HealthPath != "/health" {
		t.Fatalf("unexpected mixed EffectivePrimary: %+v", got)
	}

	fullTOML := minimalValidTOML + `
[classifier.primary]
name = "primary"
url = "https://primary.classifier.example.test"
model = "model-a"
api_key_env = "CLASSIFIER_PRIMARY_KEY"
health_path = "/health"
classify_path = "/v1/systemone"
max_queued = 3
health_timeout_seconds = 2
cooldown_seconds = 0
timeout_seconds = 8

[classifier.failover]
name = "backup"
url = "https://backup.classifier.example.test"
model = "model-b"

[classifier.tier]
mode = "advise"
threshold = 0.65
max_state_chars = 1600

[classifier.severity]
enabled = true
mode = "advise"
threshold = 0.8
max_state_chars = 4096
`
	cfg, err := Parse([]byte(fullTOML))
	if err != nil {
		t.Fatalf("full Parse: %v", err)
	}
	if cfg.Classifier.EffectiveTierMode() != "advise" || cfg.Classifier.EffectiveSeverityMode() != "advise" || !cfg.Classifier.HasFailover() {
		t.Fatalf("unexpected effective classifier: %+v", cfg.Classifier)
	}

	dir := t.TempDir()
	insecureKey := filepath.Join(dir, "world.key")
	if err := os.WriteFile(insecureKey, []byte("synthetic"), 0o600); err != nil {
		t.Fatalf("write key: %v", err)
	}
	if runtime.GOOS != "windows" {
		if err := os.Chmod(insecureKey, 0o644); err != nil {
			t.Fatalf("chmod key: %v", err)
		}
		cfgPath := filepath.Join(dir, "cfg.toml")
		tomlStr := minimalValidTOML + "\n[classifier.primary]\nurl = \"https://classifier.example.test\"\napi_key_file = '" + insecureKey + "'\n[classifier.tier]\nmode = \"shadow\"\n"
		if err := os.WriteFile(cfgPath, []byte(tomlStr), 0o600); err != nil {
			t.Fatalf("write cfg: %v", err)
		}
		_, err = LoadFile(cfgPath)
		assertRefusal(t, err, contract.RefusalAppConfigUnsafe)
	}

	invalid := []struct{ name, body string }{
		{"severity-escalate-only", "[classifier.primary]\nurl = \"https://c.example.test\"\n[classifier.severity]\nenabled = true\nmode = \"escalate_only\"\n"},
		{"severity-mode-without-enabled", "[classifier.primary]\nurl = \"https://c.example.test\"\n[classifier.severity]\nmode = \"shadow\"\n"},
		{"severity-enabled-without-mode", "[classifier.primary]\nurl = \"https://c.example.test\"\n[classifier.severity]\nenabled = true\n"},
		{"primary-url-conflict", "[classifier]\nprimary_url = \"https://a.example.test\"\n[classifier.primary]\nurl = \"https://b.example.test\"\n"},
		{"failover-without-primary", "[classifier.failover]\nurl = \"https://b.example.test\"\n"},
		{"active-tier-no-primary", "[classifier.tier]\nmode = \"shadow\"\n"},
		{"key-env-and-file", "[classifier.primary]\nurl = \"https://c.example.test\"\napi_key_env = \"C_KEY\"\napi_key_file = \"/tmp/c.key\"\n"},
		{"bad-health-path-dotdot", "[classifier.primary]\nurl = \"https://c.example.test\"\nhealth_path = \"/a/../b\"\n"},
		{"bad-classify-path-query", "[classifier.primary]\nurl = \"https://c.example.test\"\nclassify_path = \"/v1?x=1\"\n"},
		{"bad-health-path-no-slash", "[classifier.primary]\nurl = \"https://c.example.test\"\nhealth_path = \"health\"\n"},
		{"max-queued-zero", "[classifier.primary]\nurl = \"https://c.example.test\"\nmax_queued = 0\n"},
		{"health-timeout-zero", "[classifier.primary]\nurl = \"https://c.example.test\"\nhealth_timeout_seconds = 0\n"},
		{"negative-cooldown", "[classifier.primary]\nurl = \"https://c.example.test\"\ncooldown_seconds = -1\n"},
		{"bad-backend-name", "[classifier.primary]\nname = \"BAD NAME\"\nurl = \"https://c.example.test\"\n"},
	}
	for _, tc := range invalid {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			_, err := Parse([]byte(minimalValidTOML + "\n" + tc.body))
			assertRefusal(t, err, contract.RefusalConfigInvalid)
		})
	}
}

func TestPromptsFile(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	load := func(value string) (*Config, error) {
		path := filepath.Join(dir, "config.toml")
		if err := os.WriteFile(path, []byte("prompts_file = "+value+"\n"+minimalValidTOML), 0o600); err != nil {
			t.Fatal(err)
		}
		return LoadFile(path)
	}
	abs := filepath.Join(t.TempDir(), "prompts.toml")
	for value, want := range map[string]string{
		`""`:                  "",
		`"prompts/team.toml"`: filepath.Join(dir, "prompts", "team.toml"),
		"'" + abs + "'":       abs,
	} {
		cfg, err := load(value)
		if err != nil || cfg.PromptsFile != want {
			t.Errorf("prompts_file = %s: got %+v, %v; want %q", value, cfg, err, want)
		}
	}
	for _, value := range []string{`"../team.toml"`, `"a/../team.toml"`, `"a\u0000b"`, `" team.toml"`, `"team.toml "`} {
		_, err := load(value)
		assertRefusal(t, err, contract.RefusalConfigInvalid)
	}
}

func TestPreReviewConfigValidation(t *testing.T) {
	t.Parallel()

	rootA := filepath.Join(t.TempDir(), "worktrees")
	rootB := filepath.Join(t.TempDir(), "other")
	valid := fmt.Sprintf("[pre_review]\nsecret_scan_cmd = [\"gitleaks\", \"dir\", \"--no-banner\"]\nsecret_scan_timeout_seconds = 60\nallowed_roots = [%q, %q]\n", rootA, rootB)
	cfg, err := Parse([]byte(minimalValidTOML + "\n" + valid))
	if err != nil {
		t.Fatalf("Parse valid pre_review: %v", err)
	}
	if len(cfg.PreReview.SecretScanCmd) != 3 || *cfg.PreReview.SecretScanTimeoutSeconds != 60 || len(cfg.PreReview.AllowedRoots) != 2 {
		t.Fatalf("unexpected PreReview config: %+v", cfg.PreReview)
	}

	unclean := rootA + string(filepath.Separator)
	parentRoot := rootA + string(filepath.Separator) + ".." + string(filepath.Separator) + "other"
	invalid := []struct{ name, body string }{
		{"empty-cmd", "[pre_review]\nsecret_scan_cmd = []\n"},
		{"blank-bin", "[pre_review]\nsecret_scan_cmd = [\" \"]\n"},
		{"rel-bin", "[pre_review]\nsecret_scan_cmd = [\"./scan\"]\n"},
		{"shell-bin", "[pre_review]\nsecret_scan_cmd = [\"a;b\"]\n"},
		{"nul-arg", "[pre_review]\nsecret_scan_cmd = [\"gitleaks\", \"a\\u0000b\"]\n"},
		{"timeout-zero", "[pre_review]\nsecret_scan_timeout_seconds = 0\n"},
		{"timeout-high", "[pre_review]\nsecret_scan_timeout_seconds = 301\n"},
		{"root-empty", "[pre_review]\nallowed_roots = [\"\"]\n"},
		{"root-space", fmt.Sprintf("[pre_review]\nallowed_roots = [%q]\n", " "+rootA)},
		{"root-nul", "[pre_review]\nallowed_roots = [\"/tmp/a\\u0000b\"]\n"},
		{"root-rel", "[pre_review]\nallowed_roots = [\"relative/dir\"]\n"},
		{"root-parent", fmt.Sprintf("[pre_review]\nallowed_roots = [%q]\n", parentRoot)},
		{"root-unclean", fmt.Sprintf("[pre_review]\nallowed_roots = [%q]\n", unclean)},
		{"root-dup", fmt.Sprintf("[pre_review]\nallowed_roots = [%q, %q]\n", rootA, rootA)},
	}
	for _, tc := range invalid {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			_, err := Parse([]byte(minimalValidTOML + "\n" + tc.body))
			assertRefusal(t, err, contract.RefusalConfigInvalid)
		})
	}
}

func TestTriggersSkipLabelsValidation(t *testing.T) {
	t.Parallel()
	cfg, err := Parse([]byte(minimalValidTOML + "\n[triggers]\nlabel = \"review-guard\"\nskip_labels = [\"pr-guard:hold\", \"do-not-review\"]\n"))
	if err != nil || len(cfg.Triggers.SkipLabels) != 2 {
		t.Fatalf("valid skip_labels: cfg=%+v err=%v", cfg, err)
	}
	var twentyOne []string
	for i := range 21 {
		twentyOne = append(twentyOne, fmt.Sprintf(`"hold-%02d"`, i))
	}
	for _, tc := range []struct{ name, body string }{
		{"too-many", "skip_labels = [" + strings.Join(twentyOne, ",") + "]"},
		{"empty", `skip_labels = [""]`},
		{"whitespace", `skip_labels = [" hold "]`},
		{"control", "skip_labels = [\"hold\\u0007\"]"},
		{"too-long", `skip_labels = ["` + strings.Repeat("a", 51) + `"]`},
		{"duplicate", `skip_labels = ["hold", "hold"]`},
		{"overlaps-target", "label = \"review-guard\"\nskip_labels = [\"review-guard\"]"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			_, err := Parse([]byte(minimalValidTOML + "\n[triggers]\n" + tc.body + "\n"))
			assertRefusal(t, err, contract.RefusalConfigInvalid)
		})
	}
}
