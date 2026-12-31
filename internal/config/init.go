package config

const starterMinimalTOML = `# review-guard starter configuration (synthetic example values only).
# Replace app_id, installation_id, identity, and environment variable names
# for your deployment. Never place private keys or API tokens inline.

# Own review prompt texts, relative to this file. See docs/configuration.md.
# prompts_file = "prompts.toml"

[forge.github]
enabled = true
app_id = 123456
installation_id = 789012
identity = "my-reviewer[bot]"
private_key_env = "GITHUB_APP_PRIVATE_KEY"
api_base_url = "https://api.github.com"
git_remote_base = "https://github.com"

[reviewers.primary]
kind = "direct"
api_family = "openai"
base_url = "https://api.openai.com/v1"
model = "gpt-5"
api_key_env = "OPENAI_API_KEY"
max_turns = 20

[routing]
default_reviewer = "primary"

[policy]
max_diff_bytes = 2097152
ordinary_max_diff_bytes = 524288
budget_seconds = 600
step_timeout_seconds = 300
fallback_margin_seconds = 60
timeout_seconds = 300
first_progress_timeout_seconds = 60
idle_timeout_seconds = 120
allow_fork_reviews = false

[classifier]
mode = "off"

# A private directory (0700) turns on review receipts. The stop rule needs it.
# [state]
# dir = "/var/lib/review-guard/state"

[stop_rule]
enabled = false
max_rejections = 3
`

const starterTieredTOML = `# review-guard tiered starter configuration (synthetic example values only).
# Replace app_id, installation_id, identity, and environment variable names
# for your deployment. Never place private keys or API tokens inline.

[forge.github]
enabled = true
app_id = 123456
installation_id = 789012
identity = "my-reviewer[bot]"
private_key_env = "GITHUB_APP_PRIVATE_KEY"
api_base_url = "https://api.github.com"
git_remote_base = "https://github.com"

[reviewers.docs]
kind = "direct"
api_family = "openai"
base_url = "https://api.openai.com/v1"
model = "gpt-5-mini"
api_key_env = "OPENAI_API_KEY"
max_turns = 12
effort = "low"
max_tokens = 4096

[reviewers.primary]
kind = "direct"
api_family = "openai"
base_url = "https://api.openai.com/v1"
model = "gpt-5"
api_key_env = "OPENAI_API_KEY"
max_turns = 20
effort = "medium"
max_tokens = 8192

[reviewers.secondary]
kind = "direct"
api_family = "anthropic"
base_url = "https://api.anthropic.com"
model = "claude-sonnet-4-5"
api_key_env = "ANTHROPIC_API_KEY"
max_turns = 20
effort = "high"
max_tokens = 8192

[routing]
default_reviewer = "primary"
tier_docs_chain = ["docs"]
tier_ordinary_chain = ["primary", "secondary"]
tier_protected_stage1_chain = ["primary"]
tier_protected_stage2_chain = ["secondary", "primary"]

[policy]
max_diff_bytes = 2097152
ordinary_max_diff_bytes = 524288
ordinary_max_files = 25
stage1_rejection = "final"
budget_seconds = 900
step_timeout_seconds = 300
fallback_margin_seconds = 60
timeout_seconds = 300
first_progress_timeout_seconds = 180
idle_timeout_seconds = 120
docs_paths = ["README.md", "docs/*.md", "examples/*.toml"]
protected_paths = [".github/**", "cmd/**", "internal/**", "go.mod", "go.sum"]
allow_fork_reviews = false
fork_allowed_reviewers = []
fork_review_repositories = []
docs_forbidden = ["secondary"]

[classifier]
mode = "off"

# A private directory (0700) turns on review receipts. The stop rule needs it.
# [state]
# dir = "/var/lib/review-guard/state"

[stop_rule]
enabled = false
max_rejections = 3

# [triggers]
# webhook_secret_env = "GITHUB_WEBHOOK_SECRET"
`

// StarterTOML returns a documented starter TOML configuration using synthetic
// values. When tiered is true, it returns a multi-reviewer tiered example.
func StarterTOML(tiered bool) string {
	if tiered {
		return starterTieredTOML
	}
	return starterMinimalTOML
}
