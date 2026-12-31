package routing

import "github.com/mikomiel/review-guard/internal/config"

// Tier identifies the risk tier assigned to a pull request.
type Tier string

const (
	TierDocs      Tier = "tier_docs"
	TierOrdinary  Tier = "tier_ordinary"
	TierProtected Tier = "tier_protected"
)

// Decision records the classified review tier and short reason code.
type Decision struct {
	Tier   Tier
	Reason string
}

// Classify assigns a review tier from changed paths, diff size, and policy.
func Classify(changedPaths []string, diffBytes int64, policy config.PolicyConfig) Decision {
	for _, p := range changedPaths {
		if IsProtected(p, policy) {
			return Decision{Tier: TierProtected, Reason: "protected_path"}
		}
	}
	if policy.OrdinaryMaxDiffBytes != nil && diffBytes > *policy.OrdinaryMaxDiffBytes {
		return Decision{Tier: TierProtected, Reason: "oversized_diff"}
	}
	if policy.OrdinaryMaxFiles != nil && len(changedPaths) > *policy.OrdinaryMaxFiles {
		return Decision{Tier: TierProtected, Reason: "too_many_files"}
	}
	if len(changedPaths) > 0 && len(policy.DocsPaths) > 0 && allMatch(policy.DocsPaths, changedPaths) {
		return Decision{Tier: TierDocs, Reason: "docs_only"}
	}
	return Decision{Tier: TierOrdinary, Reason: "ordinary"}
}

// IsProtected reports whether path matches a protected path of policy.
func IsProtected(path string, policy config.PolicyConfig) bool {
	return matchesAny(policy.ProtectedPaths, path)
}

func matchesAny(patterns []string, target string) bool {
	for _, pat := range patterns {
		if MatchGlob(pat, target) {
			return true
		}
	}
	return false
}

func allMatch(patterns []string, targets []string) bool {
	for _, target := range targets {
		if !matchesAny(patterns, target) {
			return false
		}
	}
	return true
}
