package github

import (
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/mikomiel/review-guard/internal/contract"
)

// ReviewTokenPermissions returns a fresh copy of the downscoped installation
// token permission set used for pull-request review operations.
func ReviewTokenPermissions() map[string]string {
	return map[string]string{
		"contents":      "read",
		"metadata":      "read",
		"pull_requests": "write",
	}
}

// CIReadTokenPermissions returns a fresh copy of the downscoped installation
// token permission set used for read-only CI status inspection.
func CIReadTokenPermissions() map[string]string {
	return map[string]string{
		"checks":        "read",
		"contents":      "read",
		"metadata":      "read",
		"pull_requests": "read",
	}
}

// IssueCommentReadPermissions returns a fresh copy of the downscoped
// installation token permission set used to read issue comments.
func IssueCommentReadPermissions() map[string]string {
	return map[string]string{
		"contents": "read",
		"issues":   "read",
		"metadata": "read",
	}
}

// IssueCommentWritePermissions returns a fresh copy of the downscoped
// installation token permission set used to post issue comments.
func IssueCommentWritePermissions() map[string]string {
	return map[string]string{
		"contents": "read",
		"issues":   "write",
		"metadata": "read",
	}
}

func permissionRank(level string) (int, bool) {
	switch level {
	case "read":
		return 1, true
	case "write":
		return 2, true
	case "admin":
		return 3, true
	default:
		return 0, false
	}
}

func canonicalPermissionsKey(appID, installationID int64, perms map[string]string) string {
	keys := slices.Sorted(maps.Keys(perms))
	parts := make([]string, 0, len(keys))
	for _, k := range keys {
		parts = append(parts, k+"="+perms[k])
	}
	return fmt.Sprintf("%d:%d:%s", appID, installationID, strings.Join(parts, ","))
}

func validateRequestedPermissions(perms map[string]string) error {
	if len(perms) == 0 {
		return contract.NewRefusal(contract.RefusalAppTokenOverscoped, "requested token permissions must not be empty")
	}
	for k, v := range perms {
		if k == "" || strings.TrimSpace(k) != k || strings.ToLower(k) != k {
			return contract.NewRefusal(contract.RefusalAppTokenOverscoped, fmt.Sprintf("invalid permission key %q", k))
		}
		if _, ok := permissionRank(v); !ok {
			return contract.NewRefusal(contract.RefusalAppTokenOverscoped, fmt.Sprintf("unknown permission level %q for %q", v, k))
		}
	}
	contents, ok := perms["contents"]
	if !ok || contents != "read" {
		return contract.NewRefusal(contract.RefusalAppTokenOverscoped, "installation token must request contents: read exactly")
	}
	return nil
}

func validateAppPermissions(appPerms, required map[string]string) error {
	if len(appPerms) == 0 {
		return contract.NewRefusal(contract.RefusalAppPermissionMissing, "GitHub App response did not report any permissions")
	}
	keys := slices.Sorted(maps.Keys(required))
	for _, k := range keys {
		wantLevel := required[k]
		wantRank, ok := permissionRank(wantLevel)
		if !ok {
			return contract.NewRefusal(contract.RefusalAppTokenOverscoped, fmt.Sprintf("unknown required permission level %q for %q", wantLevel, k))
		}
		gotLevel, present := appPerms[k]
		if !present {
			return contract.NewRefusal(contract.RefusalAppPermissionMissing, fmt.Sprintf("GitHub App is missing required permission %s: %s", k, wantLevel))
		}
		gotRank, known := permissionRank(gotLevel)
		if !known || gotRank < wantRank {
			return contract.NewRefusal(contract.RefusalAppPermissionMissing, fmt.Sprintf("GitHub App permission %s=%q is below required %q", k, gotLevel, wantLevel))
		}
	}
	return nil
}

func validateGrantedPermissions(requested, granted map[string]string) error {
	if len(granted) == 0 {
		return contract.NewRefusal(contract.RefusalAppTokenOverscoped, "installation token response omitted granted permissions")
	}

	grantedKeys := slices.Sorted(maps.Keys(granted))
	for _, k := range grantedKeys {
		gotLevel := granted[k]
		gotRank, known := permissionRank(gotLevel)
		if !known {
			return contract.NewRefusal(contract.RefusalAppTokenOverscoped, fmt.Sprintf("installation token granted unknown permission level %q for %q", gotLevel, k))
		}
		wantLevel, allowed := requested[k]
		if !allowed {
			return contract.NewRefusal(contract.RefusalAppTokenOverscoped, fmt.Sprintf("installation token granted unrequested permission %q", k))
		}
		wantRank, _ := permissionRank(wantLevel)
		if gotRank > wantRank {
			return contract.NewRefusal(contract.RefusalAppTokenOverscoped, fmt.Sprintf("installation token granted %s=%q exceeding requested %q", k, gotLevel, wantLevel))
		}
	}

	reqKeys := slices.Sorted(maps.Keys(requested))
	for _, k := range reqKeys {
		wantLevel := requested[k]
		wantRank, _ := permissionRank(wantLevel)
		gotLevel, present := granted[k]
		if !present {
			return contract.NewRefusal(contract.RefusalAppPermissionMissing, fmt.Sprintf("installation token omitted requested permission %s: %s", k, wantLevel))
		}
		gotRank, _ := permissionRank(gotLevel)
		if gotRank < wantRank {
			return contract.NewRefusal(contract.RefusalAppPermissionMissing, fmt.Sprintf("installation token granted %s=%q below requested %q", k, gotLevel, wantLevel))
		}
	}
	return nil
}
