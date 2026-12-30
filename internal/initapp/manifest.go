// Package initapp builds least-privilege GitHub App Manifest payloads and
// operator setup instructions for review-guard.
package initapp

import (
	"fmt"
	"net/netip"
	"net/url"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/mikomiel/review-guard/internal/contract"
)

const (
	defaultAppName = "review-guard"
	defaultAppURL  = "https://example.test/review-guard"
	maxAppNameLen  = 34
)

// Options configures a generated GitHub App Manifest.
type Options struct {
	Name        string
	URL         string
	Description string
	RedirectURL string
	WebhookURL  string
	Public      bool
}

// HookAttributes describes the webhook settings in a GitHub App Manifest.
type HookAttributes struct {
	URL    string `json:"url"`
	Active bool   `json:"active"`
}

// Manifest matches the GitHub App Manifest JSON payload schema.
type Manifest struct {
	Name               string            `json:"name"`
	URL                string            `json:"url"`
	Description        string            `json:"description,omitzero"`
	Public             bool              `json:"public"`
	RedirectURL        string            `json:"redirect_url,omitzero"`
	HookAttributes     HookAttributes    `json:"hook_attributes"`
	DefaultPermissions map[string]string `json:"default_permissions"`
	DefaultEvents      []string          `json:"default_events"`
}

// BuildManifest validates opts and returns a least-privilege GitHub App Manifest
// with webhooks disabled unless WebhookURL is explicitly provided.
func BuildManifest(opts Options) (Manifest, error) {
	name := opts.Name
	if name == "" {
		name = defaultAppName
	}
	if err := validateAppName(name); err != nil {
		return Manifest{}, err
	}

	appURL := opts.URL
	if appURL == "" {
		appURL = defaultAppURL
	}
	if err := validateManifestURL(appURL, "url", false); err != nil {
		return Manifest{}, err
	}

	if err := validatePrintableText(opts.Description, "description"); err != nil {
		return Manifest{}, err
	}

	if opts.RedirectURL != "" {
		if err := validateManifestURL(opts.RedirectURL, "redirect_url", true); err != nil {
			return Manifest{}, err
		}
	}

	hook := HookAttributes{Active: false}
	events := []string{}
	if opts.WebhookURL != "" {
		if err := validateManifestURL(opts.WebhookURL, "webhook_url", false); err != nil {
			return Manifest{}, err
		}
		hook = HookAttributes{
			URL:    opts.WebhookURL,
			Active: true,
		}
		events = []string{"pull_request", "issue_comment"}
	}

	return Manifest{
		Name:           name,
		URL:            appURL,
		Description:    opts.Description,
		Public:         opts.Public,
		RedirectURL:    opts.RedirectURL,
		HookAttributes: hook,
		DefaultPermissions: map[string]string{
			"contents":      "read",
			"pull_requests": "write",
			"issues":        "write",
			"metadata":      "read",
			"checks":        "read",
		},
		DefaultEvents: events,
	}, nil
}

// Instructions returns concise operator steps for registering and configuring
// the GitHub App described by m.
func Instructions(m Manifest) string {
	var b strings.Builder
	fmt.Fprintf(&b, "GitHub App setup for %q (%s)\n", m.Name, m.URL)
	b.WriteString("\n")
	b.WriteString("1. Submit the manifest JSON through GitHub's App Manifest creation flow for your user or organization.\n")
	if m.RedirectURL != "" {
		fmt.Fprintf(&b, "   Redirect URL: %s\n", m.RedirectURL)
	}
	b.WriteString("2. Confirm default permissions stay least-privilege:\n")
	b.WriteString("   - checks: read\n")
	b.WriteString("   - contents: read\n")
	b.WriteString("   - issues: write\n")
	b.WriteString("   - metadata: read\n")
	b.WriteString("   - pull_requests: write\n")
	if m.HookAttributes.Active {
		fmt.Fprintf(&b, "3. Webhooks are enabled (%s) for events: %s.\n", m.HookAttributes.URL, strings.Join(m.DefaultEvents, ", "))
	} else {
		b.WriteString("3. Webhooks are disabled (no events subscribed). Re-run with a webhook URL if you need event delivery.\n")
	}
	b.WriteString("4. Generate a private key and store it outside the repository in a 0600 file (or reference it via environment variable or command); never embed keys inline in config.\n")
	b.WriteString("5. Install the App only on target repositories, then record app_id, installation_id, and the <app-slug>[bot] identity in review-guard.toml.\n")
	b.WriteString("6. Ensure the App identity differs from pull request authors (self-approval is refused with IDENTITY_IS_AUTHOR).\n")
	b.WriteString("7. Verify setup with: review-guard verify --config review-guard.toml --repository example-org/example-repo --pull-request 1\n")
	return b.String()
}

func validateAppName(name string) error {
	if strings.TrimSpace(name) != name || name == "" {
		return contract.NewRefusal(contract.RefusalArgumentInvalid, "app name must be non-empty without surrounding whitespace")
	}
	if err := validatePrintableText(name, "app name"); err != nil {
		return err
	}
	if n := utf8.RuneCountInString(name); n < 1 || n > maxAppNameLen {
		return contract.NewRefusal(contract.RefusalArgumentInvalid, fmt.Sprintf("app name length must be between 1 and %d characters", maxAppNameLen))
	}
	return nil
}

func validatePrintableText(s, field string) error {
	if s == "" {
		return nil
	}
	if !utf8.ValidString(s) {
		return contract.NewRefusal(contract.RefusalArgumentInvalid, fmt.Sprintf("%s must be valid UTF-8", field))
	}
	for _, r := range s {
		if r < 0x20 || r == 0x7f || !unicode.IsPrint(r) {
			return contract.NewRefusal(contract.RefusalArgumentInvalid, fmt.Sprintf("%s must contain only printable characters", field))
		}
	}
	return nil
}

func validateManifestURL(raw, field string, allowLoopbackHTTP bool) error {
	if raw == "" || strings.TrimSpace(raw) != raw {
		return contract.NewRefusal(contract.RefusalArgumentInvalid, fmt.Sprintf("%s must be a non-empty URL without surrounding whitespace", field))
	}
	if err := validatePrintableText(raw, field); err != nil {
		return err
	}
	u, err := url.Parse(raw)
	if err != nil {
		return contract.WrapRefusal(contract.RefusalArgumentInvalid, fmt.Sprintf("%s is not a valid URL", field), err)
	}
	if u.User != nil {
		return contract.NewRefusal(contract.RefusalArgumentInvalid, fmt.Sprintf("%s must not contain userinfo", field))
	}
	if u.Fragment != "" {
		return contract.NewRefusal(contract.RefusalArgumentInvalid, fmt.Sprintf("%s must not contain a fragment", field))
	}
	host := u.Hostname()
	if u.Host == "" || host == "" {
		return contract.NewRefusal(contract.RefusalArgumentInvalid, fmt.Sprintf("%s must include a host", field))
	}
	switch strings.ToLower(u.Scheme) {
	case "https":
		return nil
	case "http":
		if allowLoopbackHTTP && isLoopbackHost(host) {
			return nil
		}
		if allowLoopbackHTTP {
			return contract.NewRefusal(contract.RefusalArgumentInvalid, fmt.Sprintf("%s must use https:// (or http:// on loopback only)", field))
		}
		return contract.NewRefusal(contract.RefusalArgumentInvalid, fmt.Sprintf("%s must use https://", field))
	default:
		return contract.NewRefusal(contract.RefusalArgumentInvalid, fmt.Sprintf("%s scheme %q is not allowed", field, u.Scheme))
	}
}

func isLoopbackHost(host string) bool {
	if strings.EqualFold(host, "localhost") {
		return true
	}
	addr, err := netip.ParseAddr(host)
	return err == nil && addr.IsLoopback()
}
