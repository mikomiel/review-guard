package initapp

import (
	"bytes"
	"errors"
	"reflect"
	"strings"
	"testing"

	"github.com/mikomiel/review-guard/internal/contract"
)

func TestBuildManifestDefaults(t *testing.T) {
	m, err := BuildManifest(Options{})
	if err != nil {
		t.Fatalf("BuildManifest defaults: %v", err)
	}
	if m.Name != "review-guard" {
		t.Fatalf("name = %q, want review-guard", m.Name)
	}
	if m.URL != "https://example.test/review-guard" {
		t.Fatalf("url = %q, want https://example.test/review-guard", m.URL)
	}
	if m.Public {
		t.Fatalf("public = true, want false")
	}
	if m.HookAttributes.Active || m.HookAttributes.URL != "" {
		t.Fatalf("hook_attributes = %+v, want inactive empty URL", m.HookAttributes)
	}
	if m.DefaultEvents == nil || len(m.DefaultEvents) != 0 {
		t.Fatalf("default_events = %#v, want non-nil empty slice", m.DefaultEvents)
	}
	wantPerms := map[string]string{
		"contents":      "read",
		"pull_requests": "write",
		"issues":        "write",
		"metadata":      "read",
		"checks":        "read",
	}
	if !reflect.DeepEqual(m.DefaultPermissions, wantPerms) {
		t.Fatalf("default_permissions = %+v, want %+v", m.DefaultPermissions, wantPerms)
	}

	gotJSON, err := contract.MarshalDeterministicJSON(m)
	if err != nil {
		t.Fatalf("MarshalDeterministicJSON: %v", err)
	}
	gotJSON2, err := contract.MarshalDeterministicJSON(m)
	if err != nil {
		t.Fatalf("second MarshalDeterministicJSON: %v", err)
	}
	if !bytes.Equal(gotJSON, gotJSON2) {
		t.Fatalf("manifest JSON not deterministic:\n%s\nvs\n%s", gotJSON, gotJSON2)
	}
	wantJSON := `{"name":"review-guard","url":"https://example.test/review-guard","public":false,"hook_attributes":{"url":"","active":false},"default_permissions":{"checks":"read","contents":"read","issues":"write","metadata":"read","pull_requests":"write"},"default_events":[]}`
	if string(gotJSON) != wantJSON {
		t.Fatalf("manifest JSON =\n%s\nwant:\n%s", gotJSON, wantJSON)
	}
}

func TestBuildManifestWebhookAndRedirect(t *testing.T) {
	cases := []struct {
		name        string
		redirectURL string
	}{
		{"https-redirect", "https://example.test/callback"},
		{"loopback-127", "http://127.0.0.1:8080/callback"},
		{"loopback-localhost", "http://localhost:8080/callback"},
		{"loopback-ipv6", "http://[::1]:8080/callback"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			m, err := BuildManifest(Options{
				Name:        "my-reviewer",
				URL:         "https://example.test/my-reviewer",
				Description: "Automated read-only code review",
				RedirectURL: tc.redirectURL,
				WebhookURL:  "https://example.test/webhook",
				Public:      true,
			})
			if err != nil {
				t.Fatalf("BuildManifest: %v", err)
			}
			if !m.HookAttributes.Active || m.HookAttributes.URL != "https://example.test/webhook" {
				t.Fatalf("hook_attributes = %+v, want active webhook URL", m.HookAttributes)
			}
			wantEvents := []string{"pull_request", "issue_comment"}
			if !reflect.DeepEqual(m.DefaultEvents, wantEvents) {
				t.Fatalf("default_events = %+v, want %+v", m.DefaultEvents, wantEvents)
			}
			if m.RedirectURL != tc.redirectURL {
				t.Fatalf("redirect_url = %q, want %q", m.RedirectURL, tc.redirectURL)
			}
			if !m.Public {
				t.Fatalf("public = false, want true")
			}

			ins := Instructions(m)
			for _, want := range []string{"my-reviewer", "https://example.test/webhook", "pull_request", "issue_comment", tc.redirectURL, "0600", "IDENTITY_IS_AUTHOR"} {
				if !strings.Contains(ins, want) {
					t.Fatalf("Instructions missing %q:\n%s", want, ins)
				}
			}
		})
	}
}

func TestBuildManifestValidationErrors(t *testing.T) {
	cases := []struct {
		name string
		opts Options
	}{
		{"name-too-long", Options{Name: strings.Repeat("a", 35)}},
		{"name-leading-space", Options{Name: " review-guard"}},
		{"name-trailing-space", Options{Name: "review-guard "}},
		{"name-control-char", Options{Name: "review\nguard"}},
		{"name-nul", Options{Name: "review\x00guard"}},
		{"name-invalid-utf8", Options{Name: "bad\xffname"}},
		{"description-control", Options{Description: "line1\nline2"}},
		{"url-http", Options{URL: "http://example.test/review-guard"}},
		{"url-loopback-http", Options{URL: "http://127.0.0.1:8080"}},
		{"url-userinfo", Options{URL: "https://user:pass@example.test"}},
		{"url-fragment", Options{URL: "https://example.test#frag"}},
		{"url-whitespace", Options{URL: " https://example.test "}},
		{"url-control", Options{URL: "https://example.test/\x07"}},
		{"url-scheme", Options{URL: "ftp://example.test"}},
		{"redirect-http-public", Options{RedirectURL: "http://example.test/cb"}},
		{"redirect-localhost-spoof", Options{RedirectURL: "http://localhost.example.test/cb"}},
		{"redirect-userinfo", Options{RedirectURL: "http://user@127.0.0.1:8080/cb"}},
		{"redirect-fragment", Options{RedirectURL: "https://example.test/cb#frag"}},
		{"webhook-http", Options{WebhookURL: "http://example.test/hook"}},
		{"webhook-loopback-http", Options{WebhookURL: "http://127.0.0.1:8080/hook"}},
		{"webhook-userinfo", Options{WebhookURL: "https://user@example.test/hook"}},
		{"webhook-fragment", Options{WebhookURL: "https://example.test/hook#x"}},
		{"webhook-whitespace", Options{WebhookURL: "https://example.test/hook "}},
		{"webhook-control", Options{WebhookURL: "https://example.test/hook\n"}},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := BuildManifest(tc.opts)
			if err == nil {
				t.Fatalf("BuildManifest(%s) succeeded, want error", tc.name)
			}
			refErr, ok := errors.AsType[*contract.RefusalError](err)
			if !ok {
				t.Fatalf("error %T (%v) is not *contract.RefusalError", err, err)
			}
			if refErr.Code != contract.RefusalArgumentInvalid {
				t.Fatalf("refusal code = %s, want %s", refErr.Code, contract.RefusalArgumentInvalid)
			}
		})
	}
}

func TestBuildManifestPermissionsAreIndependent(t *testing.T) {
	first, err := BuildManifest(Options{})
	if err != nil {
		t.Fatalf("first BuildManifest: %v", err)
	}
	first.DefaultPermissions["contents"] = "write"

	second, err := BuildManifest(Options{})
	if err != nil {
		t.Fatalf("second BuildManifest: %v", err)
	}
	if second.DefaultPermissions["contents"] != "read" {
		t.Fatalf("mutating first manifest leaked into second: %+v", second.DefaultPermissions)
	}
}

func TestInstructionsDefaultWebhooksDisabled(t *testing.T) {
	m, err := BuildManifest(Options{})
	if err != nil {
		t.Fatalf("BuildManifest: %v", err)
	}
	ins := Instructions(m)
	if ins == "" {
		t.Fatalf("Instructions returned empty string")
	}
	for _, want := range []string{"review-guard", "Webhooks are disabled", "contents: read", "pull_requests: write", "issues: write", "metadata: read", "checks: read", "example-org/example-repo"} {
		if !strings.Contains(ins, want) {
			t.Fatalf("Instructions missing %q:\n%s", want, ins)
		}
	}
}
