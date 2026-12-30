package github

import (
	"context"
	"encoding/base64"
	"encoding/json/v2"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/mikomiel/review-guard/internal/config"
	"github.com/mikomiel/review-guard/internal/contract"
)

func TestClientProbe(t *testing.T) {
	t.Parallel()

	_, _, pkcs8 := getTestRSAKey(t)
	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)

	var mode atomic.Pointer[string]
	setMode := func(s string) { mode.Store(&s) }
	getMode := func() string { return *mode.Load() }
	setMode("ok")

	var sawRateLimitAuth atomic.Pointer[string]
	var sawIssueWrite atomic.Bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/app":
			perms := map[string]string{
				"contents":      "read",
				"issues":        "write",
				"metadata":      "read",
				"pull_requests": "write",
				"checks":        "read",
			}
			if getMode() == "missing_issues_write" {
				delete(perms, "issues")
			}
			writeJSONResp(t, w, http.StatusOK, map[string]any{
				"id":          testAppID,
				"slug":        testAppSlug,
				"permissions": perms,
			})
		case fmt.Sprintf("/app/installations/%d/access_tokens", testInstallID):
			var reqBody struct {
				Permissions map[string]string `json:"permissions"`
			}
			_ = json.UnmarshalRead(r.Body, &reqBody)
			if reqBody.Permissions["issues"] == "write" && reqBody.Permissions["contents"] == "read" && reqBody.Permissions["metadata"] == "read" && len(reqBody.Permissions) == 3 {
				sawIssueWrite.Store(true)
			}
			granted := reqBody.Permissions
			if getMode() == "overscoped" {
				granted = map[string]string{
					"contents":      "write",
					"metadata":      "read",
					"pull_requests": "write",
				}
			}
			writeJSONResp(t, w, http.StatusCreated, map[string]any{
				"token":       "test-probe-tok-1",
				"expires_at":  now.Add(time.Hour).Format(time.RFC3339),
				"permissions": granted,
			})
		case "/rate_limit":
			auth := r.Header.Get("Authorization")
			sawRateLimitAuth.Store(&auth)
			switch getMode() {
			case "ok":
				writeJSONResp(t, w, http.StatusOK, map[string]any{
					"resources": map[string]any{
						"core":    map[string]any{"limit": 5000, "remaining": 4990, "reset": 1780000000},
						"graphql": map[string]any{"limit": 5000, "remaining": 4999, "reset": 1780000100},
					},
				})
			case "rate_limit_500":
				writeJSONResp(t, w, http.StatusInternalServerError, map[string]string{"message": "boom test-probe-tok-1"})
			case "rate_limit_bad_json":
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write([]byte("{not-json"))
			case "rate_limit_redirect":
				http.Redirect(w, r, "https://example.test/elsewhere", http.StatusFound)
			}
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	client := newTestClientWithKeyFile(t, srv.URL, pkcs8, WithClock(func() time.Time { return now }))

	res, err := client.Probe(context.Background())
	if err != nil {
		t.Fatalf("Probe ok: %v", err)
	}
	if res.Identity != testAppIdentity {
		t.Fatalf("Identity = %q, want %q", res.Identity, testAppIdentity)
	}
	if res.Permissions["pull_requests"] != "write" || res.Permissions["contents"] != "read" {
		t.Fatalf("unexpected Permissions: %+v", res.Permissions)
	}
	if res.CoreRate.Limit != 5000 || res.CoreRate.Remaining != 4990 || res.CoreRate.Reset != 1780000000 {
		t.Fatalf("unexpected CoreRate: %+v", res.CoreRate)
	}
	if res.GraphQLRate.Limit != 5000 || res.GraphQLRate.Remaining != 4999 || res.GraphQLRate.Reset != 1780000100 {
		t.Fatalf("unexpected GraphQLRate: %+v", res.GraphQLRate)
	}
	if got := sawRateLimitAuth.Load(); got == nil || *got != "Bearer test-probe-tok-1" {
		t.Fatalf("rate_limit Authorization header mismatch")
	}
	if !sawIssueWrite.Load() {
		t.Fatalf("Probe did not verify IssueCommentWritePermissions token minting")
	}

	// Mutating returned permissions map does not affect cached client permissions.
	res.Permissions["contents"] = "admin"
	res2, err := client.Probe(context.Background())
	if err != nil {
		t.Fatalf("second Probe: %v", err)
	}
	if res2.Permissions["contents"] != "read" {
		t.Fatalf("cached appPermissions was mutated: %q", res2.Permissions["contents"])
	}

	// Non-2xx, bad JSON, and redirect fail closed and redact tokens.
	setMode("rate_limit_500")
	_, err = client.Probe(context.Background())
	ref := assertRefusal(t, err, contract.RefusalForgeError)
	if strings.Contains(ref.Error(), "test-probe-tok-1") {
		t.Fatalf("Probe error leaked token: %q", ref.Error())
	}

	setMode("rate_limit_bad_json")
	_, err = client.Probe(context.Background())
	assertRefusal(t, err, contract.RefusalForgeInvalidJSON)

	setMode("rate_limit_redirect")
	_, err = client.Probe(context.Background())
	assertRefusal(t, err, contract.RefusalForgeError)

	// Fresh client sees overscoped token refusal.
	setMode("overscoped")
	overscopedClient := newTestClientWithKeyFile(t, srv.URL, pkcs8, WithClock(func() time.Time { return now }))
	_, err = overscopedClient.Probe(context.Background())
	assertRefusal(t, err, contract.RefusalAppTokenOverscoped)

	// Fresh client missing issues: write fails Probe with APP_PERMISSION_MISSING.
	setMode("missing_issues_write")
	missingIssuesClient := newTestClientWithKeyFile(t, srv.URL, pkcs8, WithClock(func() time.Time { return now }))
	_, err = missingIssuesClient.Probe(context.Background())
	assertRefusal(t, err, contract.RefusalAppPermissionMissing)
}

func TestClientGitFetchOptions(t *testing.T) {
	t.Parallel()

	_, _, pkcs8 := getTestRSAKey(t)
	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)

	var seenPerms atomic.Pointer[map[string]string]
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/app":
			writeJSONResp(t, w, http.StatusOK, map[string]any{
				"id":   testAppID,
				"slug": testAppSlug,
				"permissions": map[string]string{
					"contents":      "read",
					"metadata":      "read",
					"pull_requests": "write",
				},
			})
		case fmt.Sprintf("/app/installations/%d/access_tokens", testInstallID):
			var reqBody struct {
				Permissions map[string]string `json:"permissions"`
			}
			_ = json.UnmarshalRead(r.Body, &reqBody)
			cloned := map[string]string{}
			for k, v := range reqBody.Permissions {
				cloned[k] = v
			}
			seenPerms.Store(&cloned)
			writeJSONResp(t, w, http.StatusCreated, map[string]any{
				"token":       "test-fetch-tok-1",
				"expires_at":  now.Add(time.Hour).Format(time.RFC3339),
				"permissions": reqBody.Permissions,
			})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	keyPath := filepath.Join(t.TempDir(), "app.pem")
	if err := os.WriteFile(keyPath, pkcs8, 0o600); err != nil {
		t.Fatalf("write key file: %v", err)
	}
	client, err := NewClient(config.GitHubConfig{
		AppID:          testAppID,
		InstallationID: testInstallID,
		Identity:       testAppIdentity,
		PrivateKeyFile: keyPath,
		APIBaseURL:     srv.URL,
		GitRemoteBase:  "https://git.example.test/",
	}, WithClock(func() time.Time { return now }))
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}

	opts, err := client.GitFetchOptions(context.Background(), testRepo, testBaseSHA, testHeadSHA)
	if err != nil {
		t.Fatalf("GitFetchOptions: %v", err)
	}
	if opts.RemoteURL != "https://git.example.test/"+testRepo+".git" {
		t.Fatalf("RemoteURL = %q", opts.RemoteURL)
	}
	if opts.BaseRef != testBaseSHA || opts.HeadRef != testHeadSHA {
		t.Fatalf("unexpected refs: base=%q head=%q", opts.BaseRef, opts.HeadRef)
	}
	wantHeader := "Basic " + base64.StdEncoding.EncodeToString([]byte("x-access-token:test-fetch-tok-1"))
	if len(opts.ExtraHeaders) != 1 || opts.ExtraHeaders[0].Name != "Authorization" || opts.ExtraHeaders[0].Value != wantHeader {
		t.Fatalf("unexpected ExtraHeaders count=%d", len(opts.ExtraHeaders))
	}
	gotPerms := seenPerms.Load()
	if gotPerms == nil || len(*gotPerms) != 2 || (*gotPerms)["contents"] != "read" || (*gotPerms)["metadata"] != "read" {
		t.Fatalf("unexpected token permissions: %v", gotPerms)
	}

	// Invalid repo rejected before minting.
	_, err = client.GitFetchOptions(context.Background(), "not-a-repo", testBaseSHA, testHeadSHA)
	assertRefusal(t, err, contract.RefusalArgumentInvalid)

	// Empty GitRemoteBase defaults to https://github.com.
	defaultClient := newTestClientWithKeyFile(t, srv.URL, pkcs8, WithClock(func() time.Time { return now }))
	defOpts, err := defaultClient.GitFetchOptions(context.Background(), testRepo, testBaseSHA, testHeadSHA)
	if err != nil {
		t.Fatalf("GitFetchOptions default remote: %v", err)
	}
	if defOpts.RemoteURL != "https://github.com/"+testRepo+".git" {
		t.Fatalf("default RemoteURL = %q", defOpts.RemoteURL)
	}
}
