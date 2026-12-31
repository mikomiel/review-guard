package github

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json/v2"
	"encoding/pem"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/mikomiel/review-guard/internal/config"
	"github.com/mikomiel/review-guard/internal/contract"
	"github.com/mikomiel/review-guard/internal/forge"
)

const (
	testBaseSHA     = "1111111111111111111111111111111111111111"
	testHeadSHA     = "2222222222222222222222222222222222222222"
	testOtherSHA    = "3333333333333333333333333333333333333333"
	testRepo        = "example-org/example-repo"
	testAppID       = int64(12345)
	testInstallID   = int64(67890)
	testAppSlug     = "my-reviewer"
	testAppIdentity = "my-reviewer[bot]"
	testEnvKeyVar   = "REVIEW_GUARD_TEST_APP_KEY"
)

var (
	sharedKeyOnce sync.Once
	sharedRSAKey  *rsa.PrivateKey
	sharedPKCS1   []byte
	sharedPKCS8   []byte
)

func getTestRSAKey(t *testing.T) (*rsa.PrivateKey, []byte, []byte) {
	t.Helper()
	sharedKeyOnce.Do(func() {
		key, err := rsa.GenerateKey(rand.Reader, 2048)
		if err != nil {
			panic(err)
		}
		sharedRSAKey = key
		sharedPKCS1 = pem.EncodeToMemory(&pem.Block{
			Type:  "RSA PRIVATE KEY",
			Bytes: x509.MarshalPKCS1PrivateKey(key),
		})
		der8, err := x509.MarshalPKCS8PrivateKey(key)
		if err != nil {
			panic(err)
		}
		sharedPKCS8 = pem.EncodeToMemory(&pem.Block{
			Type:  "PRIVATE KEY",
			Bytes: der8,
		})
	})
	return sharedRSAKey, sharedPKCS1, sharedPKCS8
}

func assertRefusal(t *testing.T, err error, want contract.RefusalCode) *contract.RefusalError {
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
	return ref
}

func writeJSONResp(t *testing.T, w http.ResponseWriter, status int, v any) {
	t.Helper()
	data, err := json.Marshal(v, json.Deterministic(true))
	if err != nil {
		t.Errorf("marshal response: %v", err)
		w.WriteHeader(http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_, _ = w.Write(data)
}

func verifyJWTBearer(t *testing.T, authHeader string, pub *rsa.PublicKey, wantAppID int64) {
	t.Helper()
	tok, ok := strings.CutPrefix(authHeader, "Bearer ")
	if !ok {
		t.Fatalf("Authorization header missing Bearer prefix: %q", authHeader)
	}
	parts := strings.Split(tok, ".")
	if len(parts) != 3 {
		t.Fatalf("JWT parts = %d, want 3", len(parts))
	}
	sig, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		t.Fatalf("decode JWT signature: %v", err)
	}
	digest := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	if err := rsa.VerifyPKCS1v15(pub, crypto.SHA256, digest[:], sig); err != nil {
		t.Fatalf("JWT signature invalid: %v", err)
	}
	headerBytes, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		t.Fatalf("decode JWT header: %v", err)
	}
	var hdr jwtHeader
	if err := json.Unmarshal(headerBytes, &hdr); err != nil {
		t.Fatalf("unmarshal JWT header: %v", err)
	}
	if hdr.Alg != "RS256" || hdr.Typ != "JWT" {
		t.Fatalf("JWT header = %+v, want RS256/JWT", hdr)
	}
	claimsBytes, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		t.Fatalf("decode JWT claims: %v", err)
	}
	var claims jwtClaims
	if err := json.Unmarshal(claimsBytes, &claims); err != nil {
		t.Fatalf("unmarshal JWT claims: %v", err)
	}
	wantIss := fmt.Sprintf("%d", wantAppID)
	if claims.Iss != wantIss {
		t.Fatalf("JWT iss = %q, want %q", claims.Iss, wantIss)
	}
	if claims.Exp-claims.Iat != 600 {
		t.Fatalf("JWT lifetime exp-iat = %d, want 600", claims.Exp-claims.Iat)
	}
}

func newTestClientWithKeyFile(t *testing.T, baseURL string, pemBytes []byte, opts ...Option) *Client {
	t.Helper()
	keyPath := filepath.Join(t.TempDir(), "app.pem")
	if err := os.WriteFile(keyPath, pemBytes, 0o600); err != nil {
		t.Fatalf("write key file: %v", err)
	}
	c, err := NewClient(config.GitHubConfig{
		AppID:          testAppID,
		InstallationID: testInstallID,
		Identity:       testAppIdentity,
		PrivateKeyFile: keyPath,
		APIBaseURL:     baseURL,
	}, opts...)
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	return c
}

func TestParseAndSignAppJWT(t *testing.T) {
	t.Parallel()

	rsaKey, pkcs1, pkcs8 := getTestRSAKey(t)
	now := time.Date(2026, 5, 1, 12, 0, 0, 0, time.UTC)

	for _, tc := range []struct {
		name string
		pem  []byte
	}{
		{name: "PKCS1", pem: pkcs1},
		{name: "PKCS8", pem: pkcs8},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			parsed, err := parseRSAPrivateKey(tc.pem)
			if err != nil {
				t.Fatalf("parseRSAPrivateKey: %v", err)
			}
			jwt, err := signAppJWT(testAppID, parsed, now)
			if err != nil {
				t.Fatalf("signAppJWT: %v", err)
			}
			verifyJWTBearer(t, "Bearer "+jwt, &rsaKey.PublicKey, testAppID)
			parts := strings.Split(jwt, ".")
			rawClaims, err := base64.RawURLEncoding.DecodeString(parts[1])
			if err != nil {
				t.Fatalf("decode claims: %v", err)
			}
			var claims jwtClaims
			if err := json.Unmarshal(rawClaims, &claims); err != nil {
				t.Fatalf("unmarshal claims: %v", err)
			}
			if claims.Iat != now.Add(-60*time.Second).Unix() {
				t.Fatalf("iat = %d, want %d", claims.Iat, now.Add(-60*time.Second).Unix())
			}
			if claims.Exp != now.Add(540*time.Second).Unix() {
				t.Fatalf("exp = %d, want %d", claims.Exp, now.Add(540*time.Second).Unix())
			}
		})
	}

	ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate ecdsa: %v", err)
	}
	ecDER, err := x509.MarshalPKCS8PrivateKey(ecKey)
	if err != nil {
		t.Fatalf("marshal ecdsa: %v", err)
	}
	ecPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: ecDER})

	weakKey, err := rsa.GenerateKey(rand.Reader, 1024)
	if err != nil {
		t.Fatalf("generate 1024-bit rsa: %v", err)
	}
	weakPEM := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(weakKey)})

	encryptedPEM := pem.EncodeToMemory(&pem.Block{
		Type:    "RSA PRIVATE KEY",
		Headers: map[string]string{"Proc-Type": "4,ENCRYPTED", "DEK-Info": "AES-128-CBC,00"},
		Bytes:   []byte("encrypted"),
	})

	invalidCases := []struct {
		name string
		pem  []byte
		want contract.RefusalCode
	}{
		{name: "empty", pem: []byte("   \n"), want: contract.RefusalAppKeyMissing},
		{name: "not pem", pem: []byte("not-a-key"), want: contract.RefusalAppKeyInvalid},
		{name: "non-RSA ECDSA", pem: ecPEM, want: contract.RefusalAppKeyInvalid},
		{name: "1024-bit RSA rejected", pem: weakPEM, want: contract.RefusalAppKeyInvalid},
		{name: "encrypted PEM rejected", pem: encryptedPEM, want: contract.RefusalAppKeyInvalid},
		{name: "extra trailing block", pem: append(slices.Clone(pkcs1), pkcs8...), want: contract.RefusalAppKeyInvalid},
		{name: "wrong block type", pem: pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: []byte("x")}), want: contract.RefusalAppKeyInvalid},
	}
	for _, tc := range invalidCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			_, err := parseRSAPrivateKey(tc.pem)
			assertRefusal(t, err, tc.want)
		})
	}
}

func TestNewClientValidation(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		cfg  config.GitHubConfig
		want contract.RefusalCode
	}{
		{
			name: "zero app id",
			cfg:  config.GitHubConfig{InstallationID: 1, Identity: testAppIdentity},
			want: contract.RefusalConfigInvalid,
		},
		{
			name: "zero installation id",
			cfg:  config.GitHubConfig{AppID: 1, Identity: testAppIdentity},
			want: contract.RefusalConfigInvalid,
		},
		{
			name: "invalid identity",
			cfg:  config.GitHubConfig{AppID: 1, InstallationID: 1, Identity: "bad identity!"},
			want: contract.RefusalAppIdentityInvalid,
		},
		{
			name: "plain http non-loopback rejected",
			cfg:  config.GitHubConfig{AppID: 1, InstallationID: 1, Identity: testAppIdentity, APIBaseURL: "http://api.example.test"},
			want: contract.RefusalConfigInvalid,
		},
		{
			name: "userinfo URL rejected",
			cfg:  config.GitHubConfig{AppID: 1, InstallationID: 1, Identity: testAppIdentity, APIBaseURL: "https://user:pass@api.example.test"},
			want: contract.RefusalConfigInvalid,
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			_, err := NewClient(tc.cfg)
			assertRefusal(t, err, tc.want)
		})
	}
}

func TestAppDedupIdentityAndPermissions(t *testing.T) {
	t.Parallel()

	rsaKey, _, pkcs8 := getTestRSAKey(t)
	now := time.Date(2026, 5, 1, 12, 0, 0, 0, time.UTC)

	var appCalls atomic.Int32
	var tokenCalls atomic.Int32

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/app":
			appCalls.Add(1)
			verifyJWTBearer(t, r.Header.Get("Authorization"), &rsaKey.PublicKey, testAppID)
			writeJSONResp(t, w, http.StatusOK, map[string]any{
				"id":          testAppID,
				"slug":        testAppSlug,
				"extra_field": "ignored-unknown-member",
				"permissions": map[string]string{
					"checks":        "read",
					"contents":      "read",
					"issues":        "write",
					"metadata":      "read",
					"pull_requests": "write",
				},
			})
		case fmt.Sprintf("/app/installations/%d/access_tokens", testInstallID):
			tokenCalls.Add(1)
			verifyJWTBearer(t, r.Header.Get("Authorization"), &rsaKey.PublicKey, testAppID)
			var reqBody struct {
				Permissions map[string]string `json:"permissions"`
			}
			if err := json.UnmarshalRead(r.Body, &reqBody); err != nil {
				t.Errorf("decode token req: %v", err)
			}
			writeJSONResp(t, w, http.StatusCreated, map[string]any{
				"token":       "test-review-tok-1",
				"expires_at":  now.Add(time.Hour).Format(time.RFC3339),
				"permissions": reqBody.Permissions,
				"unused_meta": true,
			})
		case "/repos/" + testRepo + "/pulls/7":
			writeJSONResp(t, w, http.StatusOK, map[string]any{
				"number":  7,
				"node_id": "PR_node_7",
				"state":   "open",
				"user":    map[string]string{"login": "author-user"},
				"base":    map[string]any{"ref": "main", "sha": testBaseSHA, "repo": map[string]string{"full_name": testRepo}},
				"head":    map[string]any{"ref": "feat", "sha": testHeadSHA, "repo": map[string]string{"full_name": testRepo}},
			})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	client := newTestClientWithKeyFile(t, srv.URL, pkcs8, WithClock(func() time.Time { return now }))

	var wg sync.WaitGroup
	errs := make(chan error, 8)
	for range 4 {
		wg.Add(2)
		go func() {
			defer wg.Done()
			id, err := client.GetIdentity(context.Background())
			if err == nil && id != testAppIdentity {
				err = fmt.Errorf("identity = %q, want %q", id, testAppIdentity)
			}
			errs <- err
		}()
		go func() {
			defer wg.Done()
			_, err := client.GetPullRequest(context.Background(), testRepo, 7)
			errs <- err
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatalf("concurrent call failed: %v", err)
		}
	}
	if got := appCalls.Load(); got != 1 {
		t.Fatalf("GET /app calls = %d, want 1", got)
	}
	if got := tokenCalls.Load(); got != 1 {
		t.Fatalf("POST access_tokens calls = %d, want 1", got)
	}

	// Mismatched slug, ID, missing permissions, invalid slug.
	badCases := []struct {
		name string
		resp map[string]any
		want contract.RefusalCode
		call func(c *Client) error
	}{
		{
			name: "slug mismatch",
			resp: map[string]any{"id": testAppID, "slug": "other-app", "permissions": map[string]string{"contents": "read", "metadata": "read", "pull_requests": "write"}},
			want: contract.RefusalAppIdentityMismatch,
			call: func(c *Client) error { _, err := c.GetIdentity(context.Background()); return err },
		},
		{
			name: "app id mismatch",
			resp: map[string]any{"id": 99999, "slug": testAppSlug, "permissions": map[string]string{"contents": "read", "metadata": "read", "pull_requests": "write"}},
			want: contract.RefusalAppIdentityMismatch,
			call: func(c *Client) error { _, err := c.GetIdentity(context.Background()); return err },
		},
		{
			name: "invalid slug",
			resp: map[string]any{"id": testAppID, "slug": "", "permissions": map[string]string{"contents": "read", "metadata": "read", "pull_requests": "write"}},
			want: contract.RefusalAppIdentityInvalid,
			call: func(c *Client) error { _, err := c.GetIdentity(context.Background()); return err },
		},
		{
			name: "missing pull_requests write permission",
			resp: map[string]any{"id": testAppID, "slug": testAppSlug, "permissions": map[string]string{"contents": "read", "metadata": "read", "pull_requests": "read"}},
			want: contract.RefusalAppPermissionMissing,
			call: func(c *Client) error { _, err := c.GetIdentity(context.Background()); return err },
		},
		{
			name: "empty permissions map",
			resp: map[string]any{"id": testAppID, "slug": testAppSlug, "permissions": map[string]string{}},
			want: contract.RefusalAppPermissionMissing,
			call: func(c *Client) error { _, err := c.GetIdentity(context.Background()); return err },
		},
		{
			name: "ci read missing checks permission",
			resp: map[string]any{"id": testAppID, "slug": testAppSlug, "permissions": map[string]string{"contents": "read", "metadata": "read", "pull_requests": "read"}},
			want: contract.RefusalAppPermissionMissing,
			call: func(c *Client) error {
				_, err := c.InstallationToken(context.Background(), CIReadTokenPermissions())
				return err
			},
		},
	}

	for _, tc := range badCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/app" {
					writeJSONResp(t, w, http.StatusOK, tc.resp)
					return
				}
				w.WriteHeader(http.StatusNotFound)
			}))
			defer s.Close()
			c := newTestClientWithKeyFile(t, s.URL, pkcs8, WithClock(func() time.Time { return now }))
			assertRefusal(t, tc.call(c), tc.want)
		})
	}
}

func TestInstallationTokenScopingAndCache(t *testing.T) {
	t.Parallel()

	_, _, pkcs8 := getTestRSAKey(t)
	now := time.Date(2026, 5, 1, 12, 0, 0, 0, time.UTC)
	var mu sync.Mutex
	curNow := now
	clock := func() time.Time {
		mu.Lock()
		defer mu.Unlock()
		return curNow
	}

	var tokenCalls atomic.Int32
	var appCalls atomic.Int32
	var nextRespPerms atomic.Pointer[map[string]string]

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/app":
			appCalls.Add(1)
			writeJSONResp(t, w, http.StatusOK, map[string]any{
				"id":   testAppID,
				"slug": testAppSlug,
				"permissions": map[string]string{
					"checks":        "read",
					"contents":      "read",
					"issues":        "write",
					"metadata":      "read",
					"pull_requests": "write",
				},
			})
		case fmt.Sprintf("/app/installations/%d/access_tokens", testInstallID):
			n := tokenCalls.Add(1)
			var reqBody struct {
				Permissions map[string]string `json:"permissions"`
			}
			if err := json.UnmarshalRead(r.Body, &reqBody); err != nil {
				t.Errorf("decode token body: %v", err)
			}
			granted := reqBody.Permissions
			if override := nextRespPerms.Load(); override != nil {
				granted = *override
			}
			writeJSONResp(t, w, http.StatusCreated, map[string]any{
				"token":       fmt.Sprintf("test-token-%04d", n),
				"expires_at":  clock().Add(10 * time.Minute).Format(time.RFC3339),
				"permissions": granted,
			})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	client := newTestClientWithKeyFile(t, srv.URL, pkcs8, WithClock(clock), WithTokenReuseMargin(300*time.Second))

	// Request-side refusals happen BEFORE any HTTP call.
	for _, tc := range []struct {
		name  string
		perms map[string]string
	}{
		{name: "contents write", perms: map[string]string{"contents": "write", "metadata": "read"}},
		{name: "contents admin", perms: map[string]string{"contents": "admin", "metadata": "read"}},
		{name: "missing contents", perms: map[string]string{"metadata": "read"}},
		{name: "empty map", perms: map[string]string{}},
		{name: "unknown level", perms: map[string]string{"contents": "read", "metadata": "super"}},
	} {
		t.Run("request_refuse_"+tc.name, func(t *testing.T) {
			_, err := client.InstallationToken(context.Background(), tc.perms)
			assertRefusal(t, err, contract.RefusalAppTokenOverscoped)
		})
	}
	if appCalls.Load() != 0 || tokenCalls.Load() != 0 {
		t.Fatalf("expected 0 HTTP calls on request-side overscoped refusal, got app=%d token=%d", appCalls.Load(), tokenCalls.Load())
	}

	// Response-side overscoping refusals MUST NOT be cached.
	respBad := []struct {
		name    string
		granted map[string]string
		want    contract.RefusalCode
	}{
		{
			name:    "unrequested permission",
			granted: map[string]string{"contents": "read", "metadata": "read", "pull_requests": "write", "issues": "read"},
			want:    contract.RefusalAppTokenOverscoped,
		},
		{
			name:    "elevated level",
			granted: map[string]string{"contents": "write", "metadata": "read", "pull_requests": "write"},
			want:    contract.RefusalAppTokenOverscoped,
		},
		{
			name:    "unknown level",
			granted: map[string]string{"contents": "read", "metadata": "manage", "pull_requests": "write"},
			want:    contract.RefusalAppTokenOverscoped,
		},
		{
			name:    "empty granted",
			granted: map[string]string{},
			want:    contract.RefusalAppTokenOverscoped,
		},
		{
			name:    "omitted requested permission",
			granted: map[string]string{"contents": "read", "metadata": "read"},
			want:    contract.RefusalAppPermissionMissing,
		},
	}
	for _, tc := range respBad {
		before := tokenCalls.Load()
		granted := tc.granted
		nextRespPerms.Store(&granted)
		_, err := client.InstallationToken(context.Background(), ReviewTokenPermissions())
		assertRefusal(t, err, tc.want)
		if tokenCalls.Load() != before+1 {
			t.Fatalf("%s: expected mint attempt", tc.name)
		}
	}

	// Valid review and CI-read tokens are cached separately.
	nextRespPerms.Store(nil)
	reviewTok1, err := client.InstallationToken(context.Background(), ReviewTokenPermissions())
	if err != nil {
		t.Fatalf("review token 1: %v", err)
	}
	reviewTok2, err := client.InstallationToken(context.Background(), ReviewTokenPermissions())
	if err != nil {
		t.Fatalf("review token 2: %v", err)
	}
	if reviewTok1 != reviewTok2 {
		t.Fatalf("expected cached review token reuse: %q vs %q", reviewTok1, reviewTok2)
	}
	ciTok, err := client.InstallationToken(context.Background(), CIReadTokenPermissions())
	if err != nil {
		t.Fatalf("ci token: %v", err)
	}
	if ciTok == reviewTok1 {
		t.Fatalf("expected distinct cache entry for CIReadTokenPermissions")
	}
	if appCalls.Load() != 1 {
		t.Fatalf("GET /app calls = %d, want 1", appCalls.Load())
	}

	// Advance clock inside reuse margin (6 minutes into 10-minute lifetime -> 4 min left < 5 min margin).
	beforeExpiry := tokenCalls.Load()
	mu.Lock()
	curNow = now.Add(6 * time.Minute)
	mu.Unlock()
	reviewTok3, err := client.InstallationToken(context.Background(), ReviewTokenPermissions())
	if err != nil {
		t.Fatalf("review token 3: %v", err)
	}
	if reviewTok3 == reviewTok1 {
		t.Fatalf("expected token refresh inside reuse margin")
	}
	if tokenCalls.Load() != beforeExpiry+1 {
		t.Fatalf("expected exactly one refresh call")
	}
}

func TestKeyLoaderEnvAndFile(t *testing.T) {
	_, _, pkcs8 := getTestRSAKey(t)

	// Missing env var.
	t.Setenv(testEnvKeyVar, "")
	_, err := loadPrivateKeyEnv(testEnvKeyVar)
	assertRefusal(t, err, contract.RefusalAppKeyMissing)

	// Oversized env var.
	t.Setenv(testEnvKeyVar, strings.Repeat("A", int(maxPrivateKeyBytes)+1))
	_, err = loadPrivateKeyEnv(testEnvKeyVar)
	assertRefusal(t, err, contract.RefusalAppKeyInvalid)

	// Valid env var.
	t.Setenv(testEnvKeyVar, string(pkcs8))
	got, err := loadPrivateKeyEnv(testEnvKeyVar)
	if err != nil {
		t.Fatalf("loadPrivateKeyEnv valid: %v", err)
	}
	if !bytes.Equal(got, pkcs8) {
		t.Fatalf("loadPrivateKeyEnv content mismatch")
	}

	dir := t.TempDir()
	// Missing file.
	_, err = loadPrivateKeyFile(filepath.Join(dir, "missing.pem"))
	assertRefusal(t, err, contract.RefusalAppConfigMissing)

	// Empty file.
	emptyFile := filepath.Join(dir, "empty.pem")
	if err := os.WriteFile(emptyFile, []byte("  \n"), 0o600); err != nil {
		t.Fatalf("write empty: %v", err)
	}
	_, err = loadPrivateKeyFile(emptyFile)
	assertRefusal(t, err, contract.RefusalAppKeyMissing)

	// Oversized file.
	bigFile := filepath.Join(dir, "big.pem")
	if err := os.WriteFile(bigFile, bytes.Repeat([]byte("A"), int(maxPrivateKeyBytes)+1), 0o600); err != nil {
		t.Fatalf("write big: %v", err)
	}
	_, err = loadPrivateKeyFile(bigFile)
	assertRefusal(t, err, contract.RefusalAppKeyInvalid)
}

func TestKeyCmdHelper(t *testing.T) {
	if len(os.Args) < 3 || os.Args[len(os.Args)-2] != "--key-helper" {
		return
	}
	mode := os.Args[len(os.Args)-1]
	switch mode {
	case "check-env":
		if os.Getenv("SHOULD_NOT_LEAK") != "" {
			os.Exit(9)
		}
		_, _, pkcs8 := getTestRSAKey(t)
		_, _ = os.Stdout.Write(pkcs8)
		os.Exit(0)
	case "overflow":
		_, _ = os.Stdout.Write(bytes.Repeat([]byte("X"), int(maxPrivateKeyBytes)+64))
		os.Exit(0)
	case "empty":
		os.Exit(0)
	case "fail-secret":
		leak := "ghs" + "_" + strings.Repeat("b", 24)
		_, _ = os.Stdout.Write([]byte(leak + "\x1b[31mboom\x1b[0m"))
		os.Exit(2)
	}
}

func TestLoadPrivateKeyCmdCrossPlatform(t *testing.T) {
	exe, err := os.Executable()
	if err != nil {
		t.Fatalf("os.Executable: %v", err)
	}
	t.Setenv("SHOULD_NOT_LEAK", "must-be-stripped")

	red := newRedactor()
	data, err := loadPrivateKeyCmd(context.Background(), []string{exe, "-test.run=^TestKeyCmdHelper$", "--", "--key-helper", "check-env"}, 5*time.Second, red)
	if err != nil {
		t.Fatalf("loadPrivateKeyCmd check-env: %v", err)
	}
	if _, err := parseRSAPrivateKey(data); err != nil {
		t.Fatalf("parse returned key: %v", err)
	}

	_, err = loadPrivateKeyCmd(context.Background(), []string{exe, "-test.run=^TestKeyCmdHelper$", "--", "--key-helper", "overflow"}, 5*time.Second, red)
	assertRefusal(t, err, contract.RefusalAppKeyInvalid)

	_, err = loadPrivateKeyCmd(context.Background(), []string{exe, "-test.run=^TestKeyCmdHelper$", "--", "--key-helper", "empty"}, 5*time.Second, red)
	assertRefusal(t, err, contract.RefusalAppKeyMissing)

	_, err = loadPrivateKeyCmd(context.Background(), []string{exe, "-test.run=^TestKeyCmdHelper$", "--", "--key-helper", "fail-secret"}, 5*time.Second, red)
	ref := assertRefusal(t, err, contract.RefusalAppKeyInvalid)
	leak := "ghs" + "_" + strings.Repeat("b", 24)
	if strings.Contains(ref.Error(), leak) || strings.Contains(ref.Error(), "\x1b") {
		t.Fatalf("error leaked secret or ANSI: %q", ref.Error())
	}
}

func setupStandardMockServer(t *testing.T, extra http.HandlerFunc) (*httptest.Server, *Client) {
	t.Helper()
	_, _, pkcs8 := getTestRSAKey(t)
	now := time.Date(2026, 5, 1, 12, 0, 0, 0, time.UTC)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/app":
			writeJSONResp(t, w, http.StatusOK, map[string]any{
				"id":   testAppID,
				"slug": testAppSlug,
				"permissions": map[string]string{
					"checks":        "read",
					"contents":      "read",
					"issues":        "write",
					"metadata":      "read",
					"pull_requests": "write",
				},
			})
		case fmt.Sprintf("/app/installations/%d/access_tokens", testInstallID):
			var reqBody struct {
				Permissions map[string]string `json:"permissions"`
			}
			_ = json.UnmarshalRead(r.Body, &reqBody)
			writeJSONResp(t, w, http.StatusCreated, map[string]any{
				"token":       "test-install-tok-1",
				"expires_at":  now.Add(time.Hour).Format(time.RFC3339),
				"permissions": reqBody.Permissions,
			})
		default:
			extra(w, r)
		}
	}))
	t.Cleanup(srv.Close)

	client := newTestClientWithKeyFile(t, srv.URL, pkcs8, WithClock(func() time.Time { return now }))
	return srv, client
}

func TestPaginationCapHistoryUnreadable(t *testing.T) {
	t.Parallel()

	_, client := setupStandardMockServer(t, func(w http.ResponseWriter, r *http.Request) {
		page := r.URL.Query().Get("page")
		switch r.URL.Path {
		case "/repos/" + testRepo + "/pulls/1/reviews":
			// 10 full pages of 100 items -> HISTORY_UNREADABLE.
			items := make([]map[string]any, 100)
			for i := range items {
				items[i] = map[string]any{"id": i + 1, "state": "COMMENTED", "user": map[string]string{"login": "reviewer"}}
			}
			writeJSONResp(t, w, http.StatusOK, items)
		case "/repos/" + testRepo + "/issues/1/comments":
			// Page 1 has 100 items, page 2 has 2 items -> succeeds with 102 items.
			count := 100
			if page == "2" {
				count = 2
			}
			items := make([]map[string]any, count)
			for i := range items {
				items[i] = map[string]any{"id": i + 1, "body": "ok", "user": map[string]string{"login": "u"}}
			}
			writeJSONResp(t, w, http.StatusOK, items)
		case "/repos/" + testRepo + "/pulls/1/comments":
			// Fewer than 100 items but Link: rel="next" persisted through page 10 -> HISTORY_UNREADABLE.
			w.Header().Set("Link", `<https://api.example.test/next?page=99>; rel="next"`)
			writeJSONResp(t, w, http.StatusOK, []map[string]any{
				{"id": 1, "body": "x", "user": map[string]string{"login": "u"}},
			})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	})

	_, err := client.ListReviews(context.Background(), testRepo, 1)
	assertRefusal(t, err, contract.RefusalHistoryUnreadable)

	comments, err := client.ListIssueComments(context.Background(), testRepo, 1)
	if err != nil {
		t.Fatalf("ListIssueComments: %v", err)
	}
	if len(comments) != 102 {
		t.Fatalf("len(comments) = %d, want 102", len(comments))
	}

	_, err = client.ListReviewComments(context.Background(), testRepo, 1)
	assertRefusal(t, err, contract.RefusalHistoryUnreadable)
}

func TestAPIRedirectRefused(t *testing.T) {
	t.Parallel()

	var targetHits atomic.Int32
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		targetHits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer target.Close()

	_, _, pkcs8 := getTestRSAKey(t)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, target.URL+r.URL.Path, http.StatusFound)
	}))
	defer srv.Close()

	client := newTestClientWithKeyFile(t, srv.URL, pkcs8)
	_, err := client.GetIdentity(context.Background())
	assertRefusal(t, err, contract.RefusalForgeError)
	if targetHits.Load() != 0 {
		t.Fatalf("API redirect was followed (%d hits)", targetHits.Load())
	}
}

func TestCompareDiffAncestryAndLimits(t *testing.T) {
	t.Parallel()

	sampleDiff := "diff --git a/a.go b/a.go\n--- a/a.go\n+++ b/a.go\n@@ -1 +1 @@\n-old\n+new\n"
	wantHash := sha256.Sum256([]byte(sampleDiff))
	wantHashHex := hex.EncodeToString(wantHash[:])

	var sawPullsDiff atomic.Bool
	var mode atomic.Pointer[string]
	setMode := func(s string) { mode.Store(&s) }
	getMode := func() string { return *mode.Load() }
	setMode("ok")
	_, client := setupStandardMockServer(t, func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/repos/"+testRepo+"/pulls/") {
			sawPullsDiff.Store(true)
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		if r.URL.Path != "/repos/"+testRepo+"/compare/"+testBaseSHA+"..."+testHeadSHA {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		curMode := getMode()
		if r.Header.Get("Accept") == "application/vnd.github.diff" {
			if curMode == "ratelimit_diff" {
				w.Header().Set("X-RateLimit-Remaining", "0")
				writeJSONResp(t, w, http.StatusForbidden, map[string]string{"message": "API rate limit exceeded"})
				return
			}
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(sampleDiff))
			return
		}
		switch curMode {
		case "ok", "ratelimit_diff":
			writeJSONResp(t, w, http.StatusOK, map[string]any{
				"status":            "ahead",
				"ahead_by":          1,
				"total_commits":     1,
				"base_commit":       map[string]string{"sha": testBaseSHA},
				"merge_base_commit": map[string]string{"sha": testBaseSHA},
				"commits":           []map[string]string{{"sha": testHeadSHA}},
				"files": []map[string]string{
					{"filename": "b.go", "previous_filename": "a.go"},
					{"filename": "b.go"},
				},
			})
		case "diverged":
			writeJSONResp(t, w, http.StatusOK, map[string]any{
				"status":            "diverged",
				"base_commit":       map[string]string{"sha": testBaseSHA},
				"merge_base_commit": map[string]string{"sha": testOtherSHA},
			})
		case "missing_merge_base":
			writeJSONResp(t, w, http.StatusOK, map[string]any{
				"status":      "ahead",
				"base_commit": map[string]string{"sha": testBaseSHA},
			})
		case "wrong_head":
			writeJSONResp(t, w, http.StatusOK, map[string]any{
				"status":            "ahead",
				"total_commits":     1,
				"base_commit":       map[string]string{"sha": testBaseSHA},
				"merge_base_commit": map[string]string{"sha": testBaseSHA},
				"commits":           []map[string]string{{"sha": testOtherSHA}},
			})
		case "not_found":
			writeJSONResp(t, w, http.StatusNotFound, map[string]string{"message": "not found"})
		case "unprocessable":
			writeJSONResp(t, w, http.StatusUnprocessableEntity, map[string]string{"message": "no common ancestor"})
		case "server_error":
			writeJSONResp(t, w, http.StatusInternalServerError, map[string]string{"message": "boom"})
		}
	})

	res, err := client.CompareDiff(context.Background(), testRepo, testBaseSHA, testHeadSHA, 0)
	if err != nil {
		t.Fatalf("CompareDiff ok: %v", err)
	}
	if sawPullsDiff.Load() {
		t.Fatalf("CompareDiff must never hit mutable pulls/N endpoint")
	}
	if res.DiffSHA256 != wantHashHex || res.DiffBytes != int64(len(sampleDiff)) || res.MergeBaseSHA != testBaseSHA {
		t.Fatalf("CompareDiff unexpected result: %+v", res)
	}
	if !slices.Equal(res.ChangedPaths, []string{"a.go", "b.go"}) {
		t.Fatalf("ChangedPaths = %v, want [a.go b.go]", res.ChangedPaths)
	}

	_, err = client.CompareDiff(context.Background(), testRepo, testBaseSHA, testHeadSHA, int64(len(sampleDiff))-1)
	assertRefusal(t, err, contract.RefusalDiffTooLarge)

	_, err = client.CompareDiff(context.Background(), testRepo, "main", testHeadSHA, 0)
	assertRefusal(t, err, contract.RefusalRefInvalid)

	setMode("ratelimit_diff")
	_, err = client.CompareDiff(context.Background(), testRepo, testBaseSHA, testHeadSHA, 8)
	assertRefusal(t, err, contract.RefusalForgeRateLimited)

	setMode("diverged")
	_, err = client.CompareDiff(context.Background(), testRepo, testBaseSHA, testHeadSHA, 0)
	assertRefusal(t, err, contract.RefusalBaseMismatch)
	if !errors.Is(err, forge.ErrCompareNotAncestor) {
		t.Fatalf("diverged should wrap ErrCompareNotAncestor: %v", err)
	}

	setMode("missing_merge_base")
	_, err = client.CompareDiff(context.Background(), testRepo, testBaseSHA, testHeadSHA, 0)
	assertRefusal(t, err, contract.RefusalBaseMismatch)

	setMode("wrong_head")
	_, err = client.CompareDiff(context.Background(), testRepo, testBaseSHA, testHeadSHA, 0)
	assertRefusal(t, err, contract.RefusalHeadMismatch)
	if errors.Is(err, forge.ErrCompareNotAncestor) {
		t.Fatalf("wrong_head must not wrap ErrCompareNotAncestor: %v", err)
	}

	setMode("not_found")
	_, err = client.CompareDiff(context.Background(), testRepo, testBaseSHA, testHeadSHA, 0)
	assertRefusal(t, err, contract.RefusalForgeError)
	if !errors.Is(err, forge.ErrCompareNotAncestor) {
		t.Fatalf("404 compare should wrap ErrCompareNotAncestor: %v", err)
	}

	setMode("unprocessable")
	_, err = client.CompareDiff(context.Background(), testRepo, testBaseSHA, testHeadSHA, 0)
	assertRefusal(t, err, contract.RefusalForgeError)
	if !errors.Is(err, forge.ErrCompareNotAncestor) {
		t.Fatalf("422 compare should wrap ErrCompareNotAncestor: %v", err)
	}

	setMode("server_error")
	_, err = client.CompareDiff(context.Background(), testRepo, testBaseSHA, testHeadSHA, 0)
	assertRefusal(t, err, contract.RefusalForgeError)
	if errors.Is(err, forge.ErrCompareNotAncestor) {
		t.Fatalf("500 compare must not wrap ErrCompareNotAncestor: %v", err)
	}
}

func TestIssueCommentRoutePermissions(t *testing.T) {
	t.Parallel()

	_, _, pkcs8 := getTestRSAKey(t)
	now := time.Date(2026, 5, 1, 12, 0, 0, 0, time.UTC)

	var mu sync.Mutex
	var requested []map[string]string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/app":
			writeJSONResp(t, w, http.StatusOK, map[string]any{
				"id":   testAppID,
				"slug": testAppSlug,
				"permissions": map[string]string{
					"contents":      "read",
					"issues":        "write",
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
			mu.Lock()
			requested = append(requested, cloned)
			n := len(requested)
			mu.Unlock()
			writeJSONResp(t, w, http.StatusCreated, map[string]any{
				"token":       fmt.Sprintf("test-route-tok-%d", n),
				"expires_at":  now.Add(time.Hour).Format(time.RFC3339),
				"permissions": reqBody.Permissions,
			})
		case "/repos/" + testRepo + "/issues/5/comments":
			if r.Method == http.MethodPost {
				writeJSONResp(t, w, http.StatusCreated, map[string]any{"id": 10, "html_url": "https://example.test/c/10"})
				return
			}
			writeJSONResp(t, w, http.StatusOK, []map[string]any{})
		case "/repos/" + testRepo + "/pulls/5/comments":
			writeJSONResp(t, w, http.StatusOK, []map[string]any{})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	client := newTestClientWithKeyFile(t, srv.URL, pkcs8, WithClock(func() time.Time { return now }))

	if _, err := client.ListIssueComments(context.Background(), testRepo, 5); err != nil {
		t.Fatalf("ListIssueComments: %v", err)
	}
	if _, err := client.ListReviewComments(context.Background(), testRepo, 5); err != nil {
		t.Fatalf("ListReviewComments: %v", err)
	}
	if _, err := client.PostComment(context.Background(), forge.PostCommentRequest{
		Repository: testRepo, PullRequest: 5, Body: "note",
	}); err != nil {
		t.Fatalf("PostComment: %v", err)
	}

	want := []map[string]string{
		IssueCommentReadPermissions(),
		ReviewTokenPermissions(),
		IssueCommentWritePermissions(),
	}
	mu.Lock()
	got := append([]map[string]string(nil), requested...)
	mu.Unlock()
	if len(got) != len(want) {
		t.Fatalf("token requests = %d, want %d (%v)", len(got), len(want), got)
	}
	for i := range want {
		if len(got[i]) != len(want[i]) {
			t.Fatalf("req[%d] = %v, want %v", i, got[i], want[i])
		}
		for k, v := range want[i] {
			if got[i][k] != v {
				t.Fatalf("req[%d][%s] = %q, want %q", i, k, got[i][k], v)
			}
		}
	}
}

func TestCompareDiffOver300FilesAndIncompleteCap(t *testing.T) {
	t.Parallel()

	var diffBuf strings.Builder
	wantPaths := make([]string, 0, 353)
	metaFiles := make([]map[string]string, 0, 300)
	for i := range 350 {
		p := fmt.Sprintf("dir/file-%03d.txt", i)
		wantPaths = append(wantPaths, p)
		if i < 300 {
			metaFiles = append(metaFiles, map[string]string{"filename": p})
		}
		fmt.Fprintf(&diffBuf, "diff --git a/%s b/%s\n--- a/%s\n+++ b/%s\n@@ -1,2 +1,2 @@\n old\n--- a/fake-old-%03d.txt\n+++ b/fake-new-%03d.txt\n", p, p, p, p, i, i)
	}
	// Rename with C-quoted UTF-8 filename (é = \303\251) and a binary file.
	diffBuf.WriteString("diff --git \"a/caf\\303\\251-old.txt\" \"b/caf\\303\\251-new.txt\"\n")
	diffBuf.WriteString("similarity index 100%\n")
	diffBuf.WriteString("rename from \"caf\\303\\251-old.txt\"\n")
	diffBuf.WriteString("rename to \"caf\\303\\251-new.txt\"\n")
	diffBuf.WriteString("diff --git a/assets/logo.png b/assets/logo.png\n")
	diffBuf.WriteString("Binary files a/assets/logo.png and b/assets/logo.png differ\n")
	wantPaths = append(wantPaths, "café-old.txt", "café-new.txt", "assets/logo.png")
	slices.Sort(wantPaths)

	var diffPayload atomic.Pointer[string]
	fullDiff := diffBuf.String()
	diffPayload.Store(&fullDiff)

	_, client := setupStandardMockServer(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/repos/"+testRepo+"/compare/"+testBaseSHA+"..."+testHeadSHA {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		if r.Header.Get("Accept") == "application/vnd.github.diff" {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(*diffPayload.Load()))
			return
		}
		writeJSONResp(t, w, http.StatusOK, map[string]any{
			"status":            "ahead",
			"total_commits":     1,
			"base_commit":       map[string]string{"sha": testBaseSHA},
			"merge_base_commit": map[string]string{"sha": testBaseSHA},
			"commits":           []map[string]string{{"sha": testHeadSHA}},
			"files":             metaFiles,
		})
	})

	res, err := client.CompareDiff(context.Background(), testRepo, testBaseSHA, testHeadSHA, 0)
	if err != nil {
		t.Fatalf("CompareDiff >300 files: %v", err)
	}
	if !slices.Equal(res.ChangedPaths, wantPaths) {
		t.Fatalf("ChangedPaths count=%d, want %d", len(res.ChangedPaths), len(wantPaths))
	}

	// Incomplete diff when metadata hit 300-file cap fails closed.
	shortDiff := "diff --git a/only-one.txt b/only-one.txt\n--- a/only-one.txt\n+++ b/only-one.txt\n"
	diffPayload.Store(&shortDiff)
	_, err = client.CompareDiff(context.Background(), testRepo, testBaseSHA, testHeadSHA, 0)
	assertRefusal(t, err, contract.RefusalHistoryUnreadable)

	// Unparseable C-quoted diff path when metadata hit 300-file cap fails closed.
	badDiff := "diff --git \"a/unterminated b/x\n"
	diffPayload.Store(&badDiff)
	_, err = client.CompareDiff(context.Background(), testRepo, testBaseSHA, testHeadSHA, 0)
	assertRefusal(t, err, contract.RefusalHistoryUnreadable)
}

func TestDownloadTarballRedirectsAndCap(t *testing.T) {
	t.Parallel()

	payload := []byte("0123456789abcdef")

	var crossHostAuth atomic.Pointer[string]
	cdn := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/double" {
			http.Redirect(w, r, "/archive", http.StatusFound)
			return
		}
		auth := r.Header.Get("Authorization")
		crossHostAuth.Store(&auth)
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(payload)
	}))
	defer cdn.Close()

	var sameHostAuth atomic.Pointer[string]
	var mode atomic.Pointer[string]
	setMode := func(s string) { mode.Store(&s) }
	getMode := func() string { return *mode.Load() }
	setMode("cross")
	var apiURL atomic.Pointer[string]
	srv, client := setupStandardMockServer(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/same-target" {
			auth := r.Header.Get("Authorization")
			sameHostAuth.Store(&auth)
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(payload)
			return
		}
		switch getMode() {
		case "cross":
			http.Redirect(w, r, cdn.URL+"/archive", http.StatusFound)
		case "same":
			http.Redirect(w, r, *apiURL.Load()+"/same-target", http.StatusFound)
		case "double":
			http.Redirect(w, r, cdn.URL+"/double", http.StatusFound)
		case "bad_scheme":
			http.Redirect(w, r, "http://codeload.example.test/archive", http.StatusFound)
		case "userinfo":
			http.Redirect(w, r, "https://user:pass@codeload.example.test/archive", http.StatusFound)
		case "direct_exact":
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(payload)
		}
	})
	baseURL := srv.URL
	apiURL.Store(&baseURL)

	// Cross-origin redirect strips Authorization.
	var buf bytes.Buffer
	n, err := client.DownloadTarball(context.Background(), testRepo, testHeadSHA, 1024, &buf)
	if err != nil {
		t.Fatalf("cross redirect: %v", err)
	}
	if n != int64(len(payload)) || !bytes.Equal(buf.Bytes(), payload) {
		t.Fatalf("cross redirect body mismatch: n=%d got=%q", n, buf.Bytes())
	}
	if got := crossHostAuth.Load(); got != nil && *got != "" {
		t.Fatalf("Authorization header leaked cross-origin: %q", *got)
	}

	// Same-origin redirect preserves Authorization.
	setMode("same")
	buf.Reset()
	if _, err := client.DownloadTarball(context.Background(), testRepo, testHeadSHA, 1024, &buf); err != nil {
		t.Fatalf("same redirect: %v", err)
	}
	if got := sameHostAuth.Load(); got == nil || !strings.HasPrefix(*got, "Bearer ") {
		t.Fatalf("same-origin redirect stripped Authorization")
	}

	for _, tc := range []string{"double", "bad_scheme", "userinfo"} {
		setMode(tc)
		buf.Reset()
		_, err := client.DownloadTarball(context.Background(), testRepo, testHeadSHA, 1024, &buf)
		assertRefusal(t, err, contract.RefusalForgeError)
	}

	// Exact limit passes; limit+1 fails without writing overflow byte.
	setMode("direct_exact")
	buf.Reset()
	n, err = client.DownloadTarball(context.Background(), testRepo, testHeadSHA, int64(len(payload)), &buf)
	if err != nil || n != int64(len(payload)) {
		t.Fatalf("exact cap: n=%d err=%v", n, err)
	}
	buf.Reset()
	n, err = client.DownloadTarball(context.Background(), testRepo, testHeadSHA, int64(len(payload))-1, &buf)
	assertRefusal(t, err, contract.RefusalDiffTooLarge)
	if n != int64(len(payload))-1 || buf.Len() != len(payload)-1 {
		t.Fatalf("overflow wrote beyond limit: n=%d len=%d", n, buf.Len())
	}
}

func TestGraphQLReviewEvidenceAndRateLimits(t *testing.T) {
	t.Parallel()

	var mode atomic.Pointer[string]
	setMode := func(s string) { mode.Store(&s) }
	getMode := func() string { return *mode.Load() }
	setMode("events")
	_, client := setupStandardMockServer(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/graphql" {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		switch getMode() {
		case "events":
			writeJSONResp(t, w, http.StatusOK, map[string]any{
				"data": map[string]any{
					"node": map[string]any{
						"__typename":   "PullRequestReview",
						"id":           "PRR_1",
						"submittedAt":  "2026-05-01T10:00:00Z",
						"updatedAt":    "2026-05-01T10:05:00Z",
						"lastEditedAt": "2026-05-01T10:05:00Z",
						"pullRequest": map[string]any{
							"timelineItems": map[string]any{
								"totalCount": 2,
								"pageInfo":   map[string]bool{"hasPreviousPage": false},
								"nodes": []map[string]string{
									{"__typename": "BaseRefChangedEvent", "createdAt": "2026-05-01T10:02:00Z", "previousRefName": "main", "currentRefName": "release"},
									{"__typename": "AutomaticBaseChangeSucceededEvent", "createdAt": "2026-05-01T10:03:00Z", "oldBase": "release", "newBase": "main"},
								},
							},
						},
					},
				},
			})
		case "rate_limited":
			writeJSONResp(t, w, http.StatusOK, map[string]any{
				"errors": []map[string]string{
					{"type": "RATE_LIMITED", "message": "API rate limit exceeded"},
				},
			})
		case "truncated":
			writeJSONResp(t, w, http.StatusOK, map[string]any{
				"data": map[string]any{
					"node": map[string]any{
						"__typename": "PullRequestReview",
						"id":         "PRR_1",
						"pullRequest": map[string]any{
							"timelineItems": map[string]any{
								"totalCount": 105,
								"pageInfo":   map[string]bool{"hasPreviousPage": true},
								"nodes":      []map[string]string{},
							},
						},
					},
				},
			})
		case "gql_error":
			writeJSONResp(t, w, http.StatusOK, map[string]any{
				"errors": []map[string]string{{"type": "NOT_FOUND", "message": "missing node"}},
			})
		}
	})

	ev, err := client.GetReviewEvidence(context.Background(), "PRR_1")
	if err != nil {
		t.Fatalf("GetReviewEvidence events: %v", err)
	}
	if !ev.BaseRefChanged || len(ev.BaseRefEvents) != 2 || ev.LastEditedAt != "2026-05-01T10:05:00Z" {
		t.Fatalf("unexpected evidence: %+v", ev)
	}
	if ev.BaseRefEvents[1].PreviousRefName != "release" || ev.BaseRefEvents[1].CurrentRefName != "main" {
		t.Fatalf("unexpected automatic base change event: %+v", ev.BaseRefEvents[1])
	}

	setMode("rate_limited")
	_, err = client.GetReviewEvidence(context.Background(), "PRR_1")
	assertRefusal(t, err, contract.RefusalForgeRateLimited)

	setMode("truncated")
	_, err = client.GetReviewEvidence(context.Background(), "PRR_1")
	assertRefusal(t, err, contract.RefusalHistoryUnreadable)

	setMode("gql_error")
	_, err = client.GetReviewEvidence(context.Background(), "PRR_1")
	assertRefusal(t, err, contract.RefusalForgeError)
}

func TestPostReviewPostCommentAndRedaction(t *testing.T) {
	t.Parallel()

	_, _, pkcs8 := getTestRSAKey(t)
	fakeJWT := strings.Join([]string{"eyJ" + "hbGciOiJSUzI1NiJ9", "eyJ" + "pc3MiOiIxMjM0NSJ9", "abcdefghijklmno"}, ".")
	fakeGHTok := "ghs" + "_" + strings.Repeat("a", 24)
	var mode atomic.Pointer[string]
	setMode := func(s string) { mode.Store(&s) }
	getMode := func() string { return *mode.Load() }
	setMode("ok")
	_, client := setupStandardMockServer(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/repos/"+testRepo+"/pulls/9/reviews" && r.Method == http.MethodPost {
			curMode := getMode()
			if curMode == "leak" {
				msg := "bad \x1b[31merror\x1b[0m key=" + string(pkcs8) + " tok=test-install-tok-1 gh=" + fakeGHTok + " jwt=" + fakeJWT
				writeJSONResp(t, w, http.StatusBadGateway, map[string]string{"message": msg})
				return
			}
			if curMode == "429" {
				writeJSONResp(t, w, http.StatusTooManyRequests, map[string]string{"message": "slow down"})
				return
			}
			if curMode == "retry_after" {
				w.Header().Set("Retry-After", "60")
				writeJSONResp(t, w, http.StatusForbidden, map[string]string{"message": "forbidden"})
				return
			}
			writeJSONResp(t, w, http.StatusOK, map[string]any{"id": 501, "html_url": "https://example.test/review/501", "state": "APPROVED"})
			return
		}
		if r.URL.Path == "/repos/"+testRepo+"/issues/9/comments" && r.Method == http.MethodPost {
			writeJSONResp(t, w, http.StatusCreated, map[string]any{"id": 601, "html_url": "https://example.test/comment/601"})
			return
		}
		w.WriteHeader(http.StatusNotFound)
	})

	posted, err := client.PostReview(context.Background(), forge.PostReviewRequest{
		Repository:  testRepo,
		PullRequest: 9,
		CommitID:    testHeadSHA,
		Event:       "APPROVE",
		Body:        "Looks good.",
	})
	if err != nil {
		t.Fatalf("PostReview: %v", err)
	}
	if posted.Kind != "review" || posted.ID != "501" || posted.Event != "APPROVED" {
		t.Fatalf("PostReview got %+v", posted)
	}

	comment, err := client.PostComment(context.Background(), forge.PostCommentRequest{
		Repository:  testRepo,
		PullRequest: 9,
		Body:        "Summary note.",
	})
	if err != nil {
		t.Fatalf("PostComment: %v", err)
	}
	if comment.Kind != "comment" || comment.ID != "601" {
		t.Fatalf("PostComment got %+v", comment)
	}

	// Input validation.
	_, err = client.PostReview(context.Background(), forge.PostReviewRequest{
		Repository: testRepo, PullRequest: 9, CommitID: testHeadSHA, Event: "REQUEST_CHANGES", Body: " ",
	})
	assertRefusal(t, err, contract.RefusalArgumentInvalid)

	// Redaction check.
	setMode("leak")
	_, err = client.PostReview(context.Background(), forge.PostReviewRequest{
		Repository: testRepo, PullRequest: 9, CommitID: testHeadSHA, Event: "APPROVE", Body: "ok",
	})
	ref := assertRefusal(t, err, contract.RefusalForgeError)
	msg := ref.Error()
	for _, forbidden := range []string{"BEGIN PRIVATE KEY", "test-install-tok-1", fakeGHTok, fakeJWT, "\x1b["} {
		if strings.Contains(msg, forbidden) {
			t.Fatalf("error message leaked %q: %q", forbidden, msg)
		}
	}
	if !strings.Contains(msg, redactedPlaceholder) {
		t.Fatalf("expected [REDACTED] placeholder in %q", msg)
	}

	// Rate limit statuses.
	setMode("429")
	_, err = client.PostReview(context.Background(), forge.PostReviewRequest{
		Repository: testRepo, PullRequest: 9, CommitID: testHeadSHA, Event: "APPROVE", Body: "ok",
	})
	assertRefusal(t, err, contract.RefusalForgeRateLimited)

	setMode("retry_after")
	_, err = client.PostReview(context.Background(), forge.PostReviewRequest{
		Repository: testRepo, PullRequest: 9, CommitID: testHeadSHA, Event: "APPROVE", Body: "ok",
	})
	assertRefusal(t, err, contract.RefusalForgeRateLimited)
}

func TestRedactorTruncatedMultilinePEM(t *testing.T) {
	t.Parallel()

	red := newRedactor()
	header := "-----BEG" + "IN RSA PRIVATE KEY-----"
	raw := "prefix " + header + "\nMIIEowIBAAKCAQEAline1\nMIIEowIBAAKCAQEAline2\ntruncated-tail"
	got := red.sanitize(raw)
	for _, forbidden := range []string{"BEGIN RSA PRIVATE KEY", "MIIEowIBAAKCAQEAline1", "MIIEowIBAAKCAQEAline2", "truncated-tail"} {
		if strings.Contains(got, forbidden) {
			t.Fatalf("truncated multiline PEM leaked %q: %q", forbidden, got)
		}
	}
	if got != "prefix "+redactedPlaceholder {
		t.Fatalf("sanitize = %q, want %q", got, "prefix "+redactedPlaceholder)
	}
}

func TestGetPullRequestMergeability(t *testing.T) {
	t.Parallel()
	_, _, pkcs8 := getTestRSAKey(t)
	cases := []struct {
		name, mJSON, state string
		wantM              *bool
		wantState          string
		wantConf, wantUnk  bool
	}{
		{"true_blocked", "true", "BLOCKED", new(true), "blocked", false, false},
		{"true_unstable", "true", "unstable", new(true), "unstable", false, false},
		{"true_behind", "true", "behind", new(true), "behind", false, false},
		{"false_dirty", "false", "dirty", new(false), "dirty", true, false},
		{"null_dirty", "null", " dirty ", nil, "dirty", true, false},
		{"null_unknown", "null", "unknown", nil, "unknown", false, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.Path {
				case "/app":
					writeJSONResp(t, w, http.StatusOK, map[string]any{"id": testAppID, "slug": testAppSlug, "permissions": map[string]string{"contents": "read", "metadata": "read", "pull_requests": "write"}})
				case fmt.Sprintf("/app/installations/%d/access_tokens", testInstallID):
					writeJSONResp(t, w, http.StatusCreated, map[string]any{"token": "tok-mergeability-test", "expires_at": time.Now().Add(time.Hour).Format(time.RFC3339), "permissions": map[string]string{"contents": "read", "metadata": "read", "pull_requests": "write"}})
				case "/repos/" + testRepo + "/pulls/42":
					w.Header().Set("Content-Type", "application/json")
					_, _ = fmt.Fprintf(w, `{"number":42,"state":"open","draft":false,"mergeable":%s,"mergeable_state":%q,"user":{"login":"contributor"},"base":{"ref":"main","sha":%q,"repo":{"full_name":%q}},"head":{"ref":"topic","sha":%q,"repo":{"full_name":%q}}}`,
						tc.mJSON, tc.state, testBaseSHA, testRepo, testHeadSHA, testRepo)
				default:
					w.WriteHeader(http.StatusNotFound)
				}
			}))
			t.Cleanup(srv.Close)

			pr, err := newTestClientWithKeyFile(t, srv.URL, pkcs8).GetPullRequest(context.Background(), testRepo, 42)
			if err != nil {
				t.Fatalf("GetPullRequest: %v", err)
			}
			if (pr.Mergeable == nil) != (tc.wantM == nil) || (pr.Mergeable != nil && *pr.Mergeable != *tc.wantM) {
				t.Fatalf("Mergeable = %v, want %v", pr.Mergeable, tc.wantM)
			}
			if pr.MergeableState != tc.wantState || pr.HasMergeConflict() != tc.wantConf || pr.MergeabilityUnknown() != tc.wantUnk {
				t.Fatalf("got state=%q conflict=%v unknown=%v, want %q %v %v", pr.MergeableState, pr.HasMergeConflict(), pr.MergeabilityUnknown(), tc.wantState, tc.wantConf, tc.wantUnk)
			}
		})
	}
}
