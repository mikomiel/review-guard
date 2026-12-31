package classifier

import (
	"context"
	"encoding/json/v2"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/mikomiel/review-guard/internal/config"
	"github.com/mikomiel/review-guard/internal/contract"
)

func TestClassifierDormantModesAndDefaultHealthOff(t *testing.T) {
	t.Parallel()
	var hCalls, cCalls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/health" {
			hCalls.Add(1)
			_, _ = w.Write([]byte(`{"status":"ok"}`))
			return
		}
		cCalls.Add(1)
		_, _ = w.Write([]byte(`{"model":"reported-m","answers":{"needs_deep_audit":{"noul":0.85}}}`))
	}))
	t.Cleanup(srv.Close)

	dormant, err := NewClient(config.ClassifierConfig{Primary: config.ClassifierBackendConfig{URL: srv.URL, APIKeyEnv: "UNSET_DORMANT_KEY"}}, WithHTTPClient(&http.Client{Timeout: 3 * time.Second}))
	if err != nil || dormant.httpClient.Timeout != 0 {
		t.Fatalf("dormant err=%v timeout=%v", err, dormant.httpClient.Timeout)
	}
	if r := dormant.ClassifyTier(context.Background(), TierInput{}, "tier_ordinary"); r.Telemetry.Decision != "off" || hCalls.Load()+cCalls.Load() != 0 {
		t.Fatalf("dormant tier=%+v h=%d c=%d", r, hCalls.Load(), cCalls.Load())
	}
	if r := dormant.ClassifySeverity(context.Background(), SeverityInput{}); r.Telemetry.Decision != "off" || cCalls.Load() != 0 {
		t.Fatalf("dormant sev=%+v c=%d", r, cCalls.Load())
	}
	for _, tc := range []struct {
		name, mode, tier, dec, adv string
		esc                        bool
		calls                      int32
	}{
		{"already_protected", "escalate_only", "tier_protected", "already_protected", "", false, 0},
		{"shadow", "shadow", "tier_ordinary", "shadow_would_escalate", "", false, 1},
		{"advise", "advise", "tier_ordinary", "advise_escalate", "escalate", false, 1},
		{"escalate_only", "escalate_only", "tier_ordinary", "escalate", "", true, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cCalls.Store(0)
			c, err := NewClient(config.ClassifierConfig{Primary: config.ClassifierBackendConfig{URL: srv.URL, TimeoutSeconds: new(15)}, Tier: config.ClassifierTaskConfig{Mode: tc.mode, Threshold: new(0.7)}})
			if err != nil {
				t.Fatalf("NewClient: %v", err)
			}
			res := c.ClassifyTier(context.Background(), TierInput{Repository: "example-org/example-repo", PullRequest: 1}, tc.tier)
			if res.Escalate != tc.esc || res.Advise != tc.adv || res.Telemetry.Decision != tc.dec || cCalls.Load() != tc.calls || hCalls.Load() != 0 || (tc.calls > 0 && res.Telemetry.Model != "reported-m") {
				t.Fatalf("got %+v c=%d h=%d", res, cCalls.Load(), hCalls.Load())
			}
			if raw, err := json.Marshal(res.Telemetry); err != nil || !strings.Contains(string(raw), `"task":"tier"`) || len(res.Telemetry.LogAttrs()) < 12 {
				t.Fatalf("telemetry=%s err=%v", raw, err)
			}
		})
	}
}

func TestClassifierHealthFailoverCooldownAndFailOpen(t *testing.T) {
	t.Parallel()
	var pH, pC atomic.Int32
	var pBody atomic.Pointer[string]
	var pStat atomic.Int32
	var fFail atomic.Bool
	okBody := `{"status":"ok"}`
	pBody.Store(&okBody)
	pStat.Store(http.StatusOK)
	mk := func(model, noul string, pri bool) *httptest.Server {
		return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/health" {
				if pri {
					pH.Add(1)
					_, _ = w.Write([]byte(*pBody.Load()))
				} else if fFail.Load() {
					w.WriteHeader(http.StatusServiceUnavailable)
				} else {
					_, _ = w.Write([]byte(`{"status":"ok","queued":0}`))
				}
				return
			}
			if pri {
				pC.Add(1)
				w.WriteHeader(int(pStat.Load()))
			}
			_, _ = w.Write([]byte(`{"model":"` + model + `","answers":{"needs_deep_audit":{"noul":` + noul + `}}}`))
		}))
	}
	pSrv, fSrv := mk("model-a", "0.9", true), mk("model-b", "0.8", false)
	t.Cleanup(pSrv.Close)
	t.Cleanup(fSrv.Close)

	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	c, err := NewClient(config.ClassifierConfig{
		Primary:  config.ClassifierBackendConfig{Name: "p", URL: pSrv.URL, Model: "model-a", HealthCheck: new(true), MaxQueued: new(3), CooldownSeconds: new(60)},
		Failover: config.ClassifierBackendConfig{Name: "f", URL: fSrv.URL, Model: "model-b", HealthCheck: new(true), CooldownSeconds: new(60)},
		Tier:     config.ClassifierTaskConfig{Mode: "escalate_only", Threshold: new(0.5)},
	}, WithNow(func() time.Time { return now }))
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	if res := c.ClassifyTier(context.Background(), TierInput{}, "tier_ordinary"); !res.Escalate || res.Telemetry.FallbackUsed || pC.Load() != 1 {
		t.Fatalf("omitted queued failed: %+v", res)
	}
	for _, bad := range []string{`{"status":"ok","queued":3}`, `{"status":"ok","queued":false}`, `{"status":"ok","queued":-1}`, `{"status":"ok","queued":"1"}`} {
		b, before := bad, pC.Load()
		pBody.Store(&b)
		if res := c.ClassifyTier(context.Background(), TierInput{}, "tier_ordinary"); !res.Escalate || !res.Telemetry.FallbackUsed || pC.Load() != before {
			t.Fatalf("health %s failed: %+v", bad, res)
		}
	}
	pBody.Store(&okBody)
	pStat.Store(http.StatusInternalServerError)
	if res := c.ClassifyTier(context.Background(), TierInput{}, "tier_ordinary"); !res.Escalate || !res.Telemetry.FallbackUsed {
		t.Fatalf("500 failover failed: %+v", res)
	}
	prev := pH.Load()
	if res := c.ClassifyTier(context.Background(), TierInput{}, "tier_ordinary"); !res.Telemetry.FallbackUsed || pH.Load() != prev {
		t.Fatalf("cooldown failed: %+v pH %d->%d", res, prev, pH.Load())
	}
	now, _ = now.Add(61*time.Second), fFail.Swap(true)
	if res := c.ClassifyTier(context.Background(), TierInput{}, "tier_ordinary"); res.Escalate || res.Telemetry.Decision != "fail_open" || pH.Load() <= prev {
		t.Fatalf("expiry/fail_open failed: %+v", res)
	}
}

func TestClassifierValidationRedirectSeverityAndKeyRedaction(t *testing.T) {
	for _, tc := range []struct {
		name, body string
		status     int
	}{
		{"redirect", `{}`, http.StatusFound},
		{"model_mismatch", `{"model":"other","answers":{"needs_deep_audit":{"noul":0.9}}}`, http.StatusOK},
		{"noul_bool", `{"model":"m","answers":{"needs_deep_audit":{"noul":true}}}`, http.StatusOK},
		{"noul_range", `{"model":"m","answers":{"needs_deep_audit":{"noul":1.5}}}`, http.StatusOK},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				if tc.status == http.StatusFound {
					w.Header().Set("Location", "https://example.test/leak")
				}
				w.WriteHeader(tc.status)
				_, _ = w.Write([]byte(tc.body))
			}))
			t.Cleanup(srv.Close)
			c, err := NewClient(config.ClassifierConfig{Primary: config.ClassifierBackendConfig{URL: srv.URL, Model: "m", CooldownSeconds: new(0)}, Tier: config.ClassifierTaskConfig{Mode: "escalate_only"}})
			if err != nil {
				t.Fatalf("NewClient: %v", err)
			}
			if res := c.ClassifyTier(context.Background(), TierInput{}, "tier_ordinary"); res.Escalate || res.Telemetry.Decision != "fail_open" {
				t.Fatalf("%s=%+v", tc.name, res)
			}
		})
	}
	testKey := "example-classifier-tok-1"
	t.Setenv("TEST_CLF_KEY", testKey)
	var gotAuth atomic.Pointer[string]
	authSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		a := r.Header.Get("Authorization")
		gotAuth.Store(&a)
		if r.URL.Path == "/v1/sev" {
			_, _ = w.Write([]byte(`{"model":"m","answers":{"is_blocking_severity":{"noul":0.95}}}`))
			return
		}
		w.WriteHeader(http.StatusInternalServerError)
		_, _ = w.Write([]byte("echo " + testKey))
	}))
	t.Cleanup(authSrv.Close)
	envC, err := NewClient(config.ClassifierConfig{Primary: config.ClassifierBackendConfig{URL: authSrv.URL, Model: "m", APIKeyEnv: "TEST_CLF_KEY"}, Tier: config.ClassifierTaskConfig{Mode: "advise"}})
	if err != nil {
		t.Fatalf("NewClient env: %v", err)
	}
	if res := envC.ClassifyTier(context.Background(), TierInput{}, "tier_ordinary"); gotAuth.Load() == nil || *gotAuth.Load() != "Bearer "+testKey || strings.Contains(res.Reason, testKey) {
		t.Fatalf("auth/redaction: auth=%v res=%+v", gotAuth.Load(), res)
	}
	keyFile := filepath.Join(t.TempDir(), "clf.key")
	if err := os.WriteFile(keyFile, []byte(testKey+"\n"), 0o600); err != nil {
		t.Fatalf("write key: %v", err)
	}
	fileC, err := NewClient(config.ClassifierConfig{Primary: config.ClassifierBackendConfig{URL: authSrv.URL, Model: "m", APIKeyFile: keyFile, ClassifyPath: "/v1/sev"}, Severity: config.ClassifierTaskConfig{Enabled: new(true), Mode: "advise", Threshold: new(0.8)}})
	if err != nil {
		t.Fatalf("NewClient file: %v", err)
	}
	if sr := fileC.ClassifySeverity(context.Background(), SeverityInput{Repository: "example-org/example-repo", Summary: "issue"}); sr.AdvisedSeverity != "IMPORTANT" || sr.Telemetry.Decision != "advise_blocking" {
		t.Fatalf("severity=%+v", sr)
	}
	if runtime.GOOS != "windows" {
		link := filepath.Join(t.TempDir(), "link.key")
		if err := os.Symlink(keyFile, link); err != nil {
			t.Fatalf("symlink: %v", err)
		}
		if _, err = NewClient(config.ClassifierConfig{Primary: config.ClassifierBackendConfig{URL: authSrv.URL, APIKeyFile: link}, Tier: config.ClassifierTaskConfig{Mode: "shadow"}}); err == nil {
			t.Fatal("expected symlink refusal")
		} else if ref, ok := errors.AsType[*contract.RefusalError](err); !ok || ref.Code != contract.RefusalAppConfigUnsafe {
			t.Fatalf("symlink err=%v", err)
		}
	}

	var cancelCalls atomic.Int32
	cSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		cancelCalls.Add(1)
		_, _ = w.Write([]byte(`{"model":"bad\n\u0007  ` + strings.Repeat("m", 150) + `","answers":{"needs_deep_audit":{"noul":0.9}}}`))
	}))
	t.Cleanup(cSrv.Close)
	cc, err := NewClient(config.ClassifierConfig{Primary: config.ClassifierBackendConfig{URL: cSrv.URL}, Failover: config.ClassifierBackendConfig{URL: cSrv.URL}, Tier: config.ClassifierTaskConfig{Mode: "escalate_only"}})
	if err != nil {
		t.Fatalf("NewClient cancel/sanitize: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if r := cc.ClassifyTier(ctx, TierInput{}, "tier_ordinary"); r.Telemetry.Decision != "fail_open" || r.Reason != "cancelled" || r.Telemetry.FallbackUsed || cancelCalls.Load() != 0 {
		t.Fatalf("cancelled = %+v calls=%d", r, cancelCalls.Load())
	}
	if r := cc.ClassifyTier(context.Background(), TierInput{}, "tier_ordinary"); len(r.Telemetry.Model) > 128 || strings.ContainsAny(r.Telemetry.Model, "\n\x07") || !strings.HasPrefix(r.Telemetry.Model, "bad m") {
		t.Fatalf("unsanitized model = %q (len=%d)", r.Telemetry.Model, len(r.Telemetry.Model))
	}
}
