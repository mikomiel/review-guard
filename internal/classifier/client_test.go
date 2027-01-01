package classifier

import (
	"bytes"
	"context"
	"encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"
	"unicode/utf8"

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

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

type errReadCloser struct{ err error }

func (e errReadCloser) Read([]byte) (int, error) { return 0, e.err }
func (e errReadCloser) Close() error             { return nil }

func TestClassifierReviewHardeningRegressions(t *testing.T) {
	t.Parallel()

	// #1: cancel ctx during a 500 response does not poison cooldown on immediate retry.
	var cancel500Calls atomic.Int32
	ctxCancel, doCancel := context.WithCancel(context.Background())
	srv500 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if cancel500Calls.Add(1) == 1 {
			doCancel()
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		_, _ = w.Write([]byte(`{"model":"m","answers":{"needs_deep_audit":{"noul":0.9}}}`))
	}))
	t.Cleanup(srv500.Close)
	c500, err := NewClient(config.ClassifierConfig{Primary: config.ClassifierBackendConfig{URL: srv500.URL, Model: "m", CooldownSeconds: new(60)}, Tier: config.ClassifierTaskConfig{Mode: "escalate_only"}})
	if err != nil {
		t.Fatalf("NewClient c500: %v", err)
	}
	if r := c500.ClassifyTier(ctxCancel, TierInput{}, "tier_ordinary"); r.Reason != "cancelled" || r.Escalate {
		t.Fatalf("cancel during 500 = %+v, want cancelled fail_open", r)
	}
	if r := c500.ClassifyTier(context.Background(), TierInput{}, "tier_ordinary"); !r.Escalate || cancel500Calls.Load() != 2 {
		t.Fatalf("immediate retry after cancelled 500 failed: %+v calls=%d", r, cancel500Calls.Load())
	}

	// #2 & #4: same baseURL with distinct classify_path have separate cooldown keys; all-in-cooldown reports 0 HTTP calls and empty backend/model/fallback.
	var p1, p2 atomic.Int32
	shared := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/p1" {
			p1.Add(1)
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		p2.Add(1)
		if p2.Load() == 1 {
			_, _ = w.Write([]byte(`{"model":"m2","answers":{"needs_deep_audit":{"noul":0.9}}}`))
			return
		}
		w.WriteHeader(http.StatusInternalServerError)
	}))
	t.Cleanup(shared.Close)
	sc, err := NewClient(config.ClassifierConfig{
		Primary:  config.ClassifierBackendConfig{Name: "p1", URL: shared.URL, ClassifyPath: "/p1", Model: "m1", CooldownSeconds: new(60)},
		Failover: config.ClassifierBackendConfig{Name: "p2", URL: shared.URL, ClassifyPath: "/p2", Model: "m2", CooldownSeconds: new(60)},
		Tier:     config.ClassifierTaskConfig{Mode: "escalate_only"},
	})
	if err != nil {
		t.Fatalf("NewClient sc: %v", err)
	}
	if r := sc.ClassifyTier(context.Background(), TierInput{}, "tier_ordinary"); !r.Escalate || !r.Telemetry.FallbackUsed || r.Telemetry.Backend != "p2" {
		t.Fatalf("distinct classify_path failover = %+v", r)
	}
	_ = sc.ClassifyTier(context.Background(), TierInput{}, "tier_ordinary") // p2 enters cooldown
	b1, b2 := p1.Load(), p2.Load()
	if r := sc.ClassifyTier(context.Background(), TierInput{}, "tier_ordinary"); r.Telemetry.FallbackUsed || r.Telemetry.Backend != "" || r.Telemetry.Model != "" || p1.Load() != b1 || p2.Load() != b2 {
		t.Fatalf("all-in-cooldown = %+v p1=%d->%d p2=%d->%d", r, b1, p1.Load(), b2, p2.Load())
	}

	// #3: raise-only severity advise never downgrades BLOCKER.
	sevSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"model":"` + strings.Repeat("é", 80) + `","answers":{"is_blocking_severity":{"noul":0.99}}}`))
	}))
	t.Cleanup(sevSrv.Close)
	sevC, err := NewClient(config.ClassifierConfig{Primary: config.ClassifierBackendConfig{URL: sevSrv.URL}, Severity: config.ClassifierTaskConfig{Enabled: new(true), Mode: "advise", Threshold: new(0.5)}})
	if err != nil {
		t.Fatalf("NewClient sevC: %v", err)
	}
	if sr := sevC.ClassifySeverity(context.Background(), SeverityInput{Severity: " blocker "}); sr.AdvisedSeverity != "" || sr.Telemetry.Decision != "advise_already_blocking" {
		t.Fatalf("blocker severity advise = %+v", sr)
	} else if !utf8.ValidString(sr.Telemetry.Model) || len(sr.Telemetry.Model) > 128 {
		// #6: multi-byte UTF-8 model truncated cleanly at rune boundary <= 128 bytes.
		t.Fatalf("invalid UTF-8 or oversize model: len=%d valid=%v", len(sr.Telemetry.Model), utf8.ValidString(sr.Telemetry.Model))
	}

	// #5: body read error returns transport_error (not response_too_large) and records cooldown.
	var rtCalls atomic.Int32
	rtC, err := NewClient(config.ClassifierConfig{
		Primary: config.ClassifierBackendConfig{URL: "https://classifier.example.test", CooldownSeconds: new(60)},
		Tier:    config.ClassifierTaskConfig{Mode: "escalate_only"},
	}, WithHTTPClient(&http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
		rtCalls.Add(1)
		return &http.Response{StatusCode: http.StatusOK, Body: errReadCloser{err: errors.New("reset")}}, nil
	})}))
	if err != nil {
		t.Fatalf("NewClient rtC: %v", err)
	}
	if r := rtC.ClassifyTier(context.Background(), TierInput{}, "tier_ordinary"); r.Reason != "transport_error" || rtCalls.Load() != 1 {
		t.Fatalf("read error = %+v calls=%d, want transport_error", r, rtCalls.Load())
	}
	if r := rtC.ClassifyTier(context.Background(), TierInput{}, "tier_ordinary"); r.Reason != "cooldown" || rtCalls.Load() != 1 {
		t.Fatalf("read error did not record cooldown: %+v calls=%d", r, rtCalls.Load())
	}

	// Flushed 500 with blocked body returns http_5xx promptly without draining.
	release := make(chan struct{})
	stalledSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
		if fl, ok := w.(http.Flusher); ok {
			fl.Flush()
		}
		<-release
	}))
	t.Cleanup(stalledSrv.Close)
	t.Cleanup(func() { close(release) })
	stalledC, err := NewClient(config.ClassifierConfig{Primary: config.ClassifierBackendConfig{URL: stalledSrv.URL, TimeoutSeconds: new(10)}, Tier: config.ClassifierTaskConfig{Mode: "escalate_only"}})
	if err != nil {
		t.Fatalf("NewClient stalledC: %v", err)
	}
	start := time.Now()
	if r := stalledC.ClassifyTier(context.Background(), TierInput{}, "tier_ordinary"); r.Reason != "http_5xx" || time.Since(start) > 2*time.Second {
		t.Fatalf("stalled 500 = %+v elapsed=%v", r, time.Since(start))
	}

	// 500 whose Body.Close cancels ctx returns cancelled without recording cooldown.
	var ccCalls atomic.Int32
	ctxClose, cancelClose := context.WithCancel(context.Background())
	ccRT, err := NewClient(config.ClassifierConfig{Primary: config.ClassifierBackendConfig{URL: "https://classifier.example.test", CooldownSeconds: new(60)}, Tier: config.ClassifierTaskConfig{Mode: "escalate_only"}},
		WithHTTPClient(&http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
			if ccCalls.Add(1) == 1 {
				return &http.Response{StatusCode: http.StatusInternalServerError, Body: closeCancelBody{cancel: cancelClose}}, nil
			}
			return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(`{"model":"m","answers":{"needs_deep_audit":{"noul":0.9}}}`))}, nil
		})}))
	if err != nil {
		t.Fatalf("NewClient ccRT: %v", err)
	}
	if r := ccRT.ClassifyTier(ctxClose, TierInput{}, "tier_ordinary"); r.Reason != "cancelled" || r.Escalate {
		t.Fatalf("cancel in close = %+v, want cancelled", r)
	}
	if r := ccRT.ClassifyTier(context.Background(), TierInput{}, "tier_ordinary"); !r.Escalate || ccCalls.Load() != 2 {
		t.Fatalf("retry after close-cancel = %+v calls=%d", r, ccCalls.Load())
	}

	// Actual > 64 KiB 200 OK body returns response_too_large without recording cooldown.
	var bigCalls atomic.Int32
	bigSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if bigCalls.Add(1) == 1 {
			_, _ = w.Write(bytes.Repeat([]byte("a"), int(maxBodyBytes)+1024))
			return
		}
		_, _ = w.Write([]byte(`{"model":"m","answers":{"needs_deep_audit":{"noul":0.9}}}`))
	}))
	t.Cleanup(bigSrv.Close)
	bigC, err := NewClient(config.ClassifierConfig{Primary: config.ClassifierBackendConfig{URL: bigSrv.URL, CooldownSeconds: new(60)}, Tier: config.ClassifierTaskConfig{Mode: "escalate_only"}})
	if err != nil {
		t.Fatalf("NewClient bigC: %v", err)
	}
	if r := bigC.ClassifyTier(context.Background(), TierInput{}, "tier_ordinary"); r.Reason != "response_too_large" || r.Escalate {
		t.Fatalf("oversized body = %+v, want response_too_large", r)
	}
	if r := bigC.ClassifyTier(context.Background(), TierInput{}, "tier_ordinary"); !r.Escalate || bigCalls.Load() != 2 {
		t.Fatalf("retry after oversized body = %+v calls=%d", r, bigCalls.Load())
	}
}

type closeCancelBody struct{ cancel context.CancelFunc }

func (c closeCancelBody) Read([]byte) (int, error) { return 0, io.EOF }
func (c closeCancelBody) Close() error             { c.cancel(); return nil }

func TestClassifierSecretScrubOrderAndURLQueryPreservation(t *testing.T) {
	// 1. >128-byte echoed API key is scrubbed BEFORE 128-byte truncation.
	longKey := "example-long-key-" + strings.Repeat("x", 130)
	t.Setenv("TEST_CLF_LONG_KEY", longKey)
	longSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"model":"` + longKey + `","answers":{"needs_deep_audit":{"noul":0.9}}}`))
	}))
	t.Cleanup(longSrv.Close)
	lc, err := NewClient(config.ClassifierConfig{Primary: config.ClassifierBackendConfig{URL: longSrv.URL, APIKeyEnv: "TEST_CLF_LONG_KEY"}, Tier: config.ClassifierTaskConfig{Mode: "escalate_only"}})
	if err != nil {
		t.Fatalf("NewClient long: %v", err)
	}
	lr := lc.ClassifyTier(context.Background(), TierInput{}, "tier_ordinary")
	if !strings.Contains(lr.Telemetry.Model, "[REDACTED]") || strings.Contains(lr.Telemetry.Model, longKey[:16]) {
		t.Fatalf("long key leaked in model: %q", lr.Telemetry.Model)
	}
	if attrs := strings.Join(func() []string {
		var out []string
		for _, v := range lr.Telemetry.LogAttrs() {
			if s, ok := v.(string); ok {
				out = append(out, s)
			}
		}
		return out
	}(), " "); strings.Contains(attrs, "model") || strings.Contains(attrs, longKey[:16]) {
		t.Fatalf("untrusted model should be omitted from LogAttrs: %q", attrs)
	}

	// 2. Longest-first sorting prevents shorter primary key from leaving longer failover suffix.
	shortKey := "example-shared-k"
	fullKey := shortKey + "-longer-suffix"
	t.Setenv("TEST_CLF_SHORT_KEY", shortKey)
	t.Setenv("TEST_CLF_FULL_KEY", fullKey)
	pfxSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/p1" {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		_, _ = w.Write([]byte(`{"model":"` + fullKey + `","answers":{"needs_deep_audit":{"noul":0.9}}}`))
	}))
	t.Cleanup(pfxSrv.Close)
	pc, err := NewClient(config.ClassifierConfig{
		Primary:  config.ClassifierBackendConfig{URL: pfxSrv.URL, ClassifyPath: "/p1", APIKeyEnv: "TEST_CLF_SHORT_KEY"},
		Failover: config.ClassifierBackendConfig{URL: pfxSrv.URL, ClassifyPath: "/p2", APIKeyEnv: "TEST_CLF_FULL_KEY"},
		Tier:     config.ClassifierTaskConfig{Mode: "escalate_only"},
	})
	if err != nil {
		t.Fatalf("NewClient prefix: %v", err)
	}
	if pr := pc.ClassifyTier(context.Background(), TierInput{}, "tier_ordinary"); pr.Telemetry.Model != "[REDACTED]" {
		t.Fatalf("failover model = %q, want [REDACTED]", pr.Telemetry.Model)
	}

	// 3. Query strings in base URL are preserved on both /health and classify paths.
	var healthPath, healthQuery, clsPath, clsQuery atomic.Pointer[string]
	qSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p, q := r.URL.Path, r.URL.RawQuery
		if r.Method == http.MethodGet {
			healthPath.Store(&p)
			healthQuery.Store(&q)
			_, _ = w.Write([]byte(`{"status":"ok"}`))
			return
		}
		clsPath.Store(&p)
		clsQuery.Store(&q)
		_, _ = w.Write([]byte(`{"model":"m","answers":{"needs_deep_audit":{"noul":0.9}}}`))
	}))
	t.Cleanup(qSrv.Close)
	qc, err := NewClient(config.ClassifierConfig{
		Primary: config.ClassifierBackendConfig{URL: qSrv.URL + "/base?tenant=one", HealthCheck: new(true)},
		Tier:    config.ClassifierTaskConfig{Mode: "escalate_only"},
	})
	if err != nil {
		t.Fatalf("NewClient query: %v", err)
	}
	if qr := qc.ClassifyTier(context.Background(), TierInput{}, "tier_ordinary"); !qr.Escalate {
		t.Fatalf("query classify = %+v, want escalate", qr)
	}
	if healthPath.Load() == nil || *healthPath.Load() != "/base/health" || *healthQuery.Load() != "tenant=one" ||
		clsPath.Load() == nil || *clsPath.Load() != "/base/v1/systemone" || *clsQuery.Load() != "tenant=one" {
		t.Fatalf("unexpected paths/queries: health=%v?%v classify=%v?%v", healthPath.Load(), healthQuery.Load(), clsPath.Load(), clsQuery.Load())
	}

	// 4. Query trailing slashes and percent-encoded path segments survive normalization without double-encoding.
	for _, tc := range []struct {
		name, baseSuffix, healthPath, classifyPath, wantHealthURI, wantClassifyURI string
	}{
		{"query_trailing_slash", "/base?next=/", "", "", "/base/health?next=/", "/base/v1/systemone?next=/"},
		{"encoded_slashes", "/base%2Ftenant/?next=/", "/health%2Fcheck", "/v1/system%2Fone", "/base%2Ftenant/health%2Fcheck?next=/", "/base%2Ftenant/v1/system%2Fone?next=/"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var gotHealthURI, gotClassifyURI atomic.Pointer[string]
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				uri := r.RequestURI
				if r.Method == http.MethodGet {
					gotHealthURI.Store(&uri)
					_, _ = w.Write([]byte(`{"status":"ok"}`))
					return
				}
				gotClassifyURI.Store(&uri)
				_, _ = w.Write([]byte(`{"model":"m","answers":{"needs_deep_audit":{"noul":0.9}}}`))
			}))
			t.Cleanup(srv.Close)
			c, err := NewClient(config.ClassifierConfig{
				Primary: config.ClassifierBackendConfig{URL: srv.URL + tc.baseSuffix, HealthCheck: new(true), HealthPath: tc.healthPath, ClassifyPath: tc.classifyPath},
				Tier:    config.ClassifierTaskConfig{Mode: "escalate_only"},
			})
			if err != nil {
				t.Fatalf("NewClient: %v", err)
			}
			if r := c.ClassifyTier(context.Background(), TierInput{}, "tier_ordinary"); !r.Escalate {
				t.Fatalf("classify = %+v, want escalate", r)
			}
			if gotHealthURI.Load() == nil || *gotHealthURI.Load() != tc.wantHealthURI {
				t.Fatalf("health RequestURI = %v, want %q", gotHealthURI.Load(), tc.wantHealthURI)
			}
			if gotClassifyURI.Load() == nil || *gotClassifyURI.Load() != tc.wantClassifyURI {
				t.Fatalf("classify RequestURI = %v, want %q", gotClassifyURI.Load(), tc.wantClassifyURI)
			}
		})
	}
}

func TestClassifierTimeoutFailsOpen(t *testing.T) {
	const key = "example-timeout-key"
	t.Setenv("TEST_CLF_TIMEOUT_KEY", key)

	var calls atomic.Int32
	release := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		calls.Add(1)
		<-release
		_, _ = w.Write([]byte(`{"model":"m","answers":{"needs_deep_audit":{"noul":0.99}}}`))
	}))
	// Register srv.Close before close(release) because t.Cleanup runs LIFO.
	t.Cleanup(srv.Close)
	t.Cleanup(func() { close(release) })

	c, err := NewClient(config.ClassifierConfig{
		Primary: config.ClassifierBackendConfig{
			URL:             srv.URL,
			APIKeyEnv:       "TEST_CLF_TIMEOUT_KEY",
			TimeoutSeconds:  new(1),
			CooldownSeconds: new(60),
		},
		Tier: config.ClassifierTaskConfig{Mode: "escalate_only"},
	})
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}

	r1 := c.ClassifyTier(context.Background(), TierInput{Repository: "example-org/example-repo"}, "tier_ordinary")
	if r1.Escalate || r1.Telemetry.Decision != "fail_open" || r1.Reason != "transport_error" || calls.Load() != 1 {
		t.Fatalf("timeout call = %+v calls=%d, want fail_open/transport_error/Escalate=false/calls=1", r1, calls.Load())
	}
	if strings.Contains(r1.Reason, key) || strings.Contains(r1.Telemetry.Model, key) || strings.Contains(fmt.Sprint(r1.Telemetry.LogAttrs()), key) {
		t.Fatalf("timeout result leaked API key: %+v", r1)
	}

	r2 := c.ClassifyTier(context.Background(), TierInput{Repository: "example-org/example-repo"}, "tier_ordinary")
	if r2.Escalate || r2.Telemetry.Decision != "fail_open" || r2.Reason != "cooldown" || calls.Load() != 1 {
		t.Fatalf("cooldown call = %+v calls=%d, want fail_open/cooldown/calls=1", r2, calls.Load())
	}
}
