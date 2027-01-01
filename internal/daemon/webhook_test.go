package daemon

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/mikomiel/review-guard/internal/config"
	"github.com/mikomiel/review-guard/internal/contract"
)

func signWebhook(secret, body []byte) string {
	mac := hmac.New(sha256.New, secret)
	mac.Write(body)
	return "sha256=" + hex.EncodeToString(mac.Sum(nil))
}

func int64Ptr(v int64) *int64 { return &v }

func baseWebhookTriggers() config.TriggersConfig {
	return config.TriggersConfig{
		Repositories:        []string{"example-org/example-repo"},
		Label:               "review-guard",
		AllowedRequesters:   []string{"maintainer"},
		AutoRefreshApproved: true,
		RemoveLabelOnPost:   true,
		MaxConcurrent:       intPtr(2),
		WebhookMaxBodyBytes: int64Ptr(4096),
		DedupMaxEntries:     intPtr(4),
		CommandPrefix:       "/review-guard",
	}
}

func postWebhook(t *testing.T, handler http.Handler, event, delivery, sig string, body []byte) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, "/webhook", bytes.NewReader(body))
	if event != "" {
		req.Header.Set("X-GitHub-Event", event)
	}
	if delivery != "" {
		req.Header.Set("X-GitHub-Delivery", delivery)
	}
	if sig != "" {
		req.Header.Set("X-Hub-Signature-256", sig)
	}
	rr := httptest.NewRecorder()
	handler.ServeHTTP(rr, req)
	return rr
}

func TestLoadWebhookSecret(t *testing.T) {
	t.Run("env", func(t *testing.T) {
		t.Setenv("TEST_RG_WH_SECRET", "example-hook-secret\n")
		got, err := LoadWebhookSecret(config.TriggersConfig{WebhookSecretEnv: "TEST_RG_WH_SECRET"})
		if err != nil || string(got) != "example-hook-secret" {
			t.Fatalf("got=%q err=%v", got, err)
		}
	})

	t.Run("env-empty", func(t *testing.T) {
		t.Setenv("TEST_RG_WH_EMPTY", "\r\n")
		_, err := LoadWebhookSecret(config.TriggersConfig{WebhookSecretEnv: "TEST_RG_WH_EMPTY"})
		if ref, ok := errors.AsType[*contract.RefusalError](err); !ok || ref.Code != contract.RefusalAppKeyInvalid {
			t.Fatalf("err = %v, want APP_KEY_INVALID", err)
		}
	})

	t.Run("missing-and-both", func(t *testing.T) {
		_, err := LoadWebhookSecret(config.TriggersConfig{})
		if ref, ok := errors.AsType[*contract.RefusalError](err); !ok || ref.Code != contract.RefusalAppConfigMissing {
			t.Fatalf("err = %v, want APP_CONFIG_MISSING", err)
		}
		_, err = LoadWebhookSecret(config.TriggersConfig{WebhookSecretEnv: "A", WebhookSecretFile: "/tmp/b"})
		if ref, ok := errors.AsType[*contract.RefusalError](err); !ok || ref.Code != contract.RefusalConfigInvalid {
			t.Fatalf("err = %v, want CONFIG_INVALID", err)
		}
	})

	dir := t.TempDir()
	goodFile := filepath.Join(dir, "secret")
	if err := os.WriteFile(goodFile, []byte("file-hook-secret\n"), 0o600); err != nil {
		t.Fatalf("write secret: %v", err)
	}
	got, err := LoadWebhookSecret(config.TriggersConfig{WebhookSecretFile: goodFile})
	if err != nil || string(got) != "file-hook-secret" {
		t.Fatalf("file secret got=%q err=%v", got, err)
	}

	emptyFile := filepath.Join(dir, "empty")
	if err := os.WriteFile(emptyFile, []byte("\n"), 0o600); err != nil {
		t.Fatalf("write empty: %v", err)
	}
	if _, err := LoadWebhookSecret(config.TriggersConfig{WebhookSecretFile: emptyFile}); err == nil {
		t.Fatal("expected error for empty secret file")
	}

	bigFile := filepath.Join(dir, "big")
	if err := os.WriteFile(bigFile, bytes.Repeat([]byte("a"), int(maxWebhookSecretBytes)+1), 0o600); err != nil {
		t.Fatalf("write big: %v", err)
	}
	if _, err := LoadWebhookSecret(config.TriggersConfig{WebhookSecretFile: bigFile}); err == nil {
		t.Fatal("expected error for oversized secret file")
	}

	t.Run("symlink-refused", func(t *testing.T) {
		link := filepath.Join(dir, "link")
		if err := os.Symlink(goodFile, link); err != nil {
			if runtime.GOOS == "windows" {
				t.Skipf("symlink unavailable without privilege on Windows: %v", err)
			}
			t.Fatalf("symlink: %v", err)
		}
		if _, err := LoadWebhookSecret(config.TriggersConfig{WebhookSecretFile: link}); err == nil {
			t.Fatal("expected symlink refusal")
		}
	})
}

func TestWebhookSignatureBodyDedupAndAuth(t *testing.T) {
	secret := []byte("example-hmac-secret-123")
	var logs bytes.Buffer
	var mu sync.Mutex
	var seen []WebhookRequest
	var removed atomic.Int32
	done := make(chan struct{}, 8)

	ws, err := NewWebhookServer(WebhookOptions{
		Triggers: baseWebhookTriggers(),
		Secret:   append([]byte(nil), secret...),
		Logger:   slog.New(slog.NewJSONHandler(&logs, nil)),
		ReviewPR: func(_ context.Context, req WebhookRequest) (*contract.ReviewResult, error) {
			mu.Lock()
			seen = append(seen, req)
			mu.Unlock()
			done <- struct{}{}
			return &contract.ReviewResult{OK: true, Posted: &contract.PostedReview{Kind: "review", Event: "APPROVED"}}, nil
		},
		RefreshPR: func(_ context.Context, req WebhookRequest) (*contract.ReviewResult, error) {
			mu.Lock()
			seen = append(seen, req)
			mu.Unlock()
			done <- struct{}{}
			return &contract.ReviewResult{OK: true}, nil
		},
		RemoveLabel: func(context.Context, string, int, string) error {
			removed.Add(1)
			return nil
		},
	})
	if err != nil {
		t.Fatalf("NewWebhookServer: %v", err)
	}
	defer func() { _ = ws.Shutdown(context.Background()) }()

	labeledBody := []byte(`{"action":"labeled","repository":{"full_name":"example-org/example-repo"},"sender":{"login":"maintainer"},"label":{"name":"review-guard"},"pull_request":{"number":1,"state":"open","draft":false,"title":"SUPER_SECRET_TITLE","body":"SUPER_SECRET_BODY","base":{"sha":"` + strings.Repeat("a", 40) + `"},"head":{"sha":"` + strings.Repeat("b", 40) + `"},"labels":[{"name":"review-guard"}]}}`)
	goodSig := signWebhook(secret, labeledBody)
	badSigs := []string{
		"",
		"sha1=abcd",
		"sha256=" + strings.ToUpper(strings.TrimPrefix(goodSig, "sha256=")),
		"sha256=deadbeef",
		signWebhook([]byte("wrong-secret"), labeledBody),
	}
	for i, sig := range badSigs {
		rr := postWebhook(t, ws.Handler(), "pull_request", "deliv-1", sig, labeledBody)
		if rr.Code != http.StatusUnauthorized {
			t.Fatalf("badSig[%d] code = %d, want 401", i, rr.Code)
		}
	}

	// Oversized body returns 413 without polluting dedup cache.
	bigBody := bytes.Repeat([]byte("x"), 5000)
	if rr := postWebhook(t, ws.Handler(), "pull_request", "deliv-1", signWebhook(secret, bigBody), bigBody); rr.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("oversized code = %d, want 413", rr.Code)
	}

	// Previous rejected requests must NOT have recorded deliv-1 in dedup cache.
	rr := postWebhook(t, ws.Handler(), "pull_request", "deliv-1", goodSig, labeledBody)
	if rr.Code != http.StatusAccepted {
		t.Fatalf("accepted code = %d, want 202 (body=%s)", rr.Code, rr.Body.String())
	}
	<-done

	// Duplicate delivery ID returns 200 duplicate without re-running worker.
	rr = postWebhook(t, ws.Handler(), "pull_request", "deliv-1", goodSig, labeledBody)
	if rr.Code != http.StatusOK || !strings.Contains(rr.Body.String(), `"duplicate"`) {
		t.Fatalf("duplicate response = %d %s", rr.Code, rr.Body.String())
	}

	// Fill dedup cache (cap=4) to evict deliv-1 via FIFO.
	pingBody := []byte(`{}`)
	for _, id := range []string{"deliv-2", "deliv-3", "deliv-4", "deliv-5"} {
		prr := postWebhook(t, ws.Handler(), "ping", id, signWebhook(secret, pingBody), pingBody)
		if prr.Code != http.StatusOK || !strings.Contains(prr.Body.String(), `"pong"`) {
			t.Fatalf("ping %s = %d %s", id, prr.Code, prr.Body.String())
		}
	}
	// Wait for worker defer to clear active tracking before post-eviction re-delivery.
	waitActiveCleared(t, ws, prKey{repo: "example-org/example-repo", number: 1})
	// deliv-1 evicted: re-delivery is accepted again.
	if rr := postWebhook(t, ws.Handler(), "pull_request", "deliv-1", goodSig, labeledBody); rr.Code != http.StatusAccepted {
		t.Fatalf("post-eviction deliv-1 code = %d, want 202", rr.Code)
	}
	<-done

	// Unauthorized labeled PR and issue_comment return 403.
	unauthLabel := []byte(`{"action":"labeled","repository":{"full_name":"example-org/example-repo"},"sender":{"login":"outsider"},"label":{"name":"review-guard"},"pull_request":{"number":2,"state":"open","draft":false,"base":{"sha":"` + strings.Repeat("a", 40) + `"},"head":{"sha":"` + strings.Repeat("c", 40) + `"}}}`)
	if rr := postWebhook(t, ws.Handler(), "pull_request", "deliv-u1", signWebhook(secret, unauthLabel), unauthLabel); rr.Code != http.StatusForbidden {
		t.Fatalf("unauth labeled code = %d, want 403", rr.Code)
	}

	// issue_comment: non-PR issue ignored, non-matching body ignored, unauthorized 403, valid accepted.
	nonPR := []byte(`{"action":"created","repository":{"full_name":"example-org/example-repo"},"sender":{"login":"maintainer"},"issue":{"number":3,"state":"open"},"comment":{"body":"/review-guard"}}`)
	if rr := postWebhook(t, ws.Handler(), "issue_comment", "deliv-c1", signWebhook(secret, nonPR), nonPR); rr.Code != http.StatusOK || !strings.Contains(rr.Body.String(), `"ignored"`) {
		t.Fatalf("non-PR issue_comment = %d %s", rr.Code, rr.Body.String())
	}
	proseFirst := []byte(`{"action":"created","repository":{"full_name":"example-org/example-repo"},"sender":{"login":"maintainer"},"issue":{"number":3,"state":"open","pull_request":{}},"comment":{"body":"COMMENT_SECRET_BODY\n/review-guard"}}`)
	if rr := postWebhook(t, ws.Handler(), "issue_comment", "deliv-c2", signWebhook(secret, proseFirst), proseFirst); rr.Code != http.StatusOK || !strings.Contains(rr.Body.String(), `"ignored"`) {
		t.Fatalf("non-matching issue_comment = %d %s", rr.Code, rr.Body.String())
	}
	unauthCmd := []byte(`{"action":"created","repository":{"full_name":"example-org/example-repo"},"sender":{"login":"outsider"},"issue":{"number":3,"state":"open","pull_request":{}},"comment":{"body":"/review-guard focus"}}`)
	if rr := postWebhook(t, ws.Handler(), "issue_comment", "deliv-c3", signWebhook(secret, unauthCmd), unauthCmd); rr.Code != http.StatusForbidden {
		t.Fatalf("unauth issue_comment = %d, want 403", rr.Code)
	}
	validCmd := []byte(`{"action":"created","repository":{"full_name":"example-org/example-repo"},"sender":{"login":"maintainer"},"issue":{"number":3,"state":"open","pull_request":{}},"comment":{"body":"\n  /review-guard focus"}}`)
	if rr := postWebhook(t, ws.Handler(), "issue_comment", "deliv-c4", signWebhook(secret, validCmd), validCmd); rr.Code != http.StatusAccepted {
		t.Fatalf("valid issue_comment = %d %s, want 202", rr.Code, rr.Body.String())
	}
	<-done
	tabCmd := []byte(`{"action":"created","repository":{"full_name":"example-org/example-repo"},"sender":{"login":"maintainer"},"issue":{"number":3,"state":"open","pull_request":{}},"comment":{"body":"/review-guard\tfocus"}}`)
	if rr := postWebhook(t, ws.Handler(), "issue_comment", "deliv-c5", signWebhook(secret, tabCmd), tabCmd); rr.Code != http.StatusAccepted {
		t.Fatalf("tab issue_comment = %d %s, want 202", rr.Code, rr.Body.String())
	}
	<-done

	// Unconfigured repo and draft PR ignored.
	otherRepo := []byte(`{"action":"labeled","repository":{"full_name":"other-org/repo"},"sender":{"login":"maintainer"},"label":{"name":"review-guard"},"pull_request":{"number":4,"state":"open","draft":false}}`)
	if rr := postWebhook(t, ws.Handler(), "pull_request", "deliv-r1", signWebhook(secret, otherRepo), otherRepo); rr.Code != http.StatusOK || !strings.Contains(rr.Body.String(), `"ignored"`) {
		t.Fatalf("otherRepo = %d %s", rr.Code, rr.Body.String())
	}
	draftPR := []byte(`{"action":"labeled","repository":{"full_name":"example-org/example-repo"},"sender":{"login":"maintainer"},"label":{"name":"review-guard"},"pull_request":{"number":5,"state":"open","draft":true,"base":{"sha":"` + strings.Repeat("a", 40) + `"},"head":{"sha":"` + strings.Repeat("d", 40) + `"}}}`)
	if rr := postWebhook(t, ws.Handler(), "pull_request", "deliv-d1", signWebhook(secret, draftPR), draftPR); rr.Code != http.StatusOK || !strings.Contains(rr.Body.String(), `"ignored"`) {
		t.Fatalf("draftPR = %d %s", rr.Code, rr.Body.String())
	}

	if err := ws.Shutdown(context.Background()); err != nil {
		t.Fatalf("Shutdown: %v", err)
	}
	if removed.Load() < 1 {
		t.Fatalf("expected label removal after review post")
	}

	logText := logs.String()
	for _, want := range []string{"deliv-1", "example-org/example-repo", `"status":"accepted"`, `"status":"completed"`} {
		if !strings.Contains(logText, want) {
			t.Fatalf("logs missing %s:\n%s", want, logText)
		}
	}
	for _, forbidden := range []string{string(secret), goodSig, "SUPER_SECRET_TITLE", "SUPER_SECRET_BODY", "COMMENT_SECRET_BODY"} {
		if strings.Contains(logText, forbidden) {
			t.Fatalf("logs leaked %q:\n%s", forbidden, logText)
		}
	}
}

func TestWebhookConcurrencySyncCancelCloseAndShutdown(t *testing.T) {
	secret := []byte("example-hmac-secret-456")
	var active atomic.Int32
	var peak atomic.Int32
	started := make(chan WebhookRequest, 8)
	release := make(chan struct{})
	allowExit := make(chan struct{})
	pr4Started := make(chan struct{}, 1)
	var pr3Ran atomic.Bool
	cancelledCause := make(chan error, 8)

	cfg := baseWebhookTriggers()
	cfg.MaxConcurrent = intPtr(2)

	ws, err := NewWebhookServer(WebhookOptions{
		Triggers:        cfg,
		Secret:          secret,
		QueueSize:       2,
		ShutdownTimeout: 5 * time.Second,
		ReviewPR: func(ctx context.Context, req WebhookRequest) (*contract.ReviewResult, error) {
			cur := active.Add(1)
			for {
				p := peak.Load()
				if cur <= p || peak.CompareAndSwap(p, cur) {
					break
				}
			}
			defer active.Add(-1)
			if req.PullRequest == 3 {
				pr3Ran.Store(true)
			}
			if req.PullRequest == 4 {
				pr4Started <- struct{}{}
			}
			started <- req
			select {
			case <-ctx.Done():
				cancelledCause <- context.Cause(ctx)
				<-allowExit
				return nil, ctx.Err()
			case <-release:
				return &contract.ReviewResult{OK: true}, nil
			}
		},
		RefreshPR: func(_ context.Context, req WebhookRequest) (*contract.ReviewResult, error) {
			started <- req
			return &contract.ReviewResult{OK: true}, nil
		},
	})
	if err != nil {
		t.Fatalf("NewWebhookServer: %v", err)
	}

	makeSync := func(pr int, head string, sender string, labeled bool) []byte {
		labels := "[]"
		if labeled {
			labels = `[{"name":"review-guard"}]`
		}
		return []byte(fmt.Sprintf(`{"action":"synchronize","repository":{"full_name":"example-org/example-repo"},"sender":{"login":%q},"pull_request":{"number":%d,"state":"open","draft":false,"base":{"sha":"%s"},"head":{"sha":"%s"},"labels":%s}}`,
			sender, pr, strings.Repeat("a", 40), head, labels))
	}

	// Fill 2 active worker slots (PR#1, PR#2) and wait until both workers start
	// before filling the 2 queued slots (PR#3, PR#4) deterministically.
	for i := 1; i <= 2; i++ {
		b := makeSync(i, strings.Repeat(fmt.Sprintf("%d", i), 40), "maintainer", true)
		if rr := postWebhook(t, ws.Handler(), "pull_request", fmt.Sprintf("sync-%d", i), signWebhook(secret, b), b); rr.Code != http.StatusAccepted {
			t.Fatalf("PR#%d code = %d, want 202 (%s)", i, rr.Code, rr.Body.String())
		}
	}
	<-started
	<-started
	for i := 3; i <= 4; i++ {
		b := makeSync(i, strings.Repeat(fmt.Sprintf("%d", i), 40), "maintainer", true)
		if rr := postWebhook(t, ws.Handler(), "pull_request", fmt.Sprintf("sync-%d", i), signWebhook(secret, b), b); rr.Code != http.StatusAccepted {
			t.Fatalf("PR#%d code = %d, want 202 (%s)", i, rr.Code, rr.Body.String())
		}
	}

	// 5th delivery hits full queue -> 503 busy without recording delivery ID.
	b5 := makeSync(5, strings.Repeat("5", 40), "maintainer", true)
	if rr := postWebhook(t, ws.Handler(), "pull_request", "sync-5", signWebhook(secret, b5), b5); rr.Code != http.StatusServiceUnavailable {
		t.Fatalf("queue-full code = %d, want 503", rr.Code)
	}

	// PR#1 synchronize with new head (unauthorized sender -> refresh) cancels old PR#1 job with errPRHeadMoved.
	// PR#1 stays inside ReviewPR until allowExit is closed so worker slots stay deterministically occupied.
	b1New := makeSync(1, strings.Repeat("9", 40), "contributor", true)
	if rr := postWebhook(t, ws.Handler(), "pull_request", "sync-1-new", signWebhook(secret, b1New), b1New); rr.Code != http.StatusServiceUnavailable {
		// Queue is still full, so sync-1-new returns 503 busy, yet old PR#1 MUST already be cancelled.
		t.Fatalf("sync-1-new expected 503 while queue full, got %d", rr.Code)
	}
	select {
	case cause := <-cancelledCause:
		if !errors.Is(cause, errPRHeadMoved) {
			t.Fatalf("PR#1 cancel cause = %v, want errPRHeadMoved", cause)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for PR#1 errPRHeadMoved cancellation")
	}

	// Closing PR#2 cancels active PR#2 and PR#3 cancels queued PR#3 even with busy pool.
	closeBody := func(pr int) []byte {
		return []byte(fmt.Sprintf(`{"action":"closed","repository":{"full_name":"example-org/example-repo"},"sender":{"login":"maintainer"},"pull_request":{"number":%d,"state":"closed","base":{"sha":"%s"},"head":{"sha":"%s"}}}`, pr, strings.Repeat("a", 40), strings.Repeat(fmt.Sprintf("%d", pr), 40)))
	}
	rrClose2 := postWebhook(t, ws.Handler(), "pull_request", "close-2", signWebhook(secret, closeBody(2)), closeBody(2))
	if rrClose2.Code != http.StatusOK || !strings.Contains(rrClose2.Body.String(), `"cancelled"`) {
		t.Fatalf("close PR#2 = %d %s", rrClose2.Code, rrClose2.Body.String())
	}
	select {
	case cause := <-cancelledCause:
		if !errors.Is(cause, errPRClosedOrMerged) {
			t.Fatalf("PR#2 cancel cause = %v, want errPRClosedOrMerged", cause)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for PR#2 errPRClosedOrMerged cancellation")
	}
	rrClose3 := postWebhook(t, ws.Handler(), "pull_request", "close-3", signWebhook(secret, closeBody(3)), closeBody(3))
	if rrClose3.Code != http.StatusOK || !strings.Contains(rrClose3.Body.String(), `"cancelled"`) {
		t.Fatalf("close PR#3 = %d %s", rrClose3.Code, rrClose3.Body.String())
	}

	// Release cancelled active workers and wait until PR#4 is dequeued so the queue has free space.
	close(allowExit)
	close(release)
	select {
	case <-pr4Started:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for PR#4 to start after freeing workers")
	}
	if pr3Ran.Load() {
		t.Fatal("cancelled queued PR#3 must not execute")
	}

	// Previously rejected sync-5 can now be re-delivered cleanly (proving dedup did not store it).
	if rr := postWebhook(t, ws.Handler(), "pull_request", "sync-5", signWebhook(secret, b5), b5); rr.Code != http.StatusAccepted {
		t.Fatalf("retry sync-5 after busy = %d, want 202 (%s)", rr.Code, rr.Body.String())
	}

	// /healthz returns 200 before shutdown, 503 during/after shutdown.
	hReq := httptest.NewRequest(http.MethodGet, "/healthz", nil)
	hRR := httptest.NewRecorder()
	ws.Handler().ServeHTTP(hRR, hReq)
	if hRR.Code != http.StatusOK || !strings.Contains(hRR.Body.String(), `"status":"ok"`) {
		t.Fatalf("healthz before shutdown = %d %s", hRR.Code, hRR.Body.String())
	}

	if err := ws.Shutdown(context.Background()); err != nil {
		t.Fatalf("Shutdown: %v", err)
	}
	if err := ws.Shutdown(context.Background()); err != nil {
		t.Fatalf("second Shutdown: %v", err)
	}
	if peak.Load() > 2 {
		t.Fatalf("peak concurrency = %d, want <= 2", peak.Load())
	}

	hRR2 := httptest.NewRecorder()
	ws.Handler().ServeHTTP(hRR2, httptest.NewRequest(http.MethodGet, "/healthz", nil))
	if hRR2.Code != http.StatusServiceUnavailable {
		t.Fatalf("healthz after shutdown = %d, want 503", hRR2.Code)
	}
	if rr := postWebhook(t, ws.Handler(), "ping", "after-shutdown", signWebhook(secret, []byte(`{}`)), []byte(`{}`)); rr.Code != http.StatusServiceUnavailable {
		t.Fatalf("webhook after shutdown = %d, want 503", rr.Code)
	}
}

func TestWebhookServeGracefulDrain(t *testing.T) {
	secret := []byte("example-hmac-serve")
	inWorker := make(chan struct{})
	release := make(chan struct{})

	ws, err := NewWebhookServer(WebhookOptions{
		Triggers:        baseWebhookTriggers(),
		Secret:          secret,
		ShutdownTimeout: 5 * time.Second,
		ReviewPR: func(context.Context, WebhookRequest) (*contract.ReviewResult, error) {
			close(inWorker)
			<-release
			return &contract.ReviewResult{OK: true}, nil
		},
	})
	if err != nil {
		t.Fatalf("NewWebhookServer: %v", err)
	}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	serveErr := make(chan error, 1)
	go func() {
		serveErr <- ws.Serve(ctx, ln)
	}()

	body := []byte(`{"action":"labeled","repository":{"full_name":"example-org/example-repo"},"sender":{"login":"maintainer"},"label":{"name":"review-guard"},"pull_request":{"number":9,"state":"open","draft":false,"base":{"sha":"` + strings.Repeat("a", 40) + `"},"head":{"sha":"` + strings.Repeat("b", 40) + `"}}}`)
	req, err := http.NewRequest(http.MethodPost, "http://"+ln.Addr().String()+"/webhook", bytes.NewReader(body))
	if err != nil {
		t.Fatalf("new request: %v", err)
	}
	req.Header.Set("X-GitHub-Event", "pull_request")
	req.Header.Set("X-GitHub-Delivery", "serve-1")
	req.Header.Set("X-Hub-Signature-256", signWebhook(secret, body))
	tr := &http.Transport{DisableKeepAlives: true}
	defer tr.CloseIdleConnections()
	resp, err := (&http.Client{Timeout: 5 * time.Second, Transport: tr}).Do(req)
	if err != nil {
		t.Fatalf("post webhook: %v", err)
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusAccepted {
		t.Fatalf("status = %d, want 202", resp.StatusCode)
	}

	<-inWorker
	cancel()

	// Serve must wait for in-flight worker to finish before returning.
	select {
	case err := <-serveErr:
		t.Fatalf("Serve returned before in-flight worker drained: %v", err)
	case <-time.After(100 * time.Millisecond):
	}
	close(release)

	select {
	case err := <-serveErr:
		if err != nil {
			t.Fatalf("Serve error = %v, want nil", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("Serve did not return after worker finished")
	}
}

func TestWebhookAuditRegressions(t *testing.T) {
	secret := []byte("example-hmac-regress")

	t.Run("empty-repositories-fails-closed", func(t *testing.T) {
		cfg := baseWebhookTriggers()
		cfg.Repositories = nil
		_, err := NewWebhookServer(WebhookOptions{
			Triggers: cfg,
			Secret:   secret,
			ReviewPR: func(context.Context, WebhookRequest) (*contract.ReviewResult, error) {
				return &contract.ReviewResult{OK: true}, nil
			},
		})
		if ref, ok := errors.AsType[*contract.RefusalError](err); !ok || ref.Code != contract.RefusalConfigInvalid {
			t.Fatalf("err = %v, want CONFIG_INVALID", err)
		}
		empty := &WebhookServer{}
		if empty.isAllowedRepo("example-org/example-repo") {
			t.Fatal("isAllowedRepo must fail closed when repositories is empty")
		}
	})

	t.Run("invalid-sha-returns-400-without-cancelling-active-job", func(t *testing.T) {
		inWorker := make(chan struct{})
		release := make(chan struct{})
		var cancelled atomic.Bool
		ws, err := NewWebhookServer(WebhookOptions{
			Triggers: baseWebhookTriggers(),
			Secret:   secret,
			ReviewPR: func(ctx context.Context, _ WebhookRequest) (*contract.ReviewResult, error) {
				close(inWorker)
				select {
				case <-ctx.Done():
					cancelled.Store(true)
					return nil, ctx.Err()
				case <-release:
					return &contract.ReviewResult{OK: true}, nil
				}
			},
		})
		if err != nil {
			t.Fatalf("NewWebhookServer: %v", err)
		}
		defer func() { _ = ws.Shutdown(context.Background()) }()

		base := strings.Repeat("a", 40)
		head := strings.Repeat("b", 40)
		good := []byte(fmt.Sprintf(`{"action":"labeled","repository":{"full_name":"example-org/example-repo"},"sender":{"login":"maintainer"},"label":{"name":"review-guard"},"pull_request":{"number":7,"state":"open","draft":false,"base":{"sha":%q},"head":{"sha":%q},"labels":[{"name":"review-guard"}]}}`, base, head))
		if rr := postWebhook(t, ws.Handler(), "pull_request", "sha-good", signWebhook(secret, good), good); rr.Code != http.StatusAccepted {
			t.Fatalf("good code = %d, want 202", rr.Code)
		}
		<-inWorker

		cases := []struct {
			name, id, action, baseSHA, headSHA string
		}{
			{"sync-empty-head", "sha-bad-1", "synchronize", base, ""},
			{"sync-short-head", "sha-bad-2", "synchronize", base, "deadbeef"},
			{"sync-bad-base", "sha-bad-3", "synchronize", "not-a-sha", head},
			{"labeled-bad-head", "sha-bad-4", "labeled", base, strings.Repeat("z", 40)},
		}
		for _, tc := range cases {
			b := []byte(fmt.Sprintf(`{"action":%q,"repository":{"full_name":"example-org/example-repo"},"sender":{"login":"maintainer"},"label":{"name":"review-guard"},"pull_request":{"number":7,"state":"open","draft":false,"base":{"sha":%q},"head":{"sha":%q},"labels":[{"name":"review-guard"}]}}`, tc.action, tc.baseSHA, tc.headSHA))
			rr := postWebhook(t, ws.Handler(), "pull_request", tc.id, signWebhook(secret, b), b)
			if rr.Code != http.StatusBadRequest || !strings.Contains(rr.Body.String(), "invalid pull request commit sha") {
				t.Fatalf("%s: got %d %s, want 400 invalid sha", tc.name, rr.Code, rr.Body.String())
			}
		}
		close(release)
		if err := ws.Shutdown(context.Background()); err != nil {
			t.Fatalf("Shutdown: %v", err)
		}
		if cancelled.Load() {
			t.Fatal("invalid SHA delivery cancelled active job")
		}
	})

	t.Run("remove-label-error-logged-and-skipped-when-not-ok", func(t *testing.T) {
		var logs bytes.Buffer
		var rmCalls atomic.Int32
		var returnOK atomic.Bool
		returnOK.Store(true)
		done := make(chan struct{}, 2)

		ws, err := NewWebhookServer(WebhookOptions{
			Triggers: baseWebhookTriggers(),
			Secret:   secret,
			Logger:   slog.New(slog.NewJSONHandler(&logs, nil)),
			ReviewPR: func(context.Context, WebhookRequest) (*contract.ReviewResult, error) {
				defer func() { done <- struct{}{} }()
				return &contract.ReviewResult{
					OK:     returnOK.Load(),
					Posted: &contract.PostedReview{Kind: "review", Event: "APPROVED"},
				}, nil
			},
			RemoveLabel: func(context.Context, string, int, string) error {
				rmCalls.Add(1)
				return errors.New("label api failed\nwith-newline")
			},
		})
		if err != nil {
			t.Fatalf("NewWebhookServer: %v", err)
		}

		makeLabeled := func(head string) []byte {
			return []byte(fmt.Sprintf(`{"action":"labeled","repository":{"full_name":"example-org/example-repo"},"sender":{"login":"maintainer"},"label":{"name":"review-guard"},"pull_request":{"number":8,"state":"open","draft":false,"base":{"sha":%q},"head":{"sha":%q}}}`, strings.Repeat("a", 40), head))
		}
		b1 := makeLabeled(strings.Repeat("b", 40))
		if rr := postWebhook(t, ws.Handler(), "pull_request", "rm-1", signWebhook(secret, b1), b1); rr.Code != http.StatusAccepted {
			t.Fatalf("rm-1 code = %d, want 202", rr.Code)
		}
		<-done

		returnOK.Store(false)
		b2 := makeLabeled(strings.Repeat("c", 40))
		if rr := postWebhook(t, ws.Handler(), "pull_request", "rm-2", signWebhook(secret, b2), b2); rr.Code != http.StatusAccepted {
			t.Fatalf("rm-2 code = %d, want 202", rr.Code)
		}
		<-done

		if err := ws.Shutdown(context.Background()); err != nil {
			t.Fatalf("Shutdown: %v", err)
		}
		if got := rmCalls.Load(); got != 1 {
			t.Fatalf("RemoveLabel calls = %d, want 1 (skipped when res.OK == false)", got)
		}
		logText := logs.String()
		if !strings.Contains(logText, `"label_removed":false`) || !strings.Contains(logText, `"label_remove_error":"label api failed with-newline"`) {
			t.Fatalf("missing sanitized label remove error in logs:\n%s", logText)
		}
	})

	t.Run("cancelled-unwinding-job-allows-re-enqueue-same-sha", func(t *testing.T) {
		firstStarted := make(chan struct{})
		firstCancelled := make(chan struct{})
		allowFirstExit := make(chan struct{})
		secondRan := make(chan struct{}, 1)

		ws, err := NewWebhookServer(WebhookOptions{
			Triggers: baseWebhookTriggers(),
			Secret:   secret,
			ReviewPR: func(ctx context.Context, req WebhookRequest) (*contract.ReviewResult, error) {
				if req.DeliveryID == "fp-1" {
					close(firstStarted)
					<-ctx.Done()
					close(firstCancelled)
					<-allowFirstExit
					return nil, ctx.Err()
				}
				if req.DeliveryID == "fp-2" {
					secondRan <- struct{}{}
				}
				return &contract.ReviewResult{OK: true}, nil
			},
		})
		if err != nil {
			t.Fatalf("NewWebhookServer: %v", err)
		}
		defer func() { _ = ws.Shutdown(context.Background()) }()

		base := strings.Repeat("a", 40)
		head1 := strings.Repeat("b", 40)
		head2 := strings.Repeat("c", 40)
		makeSync := func(h string) []byte {
			return []byte(fmt.Sprintf(`{"action":"synchronize","repository":{"full_name":"example-org/example-repo"},"sender":{"login":"maintainer"},"pull_request":{"number":11,"state":"open","draft":false,"base":{"sha":%q},"head":{"sha":%q},"labels":[{"name":"review-guard"}]}}`, base, h))
		}

		b1 := makeSync(head1)
		if rr := postWebhook(t, ws.Handler(), "pull_request", "fp-1", signWebhook(secret, b1), b1); rr.Code != http.StatusAccepted {
			t.Fatalf("fp-1 code = %d, want 202", rr.Code)
		}
		<-firstStarted

		// Force-push head1 -> head2 cancels fp-1 while keeping fp-1 unwinding inside ReviewPR.
		b2 := makeSync(head2)
		if rr := postWebhook(t, ws.Handler(), "pull_request", "fp-move", signWebhook(secret, b2), b2); rr.Code != http.StatusAccepted {
			t.Fatalf("fp-move code = %d, want 202 (%s)", rr.Code, rr.Body.String())
		}
		<-firstCancelled

		// Force-push back to head1 before fp-1 exits: must be accepted (202), not already_in_flight (200).
		if rr := postWebhook(t, ws.Handler(), "pull_request", "fp-2", signWebhook(secret, b1), b1); rr.Code != http.StatusAccepted {
			t.Fatalf("fp-2 code = %d, want 202 (%s)", rr.Code, rr.Body.String())
		}
		close(allowFirstExit)
		select {
		case <-secondRan:
		case <-time.After(2 * time.Second):
			t.Fatal("timed out waiting for re-enqueued same-SHA job to run")
		}
	})

	t.Run("base-only-change-cancels-and-re-enqueues", func(t *testing.T) {
		firstStarted := make(chan struct{})
		firstCancelled := make(chan error, 1)
		secondBase := make(chan string, 1)

		ws, err := NewWebhookServer(WebhookOptions{
			Triggers: baseWebhookTriggers(),
			Secret:   secret,
			ReviewPR: func(ctx context.Context, req WebhookRequest) (*contract.ReviewResult, error) {
				if req.DeliveryID == "base-1" {
					close(firstStarted)
					<-ctx.Done()
					firstCancelled <- context.Cause(ctx)
					return nil, ctx.Err()
				}
				secondBase <- req.BaseSHA
				return &contract.ReviewResult{OK: true}, nil
			},
		})
		if err != nil {
			t.Fatalf("NewWebhookServer: %v", err)
		}
		defer func() { _ = ws.Shutdown(context.Background()) }()

		base1 := strings.Repeat("1", 40)
		base2 := strings.Repeat("2", 40)
		head := strings.Repeat("a", 40)
		makePR := func(action, bSHA, hSHA string) []byte {
			return []byte(fmt.Sprintf(`{"action":%q,"repository":{"full_name":"example-org/example-repo"},"sender":{"login":"maintainer"},"label":{"name":"review-guard"},"pull_request":{"number":12,"state":"open","draft":false,"base":{"sha":%q},"head":{"sha":%q},"labels":[{"name":"review-guard"}]}}`, action, bSHA, hSHA))
		}

		body1 := makePR("labeled", base1, head)
		if rr := postWebhook(t, ws.Handler(), "pull_request", "base-1", signWebhook(secret, body1), body1); rr.Code != http.StatusAccepted {
			t.Fatalf("base-1 code = %d, want 202", rr.Code)
		}
		<-firstStarted

		body2 := makePR("labeled", base2, head)
		if rr := postWebhook(t, ws.Handler(), "pull_request", "base-2", signWebhook(secret, body2), body2); rr.Code != http.StatusAccepted {
			t.Fatalf("base-2 code = %d, want 202 (%s)", rr.Code, rr.Body.String())
		}
		select {
		case cause := <-firstCancelled:
			if !errors.Is(cause, errPRHeadMoved) {
				t.Fatalf("base-1 cancel cause = %v, want errPRHeadMoved", cause)
			}
		case <-time.After(2 * time.Second):
			t.Fatal("timed out waiting for base-1 cancellation")
		}
		select {
		case got := <-secondBase:
			if got != base2 {
				t.Fatalf("base-2 BaseSHA = %q, want %q", got, base2)
			}
		case <-time.After(2 * time.Second):
			t.Fatal("timed out waiting for base-2 run")
		}

		// Also verify synchronize with base-only change cancels and re-enqueues.
		syncStarted := make(chan struct{})
		syncCancelled := make(chan error, 1)
		syncSecondBase := make(chan string, 1)
		ws2, err := NewWebhookServer(WebhookOptions{
			Triggers: baseWebhookTriggers(),
			Secret:   secret,
			ReviewPR: func(ctx context.Context, req WebhookRequest) (*contract.ReviewResult, error) {
				if req.DeliveryID == "sbase-1" {
					close(syncStarted)
					<-ctx.Done()
					syncCancelled <- context.Cause(ctx)
					return nil, ctx.Err()
				}
				syncSecondBase <- req.BaseSHA
				return &contract.ReviewResult{OK: true}, nil
			},
		})
		if err != nil {
			t.Fatalf("NewWebhookServer ws2: %v", err)
		}
		defer func() { _ = ws2.Shutdown(context.Background()) }()

		sb1 := makePR("synchronize", base1, head)
		if rr := postWebhook(t, ws2.Handler(), "pull_request", "sbase-1", signWebhook(secret, sb1), sb1); rr.Code != http.StatusAccepted {
			t.Fatalf("sbase-1 code = %d, want 202", rr.Code)
		}
		<-syncStarted
		sb2 := makePR("synchronize", base2, head)
		if rr := postWebhook(t, ws2.Handler(), "pull_request", "sbase-2", signWebhook(secret, sb2), sb2); rr.Code != http.StatusAccepted {
			t.Fatalf("sbase-2 code = %d, want 202 (%s)", rr.Code, rr.Body.String())
		}
		select {
		case cause := <-syncCancelled:
			if !errors.Is(cause, errPRHeadMoved) {
				t.Fatalf("sbase-1 cancel cause = %v, want errPRHeadMoved", cause)
			}
		case <-time.After(2 * time.Second):
			t.Fatal("timed out waiting for sbase-1 cancellation")
		}
		select {
		case got := <-syncSecondBase:
			if got != base2 {
				t.Fatalf("sbase-2 BaseSHA = %q, want %q", got, base2)
			}
		case <-time.After(2 * time.Second):
			t.Fatal("timed out waiting for sbase-2 run")
		}
	})

	t.Run("persistent-closed-state-ignores-stale-open-until-reopened", func(t *testing.T) {
		var calls atomic.Int32
		done := make(chan struct{}, 2)
		ws, err := NewWebhookServer(WebhookOptions{
			Triggers: baseWebhookTriggers(),
			Secret:   secret,
			ReviewPR: func(context.Context, WebhookRequest) (*contract.ReviewResult, error) {
				calls.Add(1)
				done <- struct{}{}
				return &contract.ReviewResult{OK: true}, nil
			},
		})
		if err != nil {
			t.Fatalf("NewWebhookServer: %v", err)
		}
		defer func() { _ = ws.Shutdown(context.Background()) }()

		base := strings.Repeat("a", 40)
		head := strings.Repeat("b", 40)
		closeBody := []byte(fmt.Sprintf(`{"action":"closed","repository":{"full_name":"example-org/example-repo"},"sender":{"login":"maintainer"},"pull_request":{"number":13,"state":"closed","base":{"sha":%q},"head":{"sha":%q}}}`, base, head))
		if rr := postWebhook(t, ws.Handler(), "pull_request", "pc-close", signWebhook(secret, closeBody), closeBody); rr.Code != http.StatusOK {
			t.Fatalf("close code = %d, want 200", rr.Code)
		}

		staleLabeled := []byte(fmt.Sprintf(`{"action":"labeled","repository":{"full_name":"example-org/example-repo"},"sender":{"login":"maintainer"},"label":{"name":"review-guard"},"pull_request":{"number":13,"state":"open","draft":false,"base":{"sha":%q},"head":{"sha":%q},"labels":[{"name":"review-guard"}]}}`, base, head))
		if rr := postWebhook(t, ws.Handler(), "pull_request", "pc-stale-label", signWebhook(secret, staleLabeled), staleLabeled); rr.Code != http.StatusOK || !strings.Contains(rr.Body.String(), `"ignored"`) {
			t.Fatalf("stale labeled = %d %s, want 200 ignored", rr.Code, rr.Body.String())
		}

		staleCmd := []byte(`{"action":"created","repository":{"full_name":"example-org/example-repo"},"sender":{"login":"maintainer"},"issue":{"number":13,"state":"open","pull_request":{}},"comment":{"body":"/review-guard"}}`)
		if rr := postWebhook(t, ws.Handler(), "issue_comment", "pc-stale-cmd", signWebhook(secret, staleCmd), staleCmd); rr.Code != http.StatusOK || !strings.Contains(rr.Body.String(), `"ignored"`) {
			t.Fatalf("stale issue_comment = %d %s, want 200 ignored", rr.Code, rr.Body.String())
		}
		if got := calls.Load(); got != 0 {
			t.Fatalf("calls while closed = %d, want 0", got)
		}

		reopenBody := []byte(fmt.Sprintf(`{"action":"reopened","repository":{"full_name":"example-org/example-repo"},"sender":{"login":"maintainer"},"pull_request":{"number":13,"state":"open","draft":false,"base":{"sha":%q},"head":{"sha":%q},"labels":[{"name":"review-guard"}]}}`, base, head))
		if rr := postWebhook(t, ws.Handler(), "pull_request", "pc-reopen", signWebhook(secret, reopenBody), reopenBody); rr.Code != http.StatusAccepted {
			t.Fatalf("reopened = %d %s, want 202", rr.Code, rr.Body.String())
		}
		<-done
	})

	t.Run("converted-to-draft-cancels-and-persists-until-ready", func(t *testing.T) {
		started := make(chan struct{})
		cancelled := make(chan error, 1)
		secondRan := make(chan struct{}, 1)
		var calls atomic.Int32

		ws, err := NewWebhookServer(WebhookOptions{
			Triggers: baseWebhookTriggers(),
			Secret:   secret,
			ReviewPR: func(ctx context.Context, req WebhookRequest) (*contract.ReviewResult, error) {
				calls.Add(1)
				if req.DeliveryID == "dr-1" {
					close(started)
					<-ctx.Done()
					cancelled <- context.Cause(ctx)
					return nil, ctx.Err()
				}
				secondRan <- struct{}{}
				return &contract.ReviewResult{OK: true}, nil
			},
		})
		if err != nil {
			t.Fatalf("NewWebhookServer: %v", err)
		}
		defer func() { _ = ws.Shutdown(context.Background()) }()

		base := strings.Repeat("a", 40)
		head := strings.Repeat("b", 40)
		labeled := []byte(fmt.Sprintf(`{"action":"labeled","repository":{"full_name":"example-org/example-repo"},"sender":{"login":"maintainer"},"label":{"name":"review-guard"},"pull_request":{"number":14,"state":"open","draft":false,"base":{"sha":%q},"head":{"sha":%q},"labels":[{"name":"review-guard"}]}}`, base, head))
		if rr := postWebhook(t, ws.Handler(), "pull_request", "dr-1", signWebhook(secret, labeled), labeled); rr.Code != http.StatusAccepted {
			t.Fatalf("dr-1 = %d, want 202", rr.Code)
		}
		<-started

		toDraft := []byte(fmt.Sprintf(`{"action":"converted_to_draft","repository":{"full_name":"example-org/example-repo"},"sender":{"login":"maintainer"},"pull_request":{"number":14,"state":"open","draft":true,"base":{"sha":%q},"head":{"sha":%q}}}`, base, head))
		if rr := postWebhook(t, ws.Handler(), "pull_request", "dr-draft", signWebhook(secret, toDraft), toDraft); rr.Code != http.StatusOK || !strings.Contains(rr.Body.String(), `"cancelled"`) {
			t.Fatalf("converted_to_draft = %d %s, want 200 cancelled", rr.Code, rr.Body.String())
		}
		select {
		case cause := <-cancelled:
			if !errors.Is(cause, errPRConvertedToDraft) {
				t.Fatalf("cancel cause = %v, want errPRConvertedToDraft", cause)
			}
		case <-time.After(2 * time.Second):
			t.Fatal("timed out waiting for errPRConvertedToDraft")
		}

		// Stale draft:false labeled delivery is ignored until ready_for_review clears draft state.
		if rr := postWebhook(t, ws.Handler(), "pull_request", "dr-stale", signWebhook(secret, labeled), labeled); rr.Code != http.StatusOK || !strings.Contains(rr.Body.String(), `"ignored"`) {
			t.Fatalf("stale labeled while draft = %d %s, want 200 ignored", rr.Code, rr.Body.String())
		}
		if got := calls.Load(); got != 1 {
			t.Fatalf("calls while draft = %d, want 1", got)
		}

		ready := []byte(fmt.Sprintf(`{"action":"ready_for_review","repository":{"full_name":"example-org/example-repo"},"sender":{"login":"maintainer"},"pull_request":{"number":14,"state":"open","draft":false,"base":{"sha":%q},"head":{"sha":%q},"labels":[{"name":"review-guard"}]}}`, base, head))
		if rr := postWebhook(t, ws.Handler(), "pull_request", "dr-ready", signWebhook(secret, ready), ready); rr.Code != http.StatusAccepted {
			t.Fatalf("ready_for_review = %d %s, want 202", rr.Code, rr.Body.String())
		}
		select {
		case <-secondRan:
		case <-time.After(2 * time.Second):
			t.Fatal("timed out waiting for ready_for_review run")
		}
	})

	t.Run("malformed-closed-returns-400-without-cancelling", func(t *testing.T) {
		inWorker := make(chan struct{})
		release := make(chan struct{})
		var cancelled atomic.Bool
		ws, err := NewWebhookServer(WebhookOptions{
			Triggers: baseWebhookTriggers(),
			Secret:   secret,
			ReviewPR: func(ctx context.Context, _ WebhookRequest) (*contract.ReviewResult, error) {
				close(inWorker)
				select {
				case <-ctx.Done():
					cancelled.Store(true)
					return nil, ctx.Err()
				case <-release:
					return &contract.ReviewResult{OK: true}, nil
				}
			},
		})
		if err != nil {
			t.Fatalf("NewWebhookServer: %v", err)
		}
		defer func() { _ = ws.Shutdown(context.Background()) }()

		base := strings.Repeat("a", 40)
		head := strings.Repeat("b", 40)
		good := []byte(fmt.Sprintf(`{"action":"labeled","repository":{"full_name":"example-org/example-repo"},"sender":{"login":"maintainer"},"label":{"name":"review-guard"},"pull_request":{"number":15,"state":"open","draft":false,"base":{"sha":%q},"head":{"sha":%q},"labels":[{"name":"review-guard"}]}}`, base, head))
		if rr := postWebhook(t, ws.Handler(), "pull_request", "mc-good", signWebhook(secret, good), good); rr.Code != http.StatusAccepted {
			t.Fatalf("mc-good = %d, want 202", rr.Code)
		}
		<-inWorker

		for i, bad := range []string{
			fmt.Sprintf(`{"action":"closed","repository":{"full_name":"example-org/example-repo"},"sender":{"login":"maintainer"},"pull_request":{"number":15,"state":"closed","head":{"sha":%q}}}`, head),
			fmt.Sprintf(`{"action":"closed","repository":{"full_name":"example-org/example-repo"},"sender":{"login":"maintainer"},"pull_request":{"number":15,"state":"closed","base":{"sha":%q},"head":{"sha":"short"}}}`, base),
		} {
			rr := postWebhook(t, ws.Handler(), "pull_request", fmt.Sprintf("mc-bad-%d", i), signWebhook(secret, []byte(bad)), []byte(bad))
			if rr.Code != http.StatusBadRequest || !strings.Contains(rr.Body.String(), "invalid pull request commit sha") {
				t.Fatalf("mc-bad-%d = %d %s, want 400 invalid sha", i, rr.Code, rr.Body.String())
			}
		}
		close(release)
		if err := ws.Shutdown(context.Background()); err != nil {
			t.Fatalf("Shutdown: %v", err)
		}
		if cancelled.Load() {
			t.Fatal("malformed closed delivery cancelled active job")
		}
	})

	t.Run("shutdown-timeout-returns-promptly-on-stuck-callback", func(t *testing.T) {
		inWorker := make(chan struct{})
		release := make(chan struct{})
		t.Cleanup(func() { close(release) })

		ws, err := NewWebhookServer(WebhookOptions{
			Triggers: baseWebhookTriggers(),
			Secret:   secret,
			ReviewPR: func(context.Context, WebhookRequest) (*contract.ReviewResult, error) {
				close(inWorker)
				<-release
				return &contract.ReviewResult{OK: true}, nil
			},
		})
		if err != nil {
			t.Fatalf("NewWebhookServer: %v", err)
		}

		body := []byte(fmt.Sprintf(`{"action":"labeled","repository":{"full_name":"example-org/example-repo"},"sender":{"login":"maintainer"},"label":{"name":"review-guard"},"pull_request":{"number":16,"state":"open","draft":false,"base":{"sha":%q},"head":{"sha":%q},"labels":[{"name":"review-guard"}]}}`, strings.Repeat("a", 40), strings.Repeat("b", 40)))
		if rr := postWebhook(t, ws.Handler(), "pull_request", "stuck-1", signWebhook(secret, body), body); rr.Code != http.StatusAccepted {
			t.Fatalf("stuck-1 = %d, want 202", rr.Code)
		}
		<-inWorker

		ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
		defer cancel()
		start := time.Now()
		err = ws.Shutdown(ctx)
		elapsed := time.Since(start)
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("Shutdown err = %v, want context.DeadlineExceeded", err)
		}
		if elapsed > time.Second {
			t.Fatalf("Shutdown blocked too long: %v", elapsed)
		}
	})

	t.Run("out-of-order-synchronize-reconciled-against-live-state", func(t *testing.T) {
		base := strings.Repeat("a", 40)
		head1 := strings.Repeat("1", 40)
		head2 := strings.Repeat("2", 40)

		started := make(chan struct{})
		release := make(chan struct{})
		completed := make(chan string, 1)
		var cancelled atomic.Bool

		ws, err := NewWebhookServer(WebhookOptions{
			Triggers: baseWebhookTriggers(),
			Secret:   secret,
			FetchPRState: func(context.Context, string, int) (*LivePRState, error) {
				return &LivePRState{State: "open", Draft: false, BaseSHA: base, HeadSHA: head2}, nil
			},
			ReviewPR: func(ctx context.Context, req WebhookRequest) (*contract.ReviewResult, error) {
				close(started)
				select {
				case <-ctx.Done():
					cancelled.Store(true)
					return nil, ctx.Err()
				case <-release:
					completed <- req.HeadSHA
					return &contract.ReviewResult{OK: true}, nil
				}
			},
		})
		if err != nil {
			t.Fatalf("NewWebhookServer: %v", err)
		}
		defer func() { _ = ws.Shutdown(context.Background()) }()

		makeSync := func(h string) []byte {
			return []byte(fmt.Sprintf(`{"action":"synchronize","repository":{"full_name":"example-org/example-repo"},"sender":{"login":"maintainer"},"pull_request":{"number":17,"state":"open","draft":false,"base":{"sha":%q},"head":{"sha":%q},"labels":[{"name":"review-guard"}]}}`, base, h))
		}
		b2 := makeSync(head2)
		if rr := postWebhook(t, ws.Handler(), "pull_request", "oo-h2", signWebhook(secret, b2), b2); rr.Code != http.StatusAccepted {
			t.Fatalf("oo-h2 = %d, want 202 (%s)", rr.Code, rr.Body.String())
		}
		<-started

		// Delayed H1 delivery arrives while live PR is still H2 -> must NOT cancel H2.
		b1 := makeSync(head1)
		rr := postWebhook(t, ws.Handler(), "pull_request", "oo-h1-stale", signWebhook(secret, b1), b1)
		if rr.Code != http.StatusOK || !strings.Contains(rr.Body.String(), `"ignored"`) || !strings.Contains(rr.Body.String(), "stale pull request sha") {
			t.Fatalf("oo-h1-stale = %d %s, want 200 ignored stale sha", rr.Code, rr.Body.String())
		}

		close(release)
		select {
		case got := <-completed:
			if got != head2 {
				t.Fatalf("completed head = %q, want %q", got, head2)
			}
		case <-time.After(2 * time.Second):
			t.Fatal("timed out waiting for H2 completion")
		}
		if cancelled.Load() {
			t.Fatal("stale H1 delivery cancelled active H2 job")
		}
	})

	t.Run("out-of-order-closed-and-draft-ignored-when-live-open-ready", func(t *testing.T) {
		base := strings.Repeat("a", 40)
		head := strings.Repeat("b", 40)
		started := make(chan struct{})
		release := make(chan struct{})
		var cancelled atomic.Bool
		var calls atomic.Int32
		done := make(chan struct{}, 2)

		ws, err := NewWebhookServer(WebhookOptions{
			Triggers: baseWebhookTriggers(),
			Secret:   secret,
			FetchPRState: func(context.Context, string, int) (*LivePRState, error) {
				return &LivePRState{State: "open", Draft: false, BaseSHA: base, HeadSHA: head}, nil
			},
			ReviewPR: func(ctx context.Context, _ WebhookRequest) (*contract.ReviewResult, error) {
				n := calls.Add(1)
				if n == 1 {
					close(started)
					select {
					case <-ctx.Done():
						cancelled.Store(true)
						return nil, ctx.Err()
					case <-release:
					}
				}
				done <- struct{}{}
				return &contract.ReviewResult{OK: true}, nil
			},
		})
		if err != nil {
			t.Fatalf("NewWebhookServer: %v", err)
		}
		defer func() { _ = ws.Shutdown(context.Background()) }()

		ready := []byte(fmt.Sprintf(`{"action":"ready_for_review","repository":{"full_name":"example-org/example-repo"},"sender":{"login":"maintainer"},"pull_request":{"number":18,"state":"open","draft":false,"base":{"sha":%q},"head":{"sha":%q},"labels":[{"name":"review-guard"}]}}`, base, head))
		if rr := postWebhook(t, ws.Handler(), "pull_request", "ool-ready", signWebhook(secret, ready), ready); rr.Code != http.StatusAccepted {
			t.Fatalf("ool-ready = %d, want 202 (%s)", rr.Code, rr.Body.String())
		}
		<-started

		staleClose := []byte(fmt.Sprintf(`{"action":"closed","repository":{"full_name":"example-org/example-repo"},"sender":{"login":"maintainer"},"pull_request":{"number":18,"state":"closed","base":{"sha":%q},"head":{"sha":%q}}}`, base, head))
		rrClose := postWebhook(t, ws.Handler(), "pull_request", "ool-stale-close", signWebhook(secret, staleClose), staleClose)
		if rrClose.Code != http.StatusOK || !strings.Contains(rrClose.Body.String(), "stale closed delivery") {
			t.Fatalf("stale closed = %d %s, want 200 stale closed delivery", rrClose.Code, rrClose.Body.String())
		}

		staleDraft := []byte(fmt.Sprintf(`{"action":"converted_to_draft","repository":{"full_name":"example-org/example-repo"},"sender":{"login":"maintainer"},"pull_request":{"number":18,"state":"open","draft":true,"base":{"sha":%q},"head":{"sha":%q}}}`, base, head))
		rrDraft := postWebhook(t, ws.Handler(), "pull_request", "ool-stale-draft", signWebhook(secret, staleDraft), staleDraft)
		if rrDraft.Code != http.StatusOK || !strings.Contains(rrDraft.Body.String(), "stale draft delivery") {
			t.Fatalf("stale draft = %d %s, want 200 stale draft delivery", rrDraft.Code, rrDraft.Body.String())
		}

		close(release)
		<-done
		if cancelled.Load() {
			t.Fatal("stale lifecycle deliveries cancelled active job")
		}
		waitActiveCleared(t, ws, prKey{repo: "example-org/example-repo", number: 18})

		// Local prState stayed open & non-draft, so a subsequent authorized command still runs.
		cmd := []byte(`{"action":"created","repository":{"full_name":"example-org/example-repo"},"sender":{"login":"maintainer"},"issue":{"number":18,"state":"open","pull_request":{}},"comment":{"body":"/review-guard"}}`)
		if rr := postWebhook(t, ws.Handler(), "issue_comment", "ool-cmd", signWebhook(secret, cmd), cmd); rr.Code != http.StatusAccepted {
			t.Fatalf("ool-cmd = %d %s, want 202", rr.Code, rr.Body.String())
		}
		<-done
	})

	t.Run("fetch-pr-state-error-returns-503-without-dedup-or-cancel", func(t *testing.T) {
		base := strings.Repeat("a", 40)
		head := strings.Repeat("b", 40)
		var failFetch atomic.Bool
		started := make(chan struct{})
		release := make(chan struct{})
		var cancelled atomic.Bool
		done := make(chan struct{}, 2)

		ws, err := NewWebhookServer(WebhookOptions{
			Triggers: baseWebhookTriggers(),
			Secret:   secret,
			FetchPRState: func(context.Context, string, int) (*LivePRState, error) {
				if failFetch.Load() {
					return nil, errors.New("forge temporarily unavailable")
				}
				return &LivePRState{State: "open", Draft: false, BaseSHA: base, HeadSHA: head}, nil
			},
			ReviewPR: func(ctx context.Context, req WebhookRequest) (*contract.ReviewResult, error) {
				if req.DeliveryID == "f-active" {
					close(started)
					select {
					case <-ctx.Done():
						cancelled.Store(true)
						return nil, ctx.Err()
					case <-release:
					}
				}
				done <- struct{}{}
				return &contract.ReviewResult{OK: true}, nil
			},
		})
		if err != nil {
			t.Fatalf("NewWebhookServer: %v", err)
		}
		defer func() { _ = ws.Shutdown(context.Background()) }()

		activeBody := []byte(fmt.Sprintf(`{"action":"labeled","repository":{"full_name":"example-org/example-repo"},"sender":{"login":"maintainer"},"label":{"name":"review-guard"},"pull_request":{"number":19,"state":"open","draft":false,"base":{"sha":%q},"head":{"sha":%q},"labels":[{"name":"review-guard"}]}}`, base, head))
		if rr := postWebhook(t, ws.Handler(), "pull_request", "f-active", signWebhook(secret, activeBody), activeBody); rr.Code != http.StatusAccepted {
			t.Fatalf("f-active = %d, want 202", rr.Code)
		}
		<-started

		failFetch.Store(true)
		retryBody := []byte(`{"action":"created","repository":{"full_name":"example-org/example-repo"},"sender":{"login":"maintainer"},"issue":{"number":19,"state":"open","pull_request":{}},"comment":{"body":"/review-guard"}}`)
		rr503 := postWebhook(t, ws.Handler(), "issue_comment", "f-retry", signWebhook(secret, retryBody), retryBody)
		if rr503.Code != http.StatusServiceUnavailable || !strings.Contains(rr503.Body.String(), `"unavailable"`) {
			t.Fatalf("fetch failure = %d %s, want 503 unavailable", rr503.Code, rr503.Body.String())
		}

		// Active job must not have been cancelled, and delivery ID f-retry must not be recorded.
		close(release)
		<-done
		if cancelled.Load() {
			t.Fatal("FetchPRState error cancelled active job")
		}
		waitActiveCleared(t, ws, prKey{repo: "example-org/example-repo", number: 19})

		failFetch.Store(false)
		rrOK := postWebhook(t, ws.Handler(), "issue_comment", "f-retry", signWebhook(secret, retryBody), retryBody)
		if rrOK.Code != http.StatusAccepted {
			t.Fatalf("retry after FetchPRState recovery = %d %s, want 202", rrOK.Code, rrOK.Body.String())
		}
		<-done
	})
}

func waitActiveCleared(t *testing.T, ws *WebhookServer, key prKey) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		ws.mu.Lock()
		busy := len(ws.active[key]) > 0
		ws.mu.Unlock()
		if !busy {
			return
		}
		runtime.Gosched()
		time.Sleep(time.Millisecond)
	}
	t.Fatalf("timed out waiting for active[%v] to clear", key)
}

func waitForPRLockRefs(t *testing.T, ws *WebhookServer, key prKey, want int) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		ws.mu.Lock()
		var got int
		if entry := ws.prLocks[key]; entry != nil {
			got = entry.refs
		}
		ws.mu.Unlock()
		if got == want {
			return
		}
		runtime.Gosched()
		time.Sleep(time.Millisecond)
	}
	ws.mu.Lock()
	var got int
	if entry := ws.prLocks[key]; entry != nil {
		got = entry.refs
	}
	ws.mu.Unlock()
	t.Fatalf("timed out waiting for prLocks[%v].refs == %d (got %d)", key, want, got)
}

func TestWebhookPerPRSerialization(t *testing.T) {
	secret := []byte("example-hmac-prlock")
	base := strings.Repeat("a", 40)
	head1 := strings.Repeat("1", 40)
	head2 := strings.Repeat("2", 40)

	postWithCtx := func(ctx context.Context, handler http.Handler, event, delivery string, body []byte) *httptest.ResponseRecorder {
		req := httptest.NewRequestWithContext(ctx, http.MethodPost, "/webhook", bytes.NewReader(body))
		req.Header.Set("X-GitHub-Event", event)
		req.Header.Set("X-GitHub-Delivery", delivery)
		req.Header.Set("X-Hub-Signature-256", signWebhook(secret, body))
		rr := httptest.NewRecorder()
		handler.ServeHTTP(rr, req)
		return rr
	}

	assertNoLocks := func(t *testing.T, ws *WebhookServer) {
		t.Helper()
		ws.mu.Lock()
		n := len(ws.prLocks)
		ws.mu.Unlock()
		if n != 0 {
			t.Fatalf("len(prLocks) = %d, want 0", n)
		}
	}

	runSerializedPair := func(t *testing.T, prNum int, live LivePRState, firstID string, firstBody []byte, secondID string, secondBody []byte, check func(t *testing.T, rr1, rr2 *httptest.ResponseRecorder, completed string, cancelled bool)) {
		t.Helper()
		key := prKey{repo: "example-org/example-repo", number: prNum}
		var fetchActive, fetchPeak atomic.Int32
		firstInFetch := make(chan struct{})
		releaseFirstFetch := make(chan struct{})
		var fetchCount atomic.Int32
		var cancelled atomic.Bool
		completed := make(chan string, 1)

		ws, err := NewWebhookServer(WebhookOptions{
			Triggers: baseWebhookTriggers(),
			Secret:   secret,
			FetchPRState: func(context.Context, string, int) (*LivePRState, error) {
				cur := fetchActive.Add(1)
				for {
					p := fetchPeak.Load()
					if cur <= p || fetchPeak.CompareAndSwap(p, cur) {
						break
					}
				}
				defer fetchActive.Add(-1)
				if fetchCount.Add(1) == 1 {
					close(firstInFetch)
					<-releaseFirstFetch
				}
				cp := live
				return &cp, nil
			},
			ReviewPR: func(ctx context.Context, req WebhookRequest) (*contract.ReviewResult, error) {
				if ctx.Err() != nil {
					cancelled.Store(true)
					return nil, ctx.Err()
				}
				completed <- req.HeadSHA
				return &contract.ReviewResult{OK: true}, nil
			},
		})
		if err != nil {
			t.Fatalf("NewWebhookServer: %v", err)
		}
		defer func() { _ = ws.Shutdown(context.Background()) }()

		rr1Ch := make(chan *httptest.ResponseRecorder, 1)
		rr2Ch := make(chan *httptest.ResponseRecorder, 1)
		go func() {
			rr1Ch <- postWithCtx(context.Background(), ws.Handler(), "pull_request", firstID, firstBody)
		}()
		<-firstInFetch
		go func() {
			rr2Ch <- postWithCtx(context.Background(), ws.Handler(), "pull_request", secondID, secondBody)
		}()
		waitForPRLockRefs(t, ws, key, 2)
		close(releaseFirstFetch)

		rr1 := <-rr1Ch
		rr2 := <-rr2Ch
		var gotHead string
		select {
		case gotHead = <-completed:
		case <-time.After(2 * time.Second):
			t.Fatal("timed out waiting for winning review job")
		}
		if err := ws.Shutdown(context.Background()); err != nil {
			t.Fatalf("Shutdown: %v", err)
		}
		if peak := fetchPeak.Load(); peak != 1 {
			t.Fatalf("maxConcurrentFetch = %d, want 1", peak)
		}
		assertNoLocks(t, ws)
		check(t, rr1, rr2, gotHead, cancelled.Load())
	}

	makeSync := func(pr int, h string) []byte {
		return []byte(fmt.Sprintf(`{"action":"synchronize","repository":{"full_name":"example-org/example-repo"},"sender":{"login":"maintainer"},"pull_request":{"number":%d,"state":"open","draft":false,"base":{"sha":%q},"head":{"sha":%q},"labels":[{"name":"review-guard"}]}}`, pr, base, h))
	}

	t.Run("sync-h1-then-h2", func(t *testing.T) {
		runSerializedPair(t, 20, LivePRState{State: "open", Draft: false, BaseSHA: base, HeadSHA: head2},
			"s-h1", makeSync(20, head1), "s-h2", makeSync(20, head2),
			func(t *testing.T, rr1, rr2 *httptest.ResponseRecorder, completed string, cancelled bool) {
				if rr1.Code != http.StatusOK || !strings.Contains(rr1.Body.String(), "stale pull request sha") {
					t.Fatalf("H1 = %d %s, want 200 stale sha", rr1.Code, rr1.Body.String())
				}
				if rr2.Code != http.StatusAccepted {
					t.Fatalf("H2 = %d %s, want 202", rr2.Code, rr2.Body.String())
				}
				if completed != head2 || cancelled {
					t.Fatalf("completed=%q cancelled=%v, want %q false", completed, cancelled, head2)
				}
			})
	})

	t.Run("sync-h2-then-h1", func(t *testing.T) {
		runSerializedPair(t, 21, LivePRState{State: "open", Draft: false, BaseSHA: base, HeadSHA: head2},
			"s2-h2", makeSync(21, head2), "s2-h1", makeSync(21, head1),
			func(t *testing.T, rr1, rr2 *httptest.ResponseRecorder, completed string, cancelled bool) {
				if rr1.Code != http.StatusAccepted {
					t.Fatalf("H2 = %d %s, want 202", rr1.Code, rr1.Body.String())
				}
				if rr2.Code != http.StatusOK || !strings.Contains(rr2.Body.String(), "stale pull request sha") {
					t.Fatalf("H1 = %d %s, want 200 stale sha", rr2.Code, rr2.Body.String())
				}
				if completed != head2 || cancelled {
					t.Fatalf("completed=%q cancelled=%v, want %q false", completed, cancelled, head2)
				}
			})
	})

	t.Run("reopened-vs-delayed-closed", func(t *testing.T) {
		reopen := []byte(fmt.Sprintf(`{"action":"reopened","repository":{"full_name":"example-org/example-repo"},"sender":{"login":"maintainer"},"pull_request":{"number":22,"state":"open","draft":false,"base":{"sha":%q},"head":{"sha":%q},"labels":[{"name":"review-guard"}]}}`, base, head2))
		closed := []byte(fmt.Sprintf(`{"action":"closed","repository":{"full_name":"example-org/example-repo"},"sender":{"login":"maintainer"},"pull_request":{"number":22,"state":"closed","base":{"sha":%q},"head":{"sha":%q}}}`, base, head2))
		runSerializedPair(t, 22, LivePRState{State: "open", Draft: false, BaseSHA: base, HeadSHA: head2},
			"rc-reopen", reopen, "rc-closed", closed,
			func(t *testing.T, rr1, rr2 *httptest.ResponseRecorder, completed string, cancelled bool) {
				if rr1.Code != http.StatusAccepted {
					t.Fatalf("reopened = %d %s, want 202", rr1.Code, rr1.Body.String())
				}
				if rr2.Code != http.StatusOK || !strings.Contains(rr2.Body.String(), "stale closed delivery") {
					t.Fatalf("closed = %d %s, want 200 stale closed", rr2.Code, rr2.Body.String())
				}
				if completed != head2 || cancelled {
					t.Fatalf("completed=%q cancelled=%v, want %q false", completed, cancelled, head2)
				}
			})
	})

	t.Run("ready-vs-delayed-converted-to-draft", func(t *testing.T) {
		ready := []byte(fmt.Sprintf(`{"action":"ready_for_review","repository":{"full_name":"example-org/example-repo"},"sender":{"login":"maintainer"},"pull_request":{"number":23,"state":"open","draft":false,"base":{"sha":%q},"head":{"sha":%q},"labels":[{"name":"review-guard"}]}}`, base, head2))
		toDraft := []byte(fmt.Sprintf(`{"action":"converted_to_draft","repository":{"full_name":"example-org/example-repo"},"sender":{"login":"maintainer"},"pull_request":{"number":23,"state":"open","draft":true,"base":{"sha":%q},"head":{"sha":%q}}}`, base, head2))
		runSerializedPair(t, 23, LivePRState{State: "open", Draft: false, BaseSHA: base, HeadSHA: head2},
			"rd-ready", ready, "rd-draft", toDraft,
			func(t *testing.T, rr1, rr2 *httptest.ResponseRecorder, completed string, cancelled bool) {
				if rr1.Code != http.StatusAccepted {
					t.Fatalf("ready = %d %s, want 202", rr1.Code, rr1.Body.String())
				}
				if rr2.Code != http.StatusOK || !strings.Contains(rr2.Body.String(), "stale draft delivery") {
					t.Fatalf("draft = %d %s, want 200 stale draft", rr2.Code, rr2.Body.String())
				}
				if completed != head2 || cancelled {
					t.Fatalf("completed=%q cancelled=%v, want %q false", completed, cancelled, head2)
				}
			})
	})

	t.Run("context-cancel-while-waiting-on-lockPR", func(t *testing.T) {
		key := prKey{repo: "example-org/example-repo", number: 24}
		firstInFetch := make(chan struct{})
		releaseFirstFetch := make(chan struct{})
		var fetchCount atomic.Int32
		done := make(chan struct{}, 2)

		ws, err := NewWebhookServer(WebhookOptions{
			Triggers: baseWebhookTriggers(),
			Secret:   secret,
			FetchPRState: func(context.Context, string, int) (*LivePRState, error) {
				if fetchCount.Add(1) == 1 {
					close(firstInFetch)
					<-releaseFirstFetch
				}
				return &LivePRState{State: "open", Draft: false, BaseSHA: base, HeadSHA: head2}, nil
			},
			ReviewPR: func(context.Context, WebhookRequest) (*contract.ReviewResult, error) {
				done <- struct{}{}
				return &contract.ReviewResult{OK: true}, nil
			},
		})
		if err != nil {
			t.Fatalf("NewWebhookServer: %v", err)
		}
		defer func() { _ = ws.Shutdown(context.Background()) }()

		body := makeSync(24, head2)
		rr1Ch := make(chan *httptest.ResponseRecorder, 1)
		go func() {
			rr1Ch <- postWithCtx(context.Background(), ws.Handler(), "pull_request", "lk-1", body)
		}()
		<-firstInFetch

		ctx2, cancel2 := context.WithCancel(context.Background())
		rr2Ch := make(chan *httptest.ResponseRecorder, 1)
		go func() {
			rr2Ch <- postWithCtx(ctx2, ws.Handler(), "pull_request", "lk-2", body)
		}()
		waitForPRLockRefs(t, ws, key, 2)
		cancel2()

		rr2 := <-rr2Ch
		if rr2.Code != http.StatusServiceUnavailable || !strings.Contains(rr2.Body.String(), `"unavailable"`) {
			t.Fatalf("cancelled waiter = %d %s, want 503 unavailable", rr2.Code, rr2.Body.String())
		}
		close(releaseFirstFetch)
		rr1 := <-rr1Ch
		if rr1.Code != http.StatusAccepted {
			t.Fatalf("first = %d %s, want 202", rr1.Code, rr1.Body.String())
		}
		<-done

		// Wait for lk-1's worker defer to clear active tracking so retry deterministically gets 202.
		waitActiveCleared(t, ws, key)

		// Retrying lk-2 must succeed because cancellation did not record lk-2 in dedup.
		rrRetry := postWithCtx(context.Background(), ws.Handler(), "pull_request", "lk-2", body)
		if rrRetry.Code != http.StatusAccepted {
			t.Fatalf("retry lk-2 = %d %s, want 202", rrRetry.Code, rrRetry.Body.String())
		}
		<-done
		assertNoLocks(t, ws)
	})
}

func TestWebhookMergeConflictHandling(t *testing.T) {
	t.Parallel()
	secret := []byte("example-hmac-conflict")
	base, head := strings.Repeat("a", 40), strings.Repeat("b", 40)
	mkLabeled := func(num int, extra string) []byte {
		return []byte(fmt.Sprintf(`{"action":"labeled","repository":{"full_name":"example-org/example-repo"},"sender":{"login":"maintainer"},"label":{"name":"review-guard"},"pull_request":{"number":%d,"state":"open","draft":false%s,"base":{"sha":%q},"head":{"sha":%q},"labels":[{"name":"review-guard"}]}}`, num, extra, base, head))
	}

	for _, tc := range []struct {
		name, state, extra string
		m                  *bool
		useFetch, wantSkip bool
	}{
		{"live_false", "", "", new(false), true, true},
		{"live_dirty", "dirty", "", nil, true, true},
		{"live_blocked", "blocked", "", new(true), true, false},
		{"live_unknown", "unknown", "", nil, true, false},
		{"payload_false", "", `,"mergeable":false`, nil, false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			var conflict atomic.Bool
			started := make(chan struct{}, 1)
			cancelled := make(chan error, 1)
			release := make(chan struct{})
			var fetchFn func(context.Context, string, int) (*LivePRState, error)
			if tc.useFetch {
				fetchFn = func(context.Context, string, int) (*LivePRState, error) {
					if conflict.Load() {
						return &LivePRState{State: "open", BaseSHA: base, HeadSHA: head, Mergeable: tc.m, MergeableState: tc.state}, nil
					}
					return &LivePRState{State: "open", BaseSHA: base, HeadSHA: head, Mergeable: new(true), MergeableState: "clean"}, nil
				}
			}
			ws, err := NewWebhookServer(WebhookOptions{
				Triggers: baseWebhookTriggers(), Secret: secret, FetchPRState: fetchFn,
				ReviewPR: func(ctx context.Context, _ WebhookRequest) (*contract.ReviewResult, error) {
					started <- struct{}{}
					select {
					case <-ctx.Done():
						cancelled <- context.Cause(ctx)
						return nil, ctx.Err()
					case <-release:
						return &contract.ReviewResult{OK: true}, nil
					}
				},
			})
			if err != nil {
				t.Fatalf("NewWebhookServer: %v", err)
			}
			defer func() { _ = ws.Shutdown(context.Background()) }()

			if !tc.wantSkip {
				conflict.Store(true)
				b := mkLabeled(30, tc.extra)
				if rr := postWebhook(t, ws.Handler(), "pull_request", "mc-ok", signWebhook(secret, b), b); rr.Code != http.StatusAccepted {
					t.Fatalf("got %d %s, want 202", rr.Code, rr.Body.String())
				}
				close(release)
				return
			}
			initial := mkLabeled(30, "")
			if rr := postWebhook(t, ws.Handler(), "pull_request", "mc-1", signWebhook(secret, initial), initial); rr.Code != http.StatusAccepted {
				t.Fatalf("initial = %d, want 202", rr.Code)
			}
			<-started
			conflict.Store(true)
			next := mkLabeled(30, tc.extra)
			rr := postWebhook(t, ws.Handler(), "pull_request", "mc-2", signWebhook(secret, next), next)
			if rr.Code != http.StatusOK || !strings.Contains(rr.Body.String(), "merge conflicts") {
				t.Fatalf("conflict = %d %s, want 200 ignored merge conflicts", rr.Code, rr.Body.String())
			}
			select {
			case cause := <-cancelled:
				if !errors.Is(cause, errPRMergeConflict) {
					t.Fatalf("cause = %v, want errPRMergeConflict", cause)
				}
			case <-time.After(2 * time.Second):
				t.Fatal("timed out waiting for errPRMergeConflict")
			}
			close(release)
		})
	}

	for _, tc := range []struct {
		name, firstAction, clearAction string
		num                            int
	}{
		{"payload_reopened_clears_closed_on_conflict", "closed", "reopened", 31},
		{"payload_ready_clears_draft_on_conflict", "converted_to_draft", "ready_for_review", 32},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			ran := make(chan struct{}, 1)
			ws, err := NewWebhookServer(WebhookOptions{
				Triggers: baseWebhookTriggers(), Secret: secret,
				ReviewPR: func(context.Context, WebhookRequest) (*contract.ReviewResult, error) {
					ran <- struct{}{}
					return &contract.ReviewResult{OK: true}, nil
				},
			})
			if err != nil {
				t.Fatalf("NewWebhookServer: %v", err)
			}
			defer func() { _ = ws.Shutdown(context.Background()) }()

			mk := func(action, extra string) []byte {
				return []byte(fmt.Sprintf(`{"action":%q,"repository":{"full_name":"example-org/example-repo"},"sender":{"login":"maintainer"},"label":{"name":"review-guard"},"pull_request":{"number":%d,"state":"open","draft":false%s,"base":{"sha":%q},"head":{"sha":%q},"labels":[{"name":"review-guard"}]}}`, action, tc.num, extra, base, head))
			}
			b1 := mk(tc.firstAction, "")
			if rr := postWebhook(t, ws.Handler(), "pull_request", "lc-1", signWebhook(secret, b1), b1); rr.Code != http.StatusOK {
				t.Fatalf("%s = %d %s, want 200", tc.firstAction, rr.Code, rr.Body.String())
			}
			b2 := mk(tc.clearAction, `,"mergeable":false`)
			if rr := postWebhook(t, ws.Handler(), "pull_request", "lc-2", signWebhook(secret, b2), b2); rr.Code != http.StatusOK || !strings.Contains(rr.Body.String(), "merge conflicts") {
				t.Fatalf("conflicting %s = %d %s, want 200 merge conflicts", tc.clearAction, rr.Code, rr.Body.String())
			}
			b3 := mk("labeled", `,"mergeable":true`)
			if rr := postWebhook(t, ws.Handler(), "pull_request", "lc-3", signWebhook(secret, b3), b3); rr.Code != http.StatusAccepted {
				t.Fatalf("clean labeled = %d %s, want 202", rr.Code, rr.Body.String())
			}
			select {
			case <-ran:
			case <-time.After(2 * time.Second):
				t.Fatal("timed out waiting for clean labeled run after lifecycle clear")
			}
		})
	}
}

func FuzzWebhookVerify(f *testing.F) {
	f.Add([]byte("secret"), []byte(`{}`), signWebhook([]byte("secret"), []byte(`{}`)))
	f.Add([]byte("secret"), []byte(`{}`), "sha256=BAD")
	f.Add([]byte(""), []byte(`{}`), "sha256="+strings.Repeat("0", 64))

	f.Fuzz(func(t *testing.T, secret, body []byte, sig string) {
		got := VerifyWebhookSignature(secret, body, sig)
		want := false
		if len(secret) > 0 && strings.HasPrefix(sig, sigPrefix) && len(sig) == sigHeaderLen {
			hexSig := sig[len(sigPrefix):]
			allLowerHex := true
			for i := range len(hexSig) {
				c := hexSig[i]
				if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
					allLowerHex = false
					break
				}
			}
			if allLowerHex {
				want = sig == signWebhook(secret, body)
			}
		}
		if got != want {
			t.Fatalf("VerifyWebhookSignature got %v, want %v (sig=%q)", got, want, sig)
		}
	})
}

func TestWebhookSkipLabels(t *testing.T) {
	t.Parallel()
	secret := []byte("example-hmac-skip")
	base := strings.Repeat("a", 40)
	head := strings.Repeat("b", 40)
	mkCfg := func() config.TriggersConfig {
		c := baseWebhookTriggers()
		c.SkipLabels = []string{"pr-guard:hold"}
		return c
	}
	mkLabeled := func(num int, label string) []byte {
		return []byte(fmt.Sprintf(`{"action":"labeled","repository":{"full_name":"example-org/example-repo"},"sender":{"login":"maintainer"},"label":{"name":%q},"pull_request":{"number":%d,"state":"open","draft":false,"base":{"sha":%q},"head":{"sha":%q},"labels":[{"name":"review-guard"}]}}`, label, num, base, head))
	}
	mkSync := func(num int) []byte {
		return []byte(fmt.Sprintf(`{"action":"synchronize","repository":{"full_name":"example-org/example-repo"},"sender":{"login":"contributor"},"pull_request":{"number":%d,"state":"open","draft":false,"base":{"sha":%q},"head":{"sha":%q},"labels":[{"name":"review-guard"}]}}`, num, base, head))
	}
	mkCmd := func(num int) []byte {
		return []byte(fmt.Sprintf(`{"action":"created","repository":{"full_name":"example-org/example-repo"},"sender":{"login":"maintainer"},"issue":{"number":%d,"state":"open","pull_request":{}},"comment":{"body":"/review-guard"}}`, num))
	}

	t.Run("requires_fetch_pr_state", func(t *testing.T) {
		t.Parallel()
		_, err := NewWebhookServer(WebhookOptions{
			Triggers: mkCfg(),
			Secret:   secret,
			ReviewPR: func(context.Context, WebhookRequest) (*contract.ReviewResult, error) {
				return &contract.ReviewResult{OK: true}, nil
			},
		})
		if ref, ok := errors.AsType[*contract.RefusalError](err); !ok || ref.Code != contract.RefusalConfigInvalid {
			t.Fatalf("err = %v, want CONFIG_INVALID", err)
		}
	})

	t.Run("authorized_skip_label_blocks_enqueue_all_triggers", func(t *testing.T) {
		t.Parallel()
		var reviewCalls, refreshCalls atomic.Int32
		ws, err := NewWebhookServer(WebhookOptions{
			Triggers: mkCfg(),
			Secret:   secret,
			FetchPRState: func(context.Context, string, int) (*LivePRState, error) {
				return &LivePRState{
					State: "open", Author: "contrib", BaseSHA: base, HeadSHA: head,
					Labels: []string{"review-guard", "pr-guard:hold"}, LabelActors: map[string]string{"pr-guard:hold": "maintainer"},
				}, nil
			},
			ReviewPR: func(context.Context, WebhookRequest) (*contract.ReviewResult, error) {
				reviewCalls.Add(1)
				return &contract.ReviewResult{OK: true}, nil
			},
			RefreshPR: func(context.Context, WebhookRequest) (*contract.ReviewResult, error) {
				refreshCalls.Add(1)
				return &contract.ReviewResult{OK: true}, nil
			},
		})
		if err != nil {
			t.Fatalf("NewWebhookServer: %v", err)
		}
		defer func() { _ = ws.Shutdown(context.Background()) }()

		cases := []struct {
			id, event string
			body      []byte
		}{
			{"sl-lbl", "pull_request", mkLabeled(1, "review-guard")},
			{"sl-sync", "pull_request", mkSync(1)},
			{"sl-cmd", "issue_comment", mkCmd(1)},
		}
		for _, tc := range cases {
			rr := postWebhook(t, ws.Handler(), tc.event, tc.id, signWebhook(secret, tc.body), tc.body)
			if rr.Code != http.StatusOK || !strings.Contains(rr.Body.String(), `"status":"ignored"`) || !strings.Contains(rr.Body.String(), `"skip label present"`) {
				t.Fatalf("%s: got %d %s, want 200 ignored skip label present", tc.id, rr.Code, rr.Body.String())
			}
		}
		if err := ws.Shutdown(context.Background()); err != nil {
			t.Fatalf("Shutdown: %v", err)
		}
		if reviewCalls.Load() != 0 || refreshCalls.Load() != 0 {
			t.Fatalf("calls review=%d refresh=%d, want 0/0", reviewCalls.Load(), refreshCalls.Load())
		}
	})

	t.Run("authorized_skip_label_cancels_in_flight_job", func(t *testing.T) {
		t.Parallel()
		var hold atomic.Bool
		var logs bytes.Buffer
		started := make(chan struct{}, 1)
		cancelled := make(chan error, 1)
		ws, err := NewWebhookServer(WebhookOptions{
			Triggers: mkCfg(),
			Secret:   secret,
			Logger:   slog.New(slog.NewJSONHandler(&logs, nil)),
			FetchPRState: func(context.Context, string, int) (*LivePRState, error) {
				st := &LivePRState{State: "open", Author: "contrib", BaseSHA: base, HeadSHA: head, Labels: []string{"review-guard"}}
				if hold.Load() {
					st.Labels = append(st.Labels, "pr-guard:hold")
					st.LabelActors = map[string]string{"pr-guard:hold": "maintainer"}
				}
				return st, nil
			},
			ReviewPR: func(ctx context.Context, _ WebhookRequest) (*contract.ReviewResult, error) {
				started <- struct{}{}
				<-ctx.Done()
				cancelled <- context.Cause(ctx)
				return nil, ctx.Err()
			},
		})
		if err != nil {
			t.Fatalf("NewWebhookServer: %v", err)
		}
		bStart := mkLabeled(2, "review-guard")
		if rr := postWebhook(t, ws.Handler(), "pull_request", "sl-run", signWebhook(secret, bStart), bStart); rr.Code != http.StatusAccepted {
			t.Fatalf("start = %d %s, want 202", rr.Code, rr.Body.String())
		}
		<-started

		hold.Store(true)
		bHold := mkLabeled(2, "pr-guard:hold")
		rr := postWebhook(t, ws.Handler(), "pull_request", "sl-hold", signWebhook(secret, bHold), bHold)
		if rr.Code != http.StatusOK || !strings.Contains(rr.Body.String(), `"status":"cancelled"`) || !strings.Contains(rr.Body.String(), `"skip label present"`) {
			t.Fatalf("hold = %d %s, want 200 cancelled skip label present", rr.Code, rr.Body.String())
		}
		select {
		case cause := <-cancelled:
			if !errors.Is(cause, errPRSkipLabel) {
				t.Fatalf("cause = %v, want errPRSkipLabel", cause)
			}
		case <-time.After(2 * time.Second):
			t.Fatal("timed out waiting for errPRSkipLabel")
		}
		if err := ws.Shutdown(context.Background()); err != nil {
			t.Fatalf("Shutdown: %v", err)
		}
		logText := logs.String()
		if !strings.Contains(logText, `"delivery_id":"sl-run"`) || !strings.Contains(logText, `"status":"cancelled"`) {
			t.Fatalf("expected cancelled job log:\n%s", logText)
		}
	})

	t.Run("author_or_unauthorized_skip_label_ignored", func(t *testing.T) {
		t.Parallel()
		for _, actor := range []string{"contrib", "outsider"} {
			t.Run(actor, func(t *testing.T) {
				t.Parallel()
				started := make(chan struct{}, 1)
				release := make(chan struct{})
				var cancelled atomic.Bool
				ws, err := NewWebhookServer(WebhookOptions{
					Triggers: mkCfg(),
					Secret:   secret,
					FetchPRState: func(context.Context, string, int) (*LivePRState, error) {
						return &LivePRState{
							State: "open", Author: "contrib", BaseSHA: base, HeadSHA: head,
							Labels: []string{"review-guard", "pr-guard:hold"}, LabelActors: map[string]string{"pr-guard:hold": actor},
						}, nil
					},
					ReviewPR: func(ctx context.Context, _ WebhookRequest) (*contract.ReviewResult, error) {
						started <- struct{}{}
						select {
						case <-ctx.Done():
							cancelled.Store(true)
							return nil, ctx.Err()
						case <-release:
							return &contract.ReviewResult{OK: true}, nil
						}
					},
				})
				if err != nil {
					t.Fatalf("NewWebhookServer: %v", err)
				}
				bStart := mkLabeled(3, "review-guard")
				if rr := postWebhook(t, ws.Handler(), "pull_request", "sl-allow", signWebhook(secret, bStart), bStart); rr.Code != http.StatusAccepted {
					t.Fatalf("review-guard with unverified hold = %d %s, want 202", rr.Code, rr.Body.String())
				}
				<-started
				bHold := mkLabeled(3, "pr-guard:hold")
				if rr := postWebhook(t, ws.Handler(), "pull_request", "sl-unverified", signWebhook(secret, bHold), bHold); rr.Code != http.StatusOK || !strings.Contains(rr.Body.String(), `"status":"ignored"`) {
					t.Fatalf("unverified hold = %d %s, want 200 ignored", rr.Code, rr.Body.String())
				}
				close(release)
				if err := ws.Shutdown(context.Background()); err != nil {
					t.Fatalf("Shutdown: %v", err)
				}
				if cancelled.Load() {
					t.Fatalf("actor=%s skip label must not cancel active job", actor)
				}
			})
		}
	})

	t.Run("stale_skip_label_delivery_does_not_cancel", func(t *testing.T) {
		t.Parallel()
		started := make(chan struct{}, 1)
		release := make(chan struct{})
		var cancelled atomic.Bool
		ws, err := NewWebhookServer(WebhookOptions{
			Triggers: mkCfg(),
			Secret:   secret,
			FetchPRState: func(context.Context, string, int) (*LivePRState, error) {
				return &LivePRState{State: "open", Author: "contrib", BaseSHA: base, HeadSHA: head, Labels: []string{"review-guard"}}, nil
			},
			ReviewPR: func(ctx context.Context, _ WebhookRequest) (*contract.ReviewResult, error) {
				started <- struct{}{}
				select {
				case <-ctx.Done():
					cancelled.Store(true)
					return nil, ctx.Err()
				case <-release:
					return &contract.ReviewResult{OK: true}, nil
				}
			},
		})
		if err != nil {
			t.Fatalf("NewWebhookServer: %v", err)
		}
		bStart := mkLabeled(4, "review-guard")
		if rr := postWebhook(t, ws.Handler(), "pull_request", "sl-live", signWebhook(secret, bStart), bStart); rr.Code != http.StatusAccepted {
			t.Fatalf("start = %d %s, want 202", rr.Code, rr.Body.String())
		}
		<-started
		bStale := mkLabeled(4, "pr-guard:hold")
		if rr := postWebhook(t, ws.Handler(), "pull_request", "sl-stale", signWebhook(secret, bStale), bStale); rr.Code != http.StatusOK || !strings.Contains(rr.Body.String(), `"status":"ignored"`) {
			t.Fatalf("stale hold = %d %s, want 200 ignored", rr.Code, rr.Body.String())
		}
		close(release)
		if err := ws.Shutdown(context.Background()); err != nil {
			t.Fatalf("Shutdown: %v", err)
		}
		if cancelled.Load() {
			t.Fatal("stale skip-label delivery must not cancel active job")
		}
	})

	t.Run("fetch_error_fails_closed_503", func(t *testing.T) {
		t.Parallel()
		ws, err := NewWebhookServer(WebhookOptions{
			Triggers: mkCfg(),
			Secret:   secret,
			FetchPRState: func(context.Context, string, int) (*LivePRState, error) {
				return nil, errors.New("forge unavailable")
			},
			ReviewPR: func(context.Context, WebhookRequest) (*contract.ReviewResult, error) {
				return &contract.ReviewResult{OK: true}, nil
			},
		})
		if err != nil {
			t.Fatalf("NewWebhookServer: %v", err)
		}
		defer func() { _ = ws.Shutdown(context.Background()) }()

		b := mkLabeled(5, "review-guard")
		rr := postWebhook(t, ws.Handler(), "pull_request", "sl-err", signWebhook(secret, b), b)
		if rr.Code != http.StatusServiceUnavailable || !strings.Contains(rr.Body.String(), `"status":"unavailable"`) {
			t.Fatalf("fetch error = %d %s, want 503 unavailable", rr.Code, rr.Body.String())
		}
	})
}
