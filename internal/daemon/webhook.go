package daemon

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	jsonv2 "encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/mikomiel/review-guard/internal/config"
	"github.com/mikomiel/review-guard/internal/contract"
)

const (
	maxWebhookSecretBytes   = int64(64 << 10)
	defaultWebhookBodyBytes = int64(1 << 20)
	defaultWebhookConcur    = 2
	defaultWebhookDedupCap  = 4096
	defaultShutdownTimeout  = 30 * time.Second
	prStateFetchTimeout     = 5 * time.Second
	maxGitHubEventLen       = 64
	maxGitHubDeliveryLen    = 128
	sigPrefix               = "sha256="
	sigHeaderLen            = len(sigPrefix) + 64
)

var (
	errPRHeadMoved        = errors.New("pull request head moved mid-run")
	errPRConvertedToDraft = errors.New("pull request converted to draft mid-run")
	errPRMergeConflict    = errors.New("pull request has merge conflicts")
	errPRSkipLabel        = errors.New("skip label applied mid-run")
	webhookRepoRe         = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]*/[A-Za-z0-9._-]+$`)
)

// WebhookRequest holds normalized trigger metadata delivered to ReviewPR or RefreshPR.
type WebhookRequest struct {
	Repository  string
	PullRequest int
	BaseSHA     string
	HeadSHA     string
	Event       string
	Action      string
	DeliveryID  string
	Sender      string
	TriggerMode string
}

// LivePRState holds authoritative pull-request lifecycle and ref state fetched
// from the forge to prevent out-of-order webhooks from overriding newer state.
type LivePRState struct {
	State          string
	Draft          bool
	BaseSHA        string
	HeadSHA        string
	Mergeable      *bool
	MergeableState string
}

// HasMergeConflict reports whether the live pull request state has a known merge conflict.
func (l *LivePRState) HasMergeConflict() bool {
	if l == nil {
		return false
	}
	return (l.Mergeable != nil && !*l.Mergeable) || strings.EqualFold(strings.TrimSpace(l.MergeableState), "dirty")
}

// WebhookOptions configures a WebhookServer.
type WebhookOptions struct {
	Triggers        config.TriggersConfig
	Secret          []byte
	ReviewPR        func(ctx context.Context, req WebhookRequest) (*contract.ReviewResult, error)
	RefreshPR       func(ctx context.Context, req WebhookRequest) (*contract.ReviewResult, error)
	RemoveLabel     func(ctx context.Context, repo string, number int, label string) error
	FetchPRState    func(ctx context.Context, repo string, number int) (*LivePRState, error)
	Logger          *slog.Logger
	ShutdownTimeout time.Duration
	QueueSize       int
}

type prKey struct {
	repo   string
	number int
}

type prLifecycleState struct {
	closed bool
	draft  bool
}

type prLockEntry struct {
	sem  chan struct{}
	refs int
}

type activeJob struct {
	id        uint64
	baseSHA   string
	headSHA   string
	mode      string
	cancelled bool
	cancel    context.CancelCauseFunc
}

type webhookJob struct {
	id     uint64
	key    prKey
	req    WebhookRequest
	ctx    context.Context
	cancel context.CancelCauseFunc
}

// WebhookServer validates GitHub webhook deliveries, enforces signatures,
// deduplication, requester allowlists, PR lifecycle cancellations, and bounded
// worker concurrency.
type WebhookServer struct {
	cfg             config.TriggersConfig
	secret          []byte
	reviewPR        func(ctx context.Context, req WebhookRequest) (*contract.ReviewResult, error)
	refreshPR       func(ctx context.Context, req WebhookRequest) (*contract.ReviewResult, error)
	removeLabel     func(ctx context.Context, repo string, number int, label string) error
	fetchPRState    func(ctx context.Context, repo string, number int) (*LivePRState, error)
	logger          *slog.Logger
	maxConcurrent   int
	maxBodyBytes    int64
	dedupMaxEntries int
	shutdownTimeout time.Duration
	queue           chan *webhookJob
	handler         http.Handler

	workerBaseCtx    context.Context
	workerBaseCancel context.CancelFunc
	wg               sync.WaitGroup
	inFlight         atomic.Int64
	httpSrv          atomic.Pointer[http.Server]

	mu           sync.Mutex
	shuttingDown bool
	queueClosed  bool
	nextJobID    uint64
	active       map[prKey][]*activeJob
	prState      map[prKey]prLifecycleState
	prStateQueue []prKey
	prLocks      map[prKey]*prLockEntry
	dedup        map[string]struct{}
	dedupQueue   []string

	shutdownOnce sync.Once
	shutdownErr  error
}

// LoadWebhookSecret loads the webhook HMAC secret from the single configured
// environment variable or 0600 private file.
func LoadWebhookSecret(cfg config.TriggersConfig) ([]byte, error) {
	envSet := cfg.WebhookSecretEnv != ""
	fileSet := cfg.WebhookSecretFile != ""
	if envSet && fileSet {
		return nil, contract.NewRefusal(contract.RefusalConfigInvalid, "triggers allows only one of webhook_secret_env or webhook_secret_file")
	}
	if !envSet && !fileSet {
		return nil, contract.NewRefusal(contract.RefusalAppConfigMissing, "triggers webhook secret source is required")
	}
	if envSet {
		val := strings.Trim(os.Getenv(cfg.WebhookSecretEnv), "\r\n")
		if val == "" {
			return nil, contract.NewRefusal(contract.RefusalAppKeyInvalid, "webhook secret environment variable is empty")
		}
		return []byte(val), nil
	}
	if err := config.ValidatePrivateFile(cfg.WebhookSecretFile); err != nil {
		return nil, err
	}
	root, err := os.OpenRoot(filepath.Dir(cfg.WebhookSecretFile))
	if err != nil {
		return nil, contract.WrapRefusal(contract.RefusalAppConfigUnsafe, "open webhook secret directory", err)
	}
	defer func() { _ = root.Close() }()

	f, err := root.Open(filepath.Base(cfg.WebhookSecretFile))
	if err != nil {
		return nil, contract.WrapRefusal(contract.RefusalAppConfigUnsafe, "open webhook secret file", err)
	}
	defer func() { _ = f.Close() }()

	info, err := f.Stat()
	if err != nil {
		return nil, contract.WrapRefusal(contract.RefusalAppConfigUnsafe, "stat webhook secret file", err)
	}
	if !info.Mode().IsRegular() {
		return nil, contract.NewRefusal(contract.RefusalAppConfigUnsafe, "webhook secret file must be a regular file")
	}
	data, err := io.ReadAll(io.LimitReader(f, maxWebhookSecretBytes+1))
	if err != nil {
		return nil, contract.WrapRefusal(contract.RefusalAppKeyInvalid, "read webhook secret file", err)
	}
	if int64(len(data)) > maxWebhookSecretBytes {
		return nil, contract.NewRefusal(contract.RefusalAppKeyInvalid, "webhook secret file exceeds 64 KiB")
	}
	trimmed := strings.Trim(string(data), "\r\n")
	if trimmed == "" {
		return nil, contract.NewRefusal(contract.RefusalAppKeyInvalid, "webhook secret file is empty")
	}
	return []byte(trimmed), nil
}

// VerifyWebhookSignature validates GitHub's X-Hub-Signature-256 header using
// lowercase 64-hex encoding and constant-time HMAC-SHA256 comparison.
func VerifyWebhookSignature(secret, body []byte, sigHeader string) bool {
	if len(secret) == 0 || !strings.HasPrefix(sigHeader, sigPrefix) || len(sigHeader) != sigHeaderLen {
		return false
	}
	hexSig := sigHeader[len(sigPrefix):]
	for i := range len(hexSig) {
		c := hexSig[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	got, err := hex.DecodeString(hexSig)
	if err != nil || len(got) != sha256.Size {
		return false
	}
	mac := hmac.New(sha256.New, secret)
	mac.Write(body)
	return hmac.Equal(got, mac.Sum(nil))
}

// NewWebhookServer validates opts, clones the webhook secret, and starts the
// bounded worker pool.
func NewWebhookServer(opts WebhookOptions) (*WebhookServer, error) {
	if len(opts.Secret) == 0 {
		return nil, contract.NewRefusal(contract.RefusalAppKeyInvalid, "webhook secret must not be empty")
	}
	if opts.ReviewPR == nil {
		return nil, contract.NewRefusal(contract.RefusalConfigInvalid, "webhook ReviewPR callback must not be nil")
	}
	if len(opts.Triggers.Repositories) == 0 {
		return nil, contract.NewRefusal(contract.RefusalConfigInvalid, "triggers.repositories must not be empty")
	}

	maxConcurrent := defaultWebhookConcur
	if opts.Triggers.MaxConcurrent != nil && *opts.Triggers.MaxConcurrent > 0 {
		maxConcurrent = *opts.Triggers.MaxConcurrent
	}
	maxBody := defaultWebhookBodyBytes
	if opts.Triggers.WebhookMaxBodyBytes != nil && *opts.Triggers.WebhookMaxBodyBytes > 0 {
		maxBody = *opts.Triggers.WebhookMaxBodyBytes
	}
	dedupCap := defaultWebhookDedupCap
	if opts.Triggers.DedupMaxEntries != nil && *opts.Triggers.DedupMaxEntries > 0 {
		dedupCap = *opts.Triggers.DedupMaxEntries
	}
	shutdownTimeout := opts.ShutdownTimeout
	if shutdownTimeout <= 0 {
		shutdownTimeout = defaultShutdownTimeout
	}
	queueSize := opts.QueueSize
	if queueSize <= 0 {
		queueSize = max(16, maxConcurrent*4)
	}
	logger := opts.Logger
	if logger == nil {
		logger = slog.New(slog.NewJSONHandler(io.Discard, nil))
	}

	secretCopy := make([]byte, len(opts.Secret))
	copy(secretCopy, opts.Secret)

	baseCtx, baseCancel := context.WithCancel(context.Background())
	s := &WebhookServer{
		cfg:              opts.Triggers,
		secret:           secretCopy,
		reviewPR:         opts.ReviewPR,
		refreshPR:        opts.RefreshPR,
		removeLabel:      opts.RemoveLabel,
		fetchPRState:     opts.FetchPRState,
		logger:           logger,
		maxConcurrent:    maxConcurrent,
		maxBodyBytes:     maxBody,
		dedupMaxEntries:  dedupCap,
		shutdownTimeout:  shutdownTimeout,
		queue:            make(chan *webhookJob, queueSize),
		workerBaseCtx:    baseCtx,
		workerBaseCancel: baseCancel,
		active:           make(map[prKey][]*activeJob),
		prState:          make(map[prKey]prLifecycleState),
		prLocks:          make(map[prKey]*prLockEntry),
		dedup:            make(map[string]struct{}),
	}

	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", s.handleHealthz)
	mux.HandleFunc("POST /webhook", s.handleWebhook)
	s.handler = mux

	for range s.maxConcurrent {
		s.wg.Add(1)
		go s.worker()
	}
	return s, nil
}

// Handler returns the HTTP handler serving GET /healthz and POST /webhook.
func (s *WebhookServer) Handler() http.Handler {
	return s.handler
}

// NewHTTPServer builds a hardened http.Server bound to addr for this WebhookServer.
func (s *WebhookServer) NewHTTPServer(addr string) *http.Server {
	srv := &http.Server{
		Addr:              addr,
		Handler:           s.handler,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      15 * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    64 << 10,
	}
	s.httpSrv.Store(srv)
	return srv
}

// Serve serves HTTP requests on ln until ctx is cancelled or Serve exits,
// draining active workers gracefully up to ShutdownTimeout.
func (s *WebhookServer) Serve(ctx context.Context, ln net.Listener) error {
	srv := s.NewHTTPServer(ln.Addr().String())
	errCh := make(chan error, 1)
	go func() {
		errCh <- srv.Serve(ln)
	}()

	select {
	case <-ctx.Done():
		shutCtx, cancel := context.WithTimeout(context.Background(), s.shutdownTimeout)
		defer cancel()
		err := s.Shutdown(shutCtx)
		srvErr := <-errCh
		if err != nil {
			return err
		}
		if srvErr != nil && !errors.Is(srvErr, http.ErrServerClosed) {
			return srvErr
		}
		return nil
	case srvErr := <-errCh:
		shutCtx, cancel := context.WithTimeout(context.Background(), s.shutdownTimeout)
		defer cancel()
		_ = s.Shutdown(shutCtx)
		if errors.Is(srvErr, http.ErrServerClosed) {
			return nil
		}
		return srvErr
	}
}

// Shutdown stops accepting new webhook deliveries, closes the queue under lock,
// drains in-flight workers until ctx expires, then cancels remaining workers
// and waits for them to exit. Shutdown is safe to call multiple times.
func (s *WebhookServer) Shutdown(ctx context.Context) error {
	s.shutdownOnce.Do(func() {
		s.mu.Lock()
		s.shuttingDown = true
		s.mu.Unlock()

		var httpErr error
		if srv := s.httpSrv.Load(); srv != nil {
			httpErr = srv.Shutdown(ctx)
		}

		s.mu.Lock()
		if !s.queueClosed {
			close(s.queue)
			s.queueClosed = true
		}
		s.mu.Unlock()

		workersDone := make(chan struct{})
		go func() {
			s.wg.Wait()
			close(workersDone)
		}()

		select {
		case <-workersDone:
			s.workerBaseCancel()
			s.shutdownErr = httpErr
		case <-ctx.Done():
			s.workerBaseCancel()
			s.shutdownErr = ctx.Err()
		}
	})
	return s.shutdownErr
}

func (s *WebhookServer) handleHealthz(w http.ResponseWriter, _ *http.Request) {
	s.mu.Lock()
	draining := s.shuttingDown
	s.mu.Unlock()

	status := "ok"
	code := http.StatusOK
	if draining {
		status = "shutting_down"
		code = http.StatusServiceUnavailable
	}
	writeWebhookJSON(w, code, map[string]any{
		"status":         status,
		"in_flight":      s.inFlight.Load(),
		"max_concurrent": s.maxConcurrent,
	})
}

type webhookPayload struct {
	Action     string `json:"action"`
	Repository struct {
		FullName string `json:"full_name"`
	} `json:"repository"`
	Sender struct {
		Login string `json:"login"`
	} `json:"sender"`
	Label struct {
		Name string `json:"name"`
	} `json:"label"`
	PullRequest struct {
		Number         int    `json:"number"`
		State          string `json:"state"`
		Draft          bool   `json:"draft"`
		Mergeable      *bool  `json:"mergeable"`
		MergeableState string `json:"mergeable_state"`
		Base           struct {
			SHA string `json:"sha"`
		} `json:"base"`
		Head struct {
			SHA string `json:"sha"`
		} `json:"head"`
		Labels []struct {
			Name string `json:"name"`
		} `json:"labels"`
	} `json:"pull_request"`
	Issue struct {
		Number      int    `json:"number"`
		State       string `json:"state"`
		Draft       bool   `json:"draft"`
		PullRequest any    `json:"pull_request"`
		Labels      []struct {
			Name string `json:"name"`
		} `json:"labels"`
	} `json:"issue"`
	Comment struct {
		Body string `json:"body"`
	} `json:"comment"`
}

func (s *WebhookServer) handleWebhook(w http.ResponseWriter, r *http.Request) {
	if s.isShuttingDown() {
		writeWebhookJSON(w, http.StatusServiceUnavailable, map[string]string{"status": "shutting_down"})
		return
	}

	r.Body = http.MaxBytesReader(w, r.Body, s.maxBodyBytes)
	body, err := io.ReadAll(r.Body)
	if err != nil {
		if _, tooLarge := errors.AsType[*http.MaxBytesError](err); tooLarge {
			writeWebhookJSON(w, http.StatusRequestEntityTooLarge, map[string]string{"status": "payload_too_large"})
			return
		}
		writeWebhookJSON(w, http.StatusBadRequest, map[string]string{"status": "bad_request"})
		return
	}

	if !VerifyWebhookSignature(s.secret, body, r.Header.Get("X-Hub-Signature-256")) {
		writeWebhookJSON(w, http.StatusUnauthorized, map[string]string{"status": "unauthorized"})
		return
	}

	event := r.Header.Get("X-GitHub-Event")
	deliveryID := r.Header.Get("X-GitHub-Delivery")
	if !isValidHeaderToken(event, maxGitHubEventLen) || !isValidHeaderToken(deliveryID, maxGitHubDeliveryLen) {
		writeWebhookJSON(w, http.StatusBadRequest, map[string]string{"status": "bad_request"})
		return
	}

	if s.isDuplicate(deliveryID) {
		s.logDelivery(deliveryID, event, "", "", 0, "", "", "duplicate", "", 0, nil, "")
		writeWebhookJSON(w, http.StatusOK, map[string]string{"status": "duplicate"})
		return
	}

	if event == "ping" {
		s.recordDelivery(deliveryID)
		s.logDelivery(deliveryID, event, "", "", 0, "", "", "pong", "", 0, nil, "")
		writeWebhookJSON(w, http.StatusOK, map[string]string{"status": "pong"})
		return
	}

	if event != "pull_request" && event != "issue_comment" {
		s.recordDelivery(deliveryID)
		s.logDelivery(deliveryID, event, "", "", 0, "", "", "ignored", "", 0, nil, "")
		writeWebhookJSON(w, http.StatusOK, map[string]string{"status": "ignored"})
		return
	}

	var p webhookPayload
	if err := jsonv2.Unmarshal(body, &p); err != nil {
		writeWebhookJSON(w, http.StatusBadRequest, map[string]string{"status": "bad_request"})
		return
	}

	repo := p.Repository.FullName
	sender := p.Sender.Login
	prNum := p.PullRequest.Number
	if event == "issue_comment" {
		prNum = p.Issue.Number
	}
	if !isValidWebhookRepo(repo) || prNum <= 0 || strings.TrimSpace(sender) == "" {
		writeWebhookJSON(w, http.StatusBadRequest, map[string]string{"status": "bad_request"})
		return
	}

	if !s.isAllowedRepo(repo) {
		s.recordDelivery(deliveryID)
		s.logDelivery(deliveryID, event, p.Action, repo, prNum, "", "", "ignored", "", 0, nil, "")
		writeWebhookJSON(w, http.StatusOK, map[string]string{"status": "ignored", "reason": "repository not configured"})
		return
	}

	key := prKey{repo: strings.ToLower(repo), number: prNum}
	baseSHA := ""
	headSHA := ""

	if event == "pull_request" {
		switch p.Action {
		case "closed", "converted_to_draft", "labeled", "synchronize", "reopened", "ready_for_review":
			if !isFullCommitSHA(p.PullRequest.Base.SHA) || !isFullCommitSHA(p.PullRequest.Head.SHA) {
				s.recordDelivery(deliveryID)
				s.logDelivery(deliveryID, event, p.Action, repo, prNum, "", "", "bad_request", "", 0, nil, "")
				writeWebhookJSON(w, http.StatusBadRequest, map[string]string{"status": "bad_request", "reason": "invalid pull request commit sha"})
				return
			}
			baseSHA = strings.ToLower(p.PullRequest.Base.SHA)
			headSHA = strings.ToLower(p.PullRequest.Head.SHA)
		}
	}

	entry, err := s.lockPR(r.Context(), key)
	if err != nil {
		s.logDelivery(deliveryID, event, p.Action, repo, prNum, headSHA, "", "unavailable", "", 0, nil, "")
		writeWebhookJSON(w, http.StatusServiceUnavailable, map[string]string{"status": "unavailable"})
		return
	}
	defer s.unlockPR(key, entry)

	if s.isShuttingDown() {
		writeWebhookJSON(w, http.StatusServiceUnavailable, map[string]string{"status": "shutting_down"})
		return
	}
	if s.isDuplicate(deliveryID) {
		s.logDelivery(deliveryID, event, p.Action, repo, prNum, headSHA, "", "duplicate", "", 0, nil, "")
		writeWebhookJSON(w, http.StatusOK, map[string]string{"status": "duplicate"})
		return
	}

	if s.shouldFetchPRState(event, &p) {
		fetchCtx, cancel := context.WithTimeout(r.Context(), prStateFetchTimeout)
		live, err := s.fetchPRState(fetchCtx, repo, prNum)
		cancel()
		if err != nil || live == nil {
			s.logDelivery(deliveryID, event, p.Action, repo, prNum, headSHA, "", "unavailable", "", 0, nil, "")
			writeWebhookJSON(w, http.StatusServiceUnavailable, map[string]string{"status": "unavailable"})
			return
		}
		liveBase := strings.ToLower(live.BaseSHA)
		liveHead := strings.ToLower(live.HeadSHA)
		liveOpen := strings.EqualFold(live.State, "open")

		if event == "pull_request" {
			switch p.Action {
			case "closed":
				if liveOpen {
					s.recordDelivery(deliveryID)
					s.logDelivery(deliveryID, event, p.Action, repo, prNum, headSHA, "", "ignored", "", 0, nil, "")
					writeWebhookJSON(w, http.StatusOK, map[string]string{"status": "ignored", "reason": "stale closed delivery"})
					return
				}
				cancelled := s.applyClose(key, errPRClosedOrMerged)
				s.recordDelivery(deliveryID)
				status := "ignored"
				if cancelled > 0 {
					status = "cancelled"
				}
				s.logDelivery(deliveryID, event, p.Action, repo, prNum, headSHA, "", status, "", 0, nil, "")
				writeWebhookJSON(w, http.StatusOK, map[string]string{"status": status})
				return
			case "converted_to_draft":
				if !liveOpen {
					cancelled := s.applyClose(key, errPRClosedOrMerged)
					s.recordDelivery(deliveryID)
					status := "ignored"
					if cancelled > 0 {
						status = "cancelled"
					}
					s.logDelivery(deliveryID, event, p.Action, repo, prNum, headSHA, "", status, "", 0, nil, "")
					writeWebhookJSON(w, http.StatusOK, map[string]string{"status": status})
					return
				}
				if !live.Draft {
					s.recordDelivery(deliveryID)
					s.logDelivery(deliveryID, event, p.Action, repo, prNum, headSHA, "", "ignored", "", 0, nil, "")
					writeWebhookJSON(w, http.StatusOK, map[string]string{"status": "ignored", "reason": "stale draft delivery"})
					return
				}
				cancelled := s.applyConvertedToDraft(key, errPRConvertedToDraft)
				s.recordDelivery(deliveryID)
				status := "ignored"
				if cancelled > 0 {
					status = "cancelled"
				}
				s.logDelivery(deliveryID, event, p.Action, repo, prNum, headSHA, "", status, "", 0, nil, "")
				writeWebhookJSON(w, http.StatusOK, map[string]string{"status": status})
				return
			case "labeled", "synchronize", "reopened", "ready_for_review":
				if !liveOpen {
					s.applyClose(key, errPRClosedOrMerged)
					s.recordDelivery(deliveryID)
					s.logDelivery(deliveryID, event, p.Action, repo, prNum, headSHA, "", "ignored", "", 0, nil, "")
					writeWebhookJSON(w, http.StatusOK, map[string]string{"status": "ignored", "reason": "pull request is not open"})
					return
				}
				if live.Draft && !s.cfg.AllowDrafts {
					s.applyConvertedToDraft(key, errPRConvertedToDraft)
					s.recordDelivery(deliveryID)
					s.logDelivery(deliveryID, event, p.Action, repo, prNum, headSHA, "", "ignored", "", 0, nil, "")
					writeWebhookJSON(w, http.StatusOK, map[string]string{"status": "ignored", "reason": "draft pull request skipped"})
					return
				}
				if live.HasMergeConflict() {
					s.cancelAllForPR(key, errPRMergeConflict)
					s.recordDelivery(deliveryID)
					s.logDelivery(deliveryID, event, p.Action, repo, prNum, headSHA, "", "ignored", "", 0, nil, "")
					writeWebhookJSON(w, http.StatusOK, map[string]string{"status": "ignored", "reason": "pull request has merge conflicts"})
					return
				}
				if isFullCommitSHA(liveBase) && isFullCommitSHA(liveHead) && (liveBase != baseSHA || liveHead != headSHA) {
					s.setPRLifecycleAndCancelStale(key, true, false, live.Draft, liveBase, liveHead, errPRHeadMoved)
					s.recordDelivery(deliveryID)
					s.logDelivery(deliveryID, event, p.Action, repo, prNum, headSHA, "", "ignored", "", 0, nil, "")
					writeWebhookJSON(w, http.StatusOK, map[string]string{"status": "ignored", "reason": "stale pull request sha"})
					return
				}
				s.setPRLifecycleAndCancelStale(key, true, false, live.Draft, baseSHA, headSHA, errPRHeadMoved)
				if p.Action == "labeled" && s.isSkipLabel(p.Label.Name) {
					s.respondSkipLabelApplied(w, key, deliveryID, event, p.Action, repo, prNum, headSHA)
					return
				}
			}
		} else if event == "issue_comment" {
			if !liveOpen {
				s.applyClose(key, errPRClosedOrMerged)
				s.recordDelivery(deliveryID)
				s.logDelivery(deliveryID, event, p.Action, repo, prNum, "", "", "ignored", "", 0, nil, "")
				writeWebhookJSON(w, http.StatusOK, map[string]string{"status": "ignored", "reason": "pull request is not open"})
				return
			}
			if live.Draft && !s.cfg.AllowDrafts {
				s.applyConvertedToDraft(key, errPRConvertedToDraft)
				s.recordDelivery(deliveryID)
				s.logDelivery(deliveryID, event, p.Action, repo, prNum, "", "", "ignored", "", 0, nil, "")
				writeWebhookJSON(w, http.StatusOK, map[string]string{"status": "ignored", "reason": "draft pull request skipped"})
				return
			}
			if live.HasMergeConflict() {
				s.cancelAllForPR(key, errPRMergeConflict)
				s.recordDelivery(deliveryID)
				s.logDelivery(deliveryID, event, p.Action, repo, prNum, "", "", "ignored", "", 0, nil, "")
				writeWebhookJSON(w, http.StatusOK, map[string]string{"status": "ignored", "reason": "pull request has merge conflicts"})
				return
			}
			if isFullCommitSHA(liveBase) && isFullCommitSHA(liveHead) {
				baseSHA = liveBase
				headSHA = liveHead
			}
			s.setPRLifecycleAndCancelStale(key, true, false, live.Draft, baseSHA, headSHA, errPRHeadMoved)
		}
	} else if event == "pull_request" {
		switch p.Action {
		case "closed":
			cancelled := s.applyClose(key, errPRClosedOrMerged)
			s.recordDelivery(deliveryID)
			status := "ignored"
			if cancelled > 0 {
				status = "cancelled"
			}
			s.logDelivery(deliveryID, event, p.Action, repo, prNum, headSHA, "", status, "", 0, nil, "")
			writeWebhookJSON(w, http.StatusOK, map[string]string{"status": status})
			return
		case "converted_to_draft":
			cancelled := s.applyConvertedToDraft(key, errPRConvertedToDraft)
			s.recordDelivery(deliveryID)
			status := "ignored"
			if cancelled > 0 {
				status = "cancelled"
			}
			s.logDelivery(deliveryID, event, p.Action, repo, prNum, headSHA, "", status, "", 0, nil, "")
			writeWebhookJSON(w, http.StatusOK, map[string]string{"status": status})
			return
		case "labeled", "synchronize", "reopened", "ready_for_review":
			if p.Action == "labeled" && s.isSkipLabel(p.Label.Name) {
				s.respondSkipLabelApplied(w, key, deliveryID, event, p.Action, repo, prNum, headSHA)
				return
			}
			conflict := (&LivePRState{Mergeable: p.PullRequest.Mergeable, MergeableState: p.PullRequest.MergeableState}).HasMergeConflict()
			if conflict {
				s.cancelAllForPR(key, errPRMergeConflict)
			}
			switch p.Action {
			case "reopened":
				s.setPRLifecycleAndCancelStale(key, true, false, p.PullRequest.Draft, baseSHA, headSHA, errPRHeadMoved)
			case "ready_for_review":
				s.setPRLifecycleAndCancelStale(key, false, false, false, baseSHA, headSHA, errPRHeadMoved)
			default:
				if !conflict {
					s.cancelStaleRefForPR(key, baseSHA, headSHA, errPRHeadMoved)
				}
			}
			if conflict {
				s.recordDelivery(deliveryID)
				s.logDelivery(deliveryID, event, p.Action, repo, prNum, headSHA, "", "ignored", "", 0, nil, "")
				writeWebhookJSON(w, http.StatusOK, map[string]string{"status": "ignored", "reason": "pull request has merge conflicts"})
				return
			}
		}
	}

	mode, code, status, reason := s.classifyTrigger(event, &p)
	if mode == "" {
		s.recordDelivery(deliveryID)
		s.logDelivery(deliveryID, event, p.Action, repo, prNum, headSHA, "", status, "", 0, nil, "")
		resp := map[string]string{"status": status}
		if reason != "" {
			resp["reason"] = reason
		}
		writeWebhookJSON(w, code, resp)
		return
	}

	req := WebhookRequest{
		Repository:  repo,
		PullRequest: prNum,
		BaseSHA:     baseSHA,
		HeadSHA:     headSHA,
		Event:       event,
		Action:      p.Action,
		DeliveryID:  deliveryID,
		Sender:      sender,
		TriggerMode: mode,
	}

	outcome := s.enqueue(key, deliveryID, mode, req)
	switch outcome {
	case enqueueAccepted:
		s.logDelivery(deliveryID, event, p.Action, repo, prNum, req.HeadSHA, mode, "accepted", "", 0, nil, "")
		writeWebhookJSON(w, http.StatusAccepted, map[string]string{"status": "accepted", "mode": mode})
	case enqueueDuplicate:
		s.logDelivery(deliveryID, event, p.Action, repo, prNum, req.HeadSHA, mode, "duplicate", "", 0, nil, "")
		writeWebhookJSON(w, http.StatusOK, map[string]string{"status": "duplicate"})
	case enqueueAlreadyInFlight:
		s.logDelivery(deliveryID, event, p.Action, repo, prNum, req.HeadSHA, mode, "already_in_flight", "", 0, nil, "")
		writeWebhookJSON(w, http.StatusOK, map[string]string{"status": "already_in_flight"})
	case enqueueClosed:
		s.logDelivery(deliveryID, event, p.Action, repo, prNum, req.HeadSHA, mode, "ignored", "", 0, nil, "")
		writeWebhookJSON(w, http.StatusOK, map[string]string{"status": "ignored", "reason": "pull request is closed"})
	case enqueueDraft:
		s.logDelivery(deliveryID, event, p.Action, repo, prNum, req.HeadSHA, mode, "ignored", "", 0, nil, "")
		writeWebhookJSON(w, http.StatusOK, map[string]string{"status": "ignored", "reason": "draft pull request skipped"})
	case enqueueShuttingDown:
		writeWebhookJSON(w, http.StatusServiceUnavailable, map[string]string{"status": "shutting_down"})
	case enqueueBusy:
		s.logDelivery(deliveryID, event, p.Action, repo, prNum, req.HeadSHA, mode, "busy", "", 0, nil, "")
		writeWebhookJSON(w, http.StatusServiceUnavailable, map[string]string{"status": "busy"})
	}
}

func (s *WebhookServer) classifyTrigger(event string, p *webhookPayload) (mode string, httpCode int, status, reason string) {
	switch event {
	case "pull_request":
		if p.Action == "labeled" || p.Action == "synchronize" || p.Action == "reopened" || p.Action == "ready_for_review" {
			if s.hasSkipLabel(p.PullRequest.Labels) != "" {
				return "", http.StatusOK, "ignored", "skip label present"
			}
		}
		switch p.Action {
		case "labeled":
			if s.cfg.Label == "" || p.Label.Name != s.cfg.Label {
				return "", http.StatusOK, "ignored", ""
			}
			if !strings.EqualFold(p.PullRequest.State, "open") {
				return "", http.StatusOK, "ignored", "pull request is not open"
			}
			if p.PullRequest.Draft && !s.cfg.AllowDrafts {
				return "", http.StatusOK, "ignored", "draft pull request skipped"
			}
			if !s.isAuthorizedRequester(p.Sender.Login) {
				return "", http.StatusForbidden, "refused", "unauthorized requester"
			}
			return "review", 0, "", ""
		case "synchronize", "reopened", "ready_for_review":
			if !strings.EqualFold(p.PullRequest.State, "open") {
				return "", http.StatusOK, "ignored", "pull request is not open"
			}
			if p.PullRequest.Draft && !s.cfg.AllowDrafts {
				return "", http.StatusOK, "ignored", "draft pull request skipped"
			}
			if s.hasTargetLabel(p.PullRequest.Labels) {
				if s.isAuthorizedRequester(p.Sender.Login) {
					return "review", 0, "", ""
				}
				if s.cfg.AutoRefreshApproved && s.refreshPR != nil {
					return "refresh", 0, "", ""
				}
				return "", http.StatusForbidden, "refused", "unauthorized requester"
			}
			if s.cfg.AutoRefreshApproved && s.refreshPR != nil {
				return "refresh", 0, "", ""
			}
			return "", http.StatusOK, "ignored", ""
		default:
			return "", http.StatusOK, "ignored", ""
		}
	case "issue_comment":
		if p.Action != "created" || p.Issue.PullRequest == nil {
			return "", http.StatusOK, "ignored", ""
		}
		if s.hasSkipLabel(p.Issue.Labels) != "" {
			return "", http.StatusOK, "ignored", "skip label present"
		}
		if !strings.EqualFold(p.Issue.State, "open") {
			return "", http.StatusOK, "ignored", "pull request is not open"
		}
		if !matchesCommandPrefix(p.Comment.Body, s.cfg.CommandPrefix) {
			return "", http.StatusOK, "ignored", ""
		}
		if p.Issue.Draft && !s.cfg.AllowDrafts {
			return "", http.StatusOK, "ignored", "draft pull request skipped"
		}
		if !s.isAuthorizedRequester(p.Sender.Login) {
			return "", http.StatusForbidden, "refused", "unauthorized requester"
		}
		return "review", 0, "", ""
	default:
		return "", http.StatusOK, "ignored", ""
	}
}

type enqueueResult int

const (
	enqueueAccepted enqueueResult = iota
	enqueueDuplicate
	enqueueAlreadyInFlight
	enqueueClosed
	enqueueDraft
	enqueueShuttingDown
	enqueueBusy
)

func (s *WebhookServer) enqueue(key prKey, deliveryID, mode string, req WebhookRequest) enqueueResult {
	s.mu.Lock()
	if s.shuttingDown || s.queueClosed {
		s.mu.Unlock()
		return enqueueShuttingDown
	}
	if _, dup := s.dedup[deliveryID]; dup {
		s.mu.Unlock()
		return enqueueDuplicate
	}
	if st, ok := s.prState[key]; ok {
		if st.closed {
			s.recordDeliveryLocked(deliveryID)
			s.mu.Unlock()
			return enqueueClosed
		}
		if st.draft && !s.cfg.AllowDrafts {
			s.recordDeliveryLocked(deliveryID)
			s.mu.Unlock()
			return enqueueDraft
		}
	}
	for _, aj := range s.active[key] {
		if !aj.cancelled && aj.mode == mode && req.BaseSHA != "" && req.HeadSHA != "" && aj.baseSHA == req.BaseSHA && aj.headSHA == req.HeadSHA {
			s.recordDeliveryLocked(deliveryID)
			s.mu.Unlock()
			return enqueueAlreadyInFlight
		}
	}

	s.nextJobID++
	jobID := s.nextJobID
	jobCtx, cancel := context.WithCancelCause(s.workerBaseCtx)
	job := &webhookJob{
		id:     jobID,
		key:    key,
		req:    req,
		ctx:    jobCtx,
		cancel: cancel,
	}

	select {
	case s.queue <- job:
		s.active[key] = append(s.active[key], &activeJob{
			id:      jobID,
			baseSHA: req.BaseSHA,
			headSHA: req.HeadSHA,
			mode:    mode,
			cancel:  cancel,
		})
		s.recordDeliveryLocked(deliveryID)
		s.mu.Unlock()
		return enqueueAccepted
	default:
		s.mu.Unlock()
		cancel(nil)
		return enqueueBusy
	}
}

func (s *WebhookServer) worker() {
	defer s.wg.Done()
	for job := range s.queue {
		s.runJob(job)
	}
}

func (s *WebhookServer) runJob(job *webhookJob) {
	defer func() {
		s.removeActive(job.key, job.id)
		job.cancel(nil)
	}()

	if job.ctx.Err() != nil {
		s.logDelivery(job.req.DeliveryID, job.req.Event, job.req.Action, job.req.Repository, job.req.PullRequest, job.req.HeadSHA, job.req.TriggerMode, "cancelled", "", 0, nil, "")
		return
	}

	s.inFlight.Add(1)
	defer s.inFlight.Add(-1)

	start := time.Now()
	var (
		res *contract.ReviewResult
		err error
	)
	if job.req.TriggerMode == "refresh" && s.refreshPR != nil {
		res, err = s.refreshPR(job.ctx, job.req)
	} else {
		res, err = s.reviewPR(job.ctx, job.req)
	}
	durMS := time.Since(start).Milliseconds()

	if err != nil {
		status := "refused"
		var refCode contract.RefusalCode
		if cause := context.Cause(job.ctx); errors.Is(cause, errPRClosedOrMerged) || errors.Is(cause, errPRHeadMoved) || errors.Is(cause, errPRConvertedToDraft) || errors.Is(cause, errPRMergeConflict) || errors.Is(cause, errPRSkipLabel) {
			status = "cancelled"
		} else if ref, ok := errors.AsType[*contract.RefusalError](err); ok {
			refCode = ref.Code
		}
		s.logDelivery(job.req.DeliveryID, job.req.Event, job.req.Action, job.req.Repository, job.req.PullRequest, job.req.HeadSHA, job.req.TriggerMode, status, refCode, durMS, nil, "")
		return
	}

	var (
		labelRemoved   *bool
		labelRemoveErr string
	)
	if job.req.TriggerMode == "review" && s.cfg.RemoveLabelOnPost && s.cfg.Label != "" && res != nil && res.OK && res.Posted != nil && s.removeLabel != nil && job.ctx.Err() == nil {
		rmErr := s.removeLabel(job.ctx, job.req.Repository, job.req.PullRequest, s.cfg.Label)
		removed := rmErr == nil
		labelRemoved = &removed
		if rmErr != nil {
			labelRemoveErr = sanitizeLogError(rmErr.Error())
		}
	}
	s.logDelivery(job.req.DeliveryID, job.req.Event, job.req.Action, job.req.Repository, job.req.PullRequest, job.req.HeadSHA, job.req.TriggerMode, "completed", "", durMS, labelRemoved, labelRemoveErr)
}

func (s *WebhookServer) removeActive(key prKey, id uint64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	jobs := s.active[key]
	for i, aj := range jobs {
		if aj.id == id {
			jobs = append(jobs[:i], jobs[i+1:]...)
			break
		}
	}
	if len(jobs) == 0 {
		delete(s.active, key)
	} else {
		s.active[key] = jobs
	}
}

func (s *WebhookServer) cancelAllForPR(key prKey, cause error) int {
	s.mu.Lock()
	cancels := s.collectAllCancelsLocked(key)
	s.mu.Unlock()
	for _, cancel := range cancels {
		cancel(cause)
	}
	return len(cancels)
}

func (s *WebhookServer) applyClose(key prKey, cause error) int {
	s.mu.Lock()
	st := s.prState[key]
	st.closed = true
	s.setPRStateLocked(key, st)
	cancels := s.collectAllCancelsLocked(key)
	s.mu.Unlock()
	for _, cancel := range cancels {
		cancel(cause)
	}
	return len(cancels)
}

func (s *WebhookServer) applyConvertedToDraft(key prKey, cause error) int {
	s.mu.Lock()
	st := s.prState[key]
	st.draft = true
	s.setPRStateLocked(key, st)
	var cancels []context.CancelCauseFunc
	if !s.cfg.AllowDrafts {
		cancels = s.collectAllCancelsLocked(key)
	}
	s.mu.Unlock()
	for _, cancel := range cancels {
		cancel(cause)
	}
	return len(cancels)
}

func (s *WebhookServer) setPRLifecycleAndCancelStale(key prKey, updateClosed, closed, draft bool, baseSHA, headSHA string, cause error) int {
	s.mu.Lock()
	st := s.prState[key]
	if updateClosed {
		st.closed = closed
	}
	st.draft = draft
	s.setPRStateLocked(key, st)
	cancels := s.collectStaleRefCancelsLocked(key, baseSHA, headSHA)
	s.mu.Unlock()
	for _, cancel := range cancels {
		cancel(cause)
	}
	return len(cancels)
}

func (s *WebhookServer) setPRStateLocked(key prKey, st prLifecycleState) {
	if _, exists := s.prState[key]; exists {
		s.prState[key] = st
		return
	}
	s.prState[key] = st
	s.prStateQueue = append(s.prStateQueue, key)
	for len(s.prStateQueue) > s.dedupMaxEntries {
		oldest := s.prStateQueue[0]
		copy(s.prStateQueue, s.prStateQueue[1:])
		s.prStateQueue[len(s.prStateQueue)-1] = prKey{}
		s.prStateQueue = s.prStateQueue[:len(s.prStateQueue)-1]
		delete(s.prState, oldest)
	}
}

func (s *WebhookServer) collectAllCancelsLocked(key prKey) []context.CancelCauseFunc {
	cancels := make([]context.CancelCauseFunc, 0, len(s.active[key]))
	for _, aj := range s.active[key] {
		if aj.cancelled {
			continue
		}
		aj.cancelled = true
		cancels = append(cancels, aj.cancel)
	}
	return cancels
}

func (s *WebhookServer) collectStaleRefCancelsLocked(key prKey, baseSHA, headSHA string) []context.CancelCauseFunc {
	var cancels []context.CancelCauseFunc
	for _, aj := range s.active[key] {
		if aj.cancelled {
			continue
		}
		baseMoved := aj.baseSHA != "" && baseSHA != "" && aj.baseSHA != baseSHA
		headMoved := aj.headSHA != "" && headSHA != "" && aj.headSHA != headSHA
		if baseMoved || headMoved {
			aj.cancelled = true
			cancels = append(cancels, aj.cancel)
		}
	}
	return cancels
}

func (s *WebhookServer) cancelStaleRefForPR(key prKey, baseSHA, headSHA string, cause error) int {
	s.mu.Lock()
	cancels := s.collectStaleRefCancelsLocked(key, baseSHA, headSHA)
	s.mu.Unlock()
	for _, cancel := range cancels {
		cancel(cause)
	}
	return len(cancels)
}

func (s *WebhookServer) lockPR(ctx context.Context, key prKey) (*prLockEntry, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	s.mu.Lock()
	entry := s.prLocks[key]
	if entry == nil {
		entry = &prLockEntry{sem: make(chan struct{}, 1)}
		s.prLocks[key] = entry
	}
	entry.refs++
	s.mu.Unlock()

	select {
	case entry.sem <- struct{}{}:
		return entry, nil
	case <-ctx.Done():
		s.releasePRRef(key, entry)
		return nil, ctx.Err()
	}
}

func (s *WebhookServer) unlockPR(key prKey, entry *prLockEntry) {
	<-entry.sem
	s.releasePRRef(key, entry)
}

func (s *WebhookServer) releasePRRef(key prKey, entry *prLockEntry) {
	s.mu.Lock()
	entry.refs--
	if entry.refs == 0 && s.prLocks[key] == entry {
		delete(s.prLocks, key)
	}
	s.mu.Unlock()
}

func (s *WebhookServer) isShuttingDown() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.shuttingDown
}

func (s *WebhookServer) isDuplicate(deliveryID string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, exists := s.dedup[deliveryID]
	return exists
}

func (s *WebhookServer) recordDelivery(deliveryID string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.recordDeliveryLocked(deliveryID)
}

func (s *WebhookServer) recordDeliveryLocked(deliveryID string) {
	if _, exists := s.dedup[deliveryID]; exists {
		return
	}
	s.dedup[deliveryID] = struct{}{}
	s.dedupQueue = append(s.dedupQueue, deliveryID)
	for len(s.dedupQueue) > s.dedupMaxEntries {
		oldest := s.dedupQueue[0]
		copy(s.dedupQueue, s.dedupQueue[1:])
		s.dedupQueue[len(s.dedupQueue)-1] = ""
		s.dedupQueue = s.dedupQueue[:len(s.dedupQueue)-1]
		delete(s.dedup, oldest)
	}
}

func (s *WebhookServer) shouldFetchPRState(event string, p *webhookPayload) bool {
	if s.fetchPRState == nil {
		return false
	}
	switch event {
	case "pull_request":
		switch p.Action {
		case "closed", "converted_to_draft", "labeled", "synchronize", "reopened", "ready_for_review":
			return true
		}
	case "issue_comment":
		return p.Action == "created" && p.Issue.PullRequest != nil &&
			matchesCommandPrefix(p.Comment.Body, s.cfg.CommandPrefix) &&
			s.isAuthorizedRequester(p.Sender.Login)
	}
	return false
}

func (s *WebhookServer) isAllowedRepo(repo string) bool {
	if len(s.cfg.Repositories) == 0 {
		return false
	}
	for _, allowed := range s.cfg.Repositories {
		if strings.EqualFold(allowed, repo) {
			return true
		}
	}
	return false
}

func (s *WebhookServer) respondSkipLabelApplied(w http.ResponseWriter, key prKey, deliveryID, event, action, repo string, prNum int, headSHA string) {
	cancelled := s.cancelAllForPR(key, errPRSkipLabel)
	s.recordDelivery(deliveryID)
	status := "ignored"
	if cancelled > 0 {
		status = "cancelled"
	}
	s.logDelivery(deliveryID, event, action, repo, prNum, headSHA, "", status, "", 0, nil, "")
	writeWebhookJSON(w, http.StatusOK, map[string]string{"status": status, "reason": "skip label applied"})
}

func (s *WebhookServer) isSkipLabel(name string) bool {
	return name != "" && slices.Contains(s.cfg.SkipLabels, name)
}

func (s *WebhookServer) hasSkipLabel(labels []struct {
	Name string `json:"name"`
}) string {
	for _, lbl := range labels {
		if s.isSkipLabel(lbl.Name) {
			return lbl.Name
		}
	}
	return ""
}

func (s *WebhookServer) hasTargetLabel(labels []struct {
	Name string `json:"name"`
}) bool {
	if s.cfg.Label == "" {
		return false
	}
	for _, lbl := range labels {
		if lbl.Name == s.cfg.Label {
			return true
		}
	}
	return false
}

func (s *WebhookServer) isAuthorizedRequester(actor string) bool {
	if strings.TrimSpace(actor) == "" || len(s.cfg.AllowedRequesters) == 0 {
		return false
	}
	for _, allowed := range s.cfg.AllowedRequesters {
		if strings.EqualFold(allowed, actor) {
			return true
		}
	}
	return false
}

func (s *WebhookServer) logDelivery(
	deliveryID, event, action, repo string,
	prNum int,
	headSHA, mode, status string,
	refCode contract.RefusalCode,
	durMS int64,
	labelRemoved *bool,
	labelRemoveErr string,
) {
	attrs := []any{
		"delivery_id", deliveryID,
		"event", event,
		"status", status,
	}
	if action != "" {
		attrs = append(attrs, "action", action)
	}
	if repo != "" {
		attrs = append(attrs, "repository", repo)
	}
	if prNum > 0 {
		attrs = append(attrs, "pull_request", prNum)
	}
	if headSHA != "" {
		attrs = append(attrs, "head_sha", headSHA)
	}
	if mode != "" {
		attrs = append(attrs, "mode", mode)
	}
	if refCode != "" {
		attrs = append(attrs, "refusal_code", string(refCode))
	}
	if durMS > 0 {
		attrs = append(attrs, "duration_ms", durMS)
	}
	if labelRemoved != nil {
		attrs = append(attrs, "label_removed", *labelRemoved)
	}
	if labelRemoveErr != "" {
		attrs = append(attrs, "label_remove_error", labelRemoveErr)
	}
	s.logger.Info("webhook_delivery", attrs...)
}

func isFullCommitSHA(s string) bool {
	if len(s) != 40 {
		return false
	}
	for i := range len(s) {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')) {
			return false
		}
	}
	return true
}

func sanitizeLogError(msg string) string {
	const maxLen = 200
	var b strings.Builder
	b.Grow(min(len(msg), maxLen))
	for i := range len(msg) {
		if b.Len() >= maxLen {
			break
		}
		c := msg[i]
		if c < 0x20 || c == 0x7f {
			b.WriteByte(' ')
		} else {
			b.WriteByte(c)
		}
	}
	return strings.TrimSpace(b.String())
}

func matchesCommandPrefix(body, prefix string) bool {
	if prefix == "" {
		return false
	}
	for line := range strings.SplitSeq(body, "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" {
			continue
		}
		return trimmed == prefix || strings.HasPrefix(trimmed, prefix+" ") || strings.HasPrefix(trimmed, prefix+"\t")
	}
	return false
}

func isValidHeaderToken(s string, maxLen int) bool {
	if len(s) == 0 || len(s) > maxLen {
		return false
	}
	for i := range len(s) {
		c := s[i]
		if c < 0x21 || c > 0x7e {
			return false
		}
	}
	return true
}

func isValidWebhookRepo(repo string) bool {
	owner, name, ok := strings.Cut(repo, "/")
	if !ok || owner == "" || name == "" || strings.Contains(name, "/") {
		return false
	}
	return owner != "." && owner != ".." && name != "." && name != ".." && webhookRepoRe.MatchString(repo)
}

func writeWebhookJSON(w http.ResponseWriter, status int, v any) {
	data, err := contract.MarshalDeterministicJSON(v)
	if err != nil {
		w.WriteHeader(http.StatusInternalServerError)
		return
	}
	data = append(data, '\n')
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_, _ = fmt.Fprint(w, string(data))
}
