// Package forgejo implements the Forge interface for Forgejo REST APIs and
// optional read-only local bare-repository snapshot materialization with
// private-path exclusion and gitproof clean-refresh checks.
package forgejo

import (
	"bytes"
	"context"
	"encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/mikomiel/review-guard/internal/config"
	"github.com/mikomiel/review-guard/internal/contract"
	"github.com/mikomiel/review-guard/internal/forge"
)

const (
	defaultHTTPTimeout       = 30 * time.Second
	defaultMaxAPIBodyBytes   = 8 << 20
	defaultMaxErrorBodyBytes = 64 << 10
	defaultMaxDiffBytes      = 2 << 20
	defaultMaxTokenFileBytes = 16 << 10
	defaultPageSize          = 50
	defaultMaxPages          = 10
	defaultMaxSnapshotFiles  = 20_000
	defaultMaxSnapshotBytes  = int64(128 << 20)
	defaultGitTimeout        = 60 * time.Second
	userAgentHeader          = "review-guard/1"
)

var (
	repoSegmentRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,99}$`)
	identityRe    = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,99}(\[bot\])?$`)
	commitSHARe   = regexp.MustCompile(`^[0-9a-fA-F]{40}([0-9a-fA-F]{24})?$`)
)

// Option configures a Forgejo Client.
type Option func(*Client)

// WithHTTPClient supplies a custom HTTP client. Redirect auto-following is
// always overridden with http.ErrUseLastResponse.
func WithHTTPClient(hc *http.Client) Option {
	return func(c *Client) {
		if hc == nil {
			return
		}
		cloned := *hc
		if cloned.Timeout <= 0 {
			cloned.Timeout = defaultHTTPTimeout
		}
		cloned.CheckRedirect = refuseRedirect
		c.httpClient = &cloned
	}
}

// WithMaxPages overrides the maximum number of paginated history pages fetched
// before failing closed with HISTORY_UNREADABLE.
func WithMaxPages(n int) Option {
	return func(c *Client) {
		if n > 0 {
			c.maxPages = n
		}
	}
}

// WithPageSize overrides the requested Forgejo page size (default 50).
func WithPageSize(n int) Option {
	return func(c *Client) {
		if n > 0 {
			c.pageSize = n
		}
	}
}

// WithMaxAPIBodyBytes overrides the bounded JSON response size limit.
func WithMaxAPIBodyBytes(n int64) Option {
	return func(c *Client) {
		if n > 0 {
			c.maxAPIBodyBytes = n
		}
	}
}

// WithMaxDiffBytes overrides the default 2 MiB compare diff limit.
func WithMaxDiffBytes(n int64) Option {
	return func(c *Client) {
		if n > 0 {
			c.maxDiffBytes = n
		}
	}
}

// WithMaxTarballBytes overrides the default 64 MiB tarball size limit.
func WithMaxTarballBytes(n int64) Option {
	return func(c *Client) {
		if n > 0 {
			c.maxTarballBytes = n
		}
	}
}

// WithGitTimeout overrides the default 60s timeout for local Git operations.
func WithGitTimeout(d time.Duration) Option {
	return func(c *Client) {
		if d > 0 {
			c.gitTimeout = d
		}
	}
}

// Client implements forge.Forge against a Forgejo instance and optional local
// bare repository mirror root.
type Client struct {
	baseURL           *url.URL
	identity          string
	token             string
	localBareRepoRoot string
	privatePathGlobs  []string

	httpClient      *http.Client
	maxPages        int
	pageSize        int
	maxAPIBodyBytes int64
	maxDiffBytes    int64
	maxTarballBytes int64
	gitTimeout      time.Duration
	redactor        *redactor
}

var _ forge.Forge = (*Client)(nil)

// New constructs a validated Forgejo Client from configuration.
func New(cfg config.ForgejoConfig, opts ...Option) (*Client, error) {
	if cfg.Enabled != nil && !*cfg.Enabled {
		return nil, contract.NewRefusal(contract.RefusalAppConfigMissing, "forge.forgejo is disabled")
	}
	baseURL, err := parseValidatedBaseURL(cfg.BaseURL)
	if err != nil {
		return nil, err
	}
	if !identityRe.MatchString(cfg.Identity) {
		return nil, contract.NewRefusal(contract.RefusalAppIdentityInvalid, "forge.forgejo.identity is invalid")
	}
	if cfg.LocalBareRepoRoot != "" && !isCleanAbsPath(cfg.LocalBareRepoRoot) {
		return nil, contract.NewRefusal(contract.RefusalConfigInvalid, "forge.forgejo.local_bare_repo_root must be a clean absolute path without '..'")
	}
	if err := validatePrivateGlobs(cfg.PrivatePathGlobs); err != nil {
		return nil, err
	}

	token, err := loadToken(cfg)
	if err != nil {
		return nil, err
	}

	red := newRedactor()
	red.add(token)

	c := &Client{
		baseURL:           baseURL,
		identity:          cfg.Identity,
		token:             token,
		localBareRepoRoot: cfg.LocalBareRepoRoot,
		privatePathGlobs:  append([]string(nil), cfg.PrivatePathGlobs...),
		httpClient: &http.Client{
			Timeout:       defaultHTTPTimeout,
			CheckRedirect: refuseRedirect,
		},
		maxPages:        defaultMaxPages,
		pageSize:        defaultPageSize,
		maxAPIBodyBytes: defaultMaxAPIBodyBytes,
		maxDiffBytes:    defaultMaxDiffBytes,
		maxTarballBytes: forge.TarballLimit,
		gitTimeout:      defaultGitTimeout,
		redactor:        red,
	}
	for _, opt := range opts {
		if opt != nil {
			opt(c)
		}
	}
	return c, nil
}

func isCleanAbsPath(p string) bool {
	return !strings.ContainsRune(p, 0) && strings.TrimSpace(p) == p &&
		filepath.IsAbs(p) && filepath.Clean(p) == p && !hasParentSegment(p)
}

func validatePrivateGlobs(globs []string) error {
	for _, g := range globs {
		if strings.TrimSpace(g) == "" || strings.ContainsRune(g, 0) {
			return contract.NewRefusal(contract.RefusalConfigInvalid, "forge.forgejo.private_path_globs entries must be non-empty without NUL")
		}
	}
	return nil
}

// LocalReader reads commits of local bare repositories. It has no token and no
// HTTP client, and its root is never empty, so no method can use the network.
type LocalReader struct{ c *Client }

// NewLocalReader returns a reader for bare repositories at root/OWNER/NAME.git.
// Paths that match privateGlobs are left out of every diff and tree.
func NewLocalReader(root string, privateGlobs []string) (*LocalReader, error) {
	if !isCleanAbsPath(root) {
		return nil, contract.NewRefusal(contract.RefusalArgumentInvalid, "bare repository root must be a clean absolute path without '..'")
	}
	if err := validatePrivateGlobs(privateGlobs); err != nil {
		return nil, err
	}
	return &LocalReader{&Client{
		localBareRepoRoot: root,
		privatePathGlobs:  append([]string(nil), privateGlobs...),
		maxDiffBytes:      defaultMaxDiffBytes,
		maxTarballBytes:   forge.TarballLimit,
		gitTimeout:        defaultGitTimeout,
		redactor:          newRedactor(),
	}}, nil
}

// CompareDiff is Client.CompareDiff on the local repository.
func (r *LocalReader) CompareDiff(ctx context.Context, repo, baseSHA, headSHA string, maxBytes int64) (*forge.CompareResult, error) {
	return r.c.CompareDiff(ctx, repo, baseSHA, headSHA, maxBytes)
}

// DownloadTarball is Client.DownloadTarball on the local repository.
func (r *LocalReader) DownloadTarball(ctx context.Context, repo, ref string, maxBytes int64, dst io.Writer) (int64, error) {
	return r.c.DownloadTarball(ctx, repo, ref, maxBytes, dst)
}

func refuseRedirect(*http.Request, []*http.Request) error {
	return http.ErrUseLastResponse
}

func parseValidatedBaseURL(raw string) (*url.URL, error) {
	if raw == "" || strings.TrimSpace(raw) != raw || strings.ContainsRune(raw, 0) {
		return nil, contract.NewRefusal(contract.RefusalConfigInvalid, "forge.forgejo.base_url must be non-empty without surrounding whitespace")
	}
	u, err := url.Parse(raw)
	if err != nil {
		return nil, contract.WrapRefusal(contract.RefusalConfigInvalid, "forge.forgejo.base_url is invalid", err)
	}
	if u.User != nil || u.Fragment != "" || u.Host == "" || u.Hostname() == "" {
		return nil, contract.NewRefusal(contract.RefusalConfigInvalid, "forge.forgejo.base_url must have a host and no userinfo or fragment")
	}
	switch strings.ToLower(u.Scheme) {
	case "https":
	case "http":
		if !isLoopbackHost(u.Hostname()) {
			return nil, contract.NewRefusal(contract.RefusalConfigInvalid, "forge.forgejo.base_url must use https:// (or http:// on loopback)")
		}
	default:
		return nil, contract.NewRefusal(contract.RefusalConfigInvalid, "forge.forgejo.base_url scheme is not allowed")
	}
	u.Path = strings.TrimRight(u.Path, "/")
	u.RawQuery = ""
	return u, nil
}

func isLoopbackHost(host string) bool {
	if strings.EqualFold(host, "localhost") {
		return true
	}
	addr, err := netip.ParseAddr(host)
	return err == nil && addr.Zone() == "" && addr.IsLoopback()
}

func loadToken(cfg config.ForgejoConfig) (string, error) {
	hasEnv := cfg.TokenEnv != ""
	hasFile := cfg.TokenFile != ""
	if !hasEnv && !hasFile {
		return "", contract.NewRefusal(contract.RefusalAppConfigMissing, "forge.forgejo requires one of token_env or token_file")
	}
	if hasEnv && hasFile {
		return "", contract.NewRefusal(contract.RefusalConfigInvalid, "forge.forgejo allows only one of token_env or token_file")
	}

	var raw string
	if hasEnv {
		raw = os.Getenv(cfg.TokenEnv)
		if strings.TrimSpace(raw) == "" {
			return "", contract.NewRefusal(contract.RefusalAppTokenUnavailable, "forge.forgejo token environment variable is unset or empty")
		}
	} else {
		if err := config.ValidatePrivateFile(cfg.TokenFile); err != nil {
			return "", err
		}
		f, err := os.Open(cfg.TokenFile)
		if err != nil {
			return "", contract.WrapRefusal(contract.RefusalAppTokenUnavailable, "open forge.forgejo token file", err)
		}
		defer func() { _ = f.Close() }()
		data, err := readBounded(f, defaultMaxTokenFileBytes)
		if err != nil {
			return "", contract.WrapRefusal(contract.RefusalAppTokenInvalid, "read forge.forgejo token file", err)
		}
		raw = string(data)
	}

	token := strings.TrimSpace(raw)
	if token == "" {
		return "", contract.NewRefusal(contract.RefusalAppTokenUnavailable, "forge.forgejo token is empty")
	}
	if strings.ContainsAny(token, "\r\n\x00") {
		return "", contract.NewRefusal(contract.RefusalAppTokenInvalid, "forge.forgejo token contains forbidden control characters")
	}
	return token, nil
}

func splitRepo(repo string) (owner, name string, err error) {
	parts := strings.Split(repo, "/")
	if len(parts) != 2 {
		return "", "", contract.NewRefusal(contract.RefusalArgumentInvalid, "repository must be owner/name")
	}
	owner, name = parts[0], parts[1]
	if !isValidRepoSegment(owner) || !isValidRepoSegment(name) {
		return "", "", contract.NewRefusal(contract.RefusalArgumentInvalid, "repository contains invalid segment")
	}
	return owner, name, nil
}

func isValidRepoSegment(s string) bool {
	if !repoSegmentRe.MatchString(s) {
		return false
	}
	return s != "." && s != ".."
}

func hasParentSegment(p string) bool {
	for _, seg := range strings.FieldsFunc(p, func(r rune) bool { return r == '/' || r == '\\' }) {
		if seg == ".." {
			return true
		}
	}
	return false
}

func (c *Client) apiURL(apiPath string, query url.Values) string {
	u := *c.baseURL
	u.Path = c.baseURL.Path + "/api/v1" + apiPath
	if len(query) > 0 {
		u.RawQuery = query.Encode()
	}
	return u.String()
}

func (c *Client) newRequest(ctx context.Context, method, fullURL string, body io.Reader) (*http.Request, error) {
	if ctx == nil {
		return nil, contract.NewRefusal(contract.RefusalArgumentInvalid, "context is required")
	}
	req, err := http.NewRequestWithContext(ctx, method, fullURL, body)
	if err != nil {
		return nil, contract.WrapRefusal(contract.RefusalForgeError, "build Forgejo request", errors.New(c.redactor.sanitize(err.Error())))
	}
	req.Header.Set("Authorization", "token "+c.token)
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", userAgentHeader)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	return req, nil
}

func (c *Client) doJSON(ctx context.Context, method, apiPath string, query url.Values, reqBody any, out any) (http.Header, error) {
	var bodyReader io.Reader
	if reqBody != nil {
		encoded, err := json.Marshal(reqBody)
		if err != nil {
			return nil, contract.WrapRefusal(contract.RefusalForgeError, "marshal Forgejo request", err)
		}
		bodyReader = bytes.NewReader(encoded)
	}
	req, err := c.newRequest(ctx, method, c.apiURL(apiPath, query), bodyReader)
	if err != nil {
		return nil, err
	}
	resp, err := c.httpClient.Do(req)
	if err != nil {
		return nil, c.classifyHTTPError(ctx, "Forgejo request", err)
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode >= 300 && resp.StatusCode < 400 {
		return nil, contract.NewRefusal(contract.RefusalForgeError, fmt.Sprintf("Forgejo API returned redirect HTTP %d", resp.StatusCode))
	}
	if resp.StatusCode == http.StatusTooManyRequests || (resp.StatusCode == http.StatusForbidden && isRateLimitedHeader(resp.Header)) {
		return nil, contract.NewRefusal(contract.RefusalForgeRateLimited, fmt.Sprintf("Forgejo API rate limited (HTTP %d)", resp.StatusCode))
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		errData, readErr := readBounded(resp.Body, defaultMaxErrorBodyBytes)
		if readErr != nil || c.redactor.containsRegisteredSecretInBytes(errData) {
			return nil, contract.NewRefusal(contract.RefusalForgeError, fmt.Sprintf("Forgejo API HTTP %d", resp.StatusCode))
		}
		snippet := c.redactor.sanitize(string(errData))
		if snippet != "" {
			return nil, contract.NewRefusal(contract.RefusalForgeError, fmt.Sprintf("Forgejo API HTTP %d: %s", resp.StatusCode, snippet))
		}
		return nil, contract.NewRefusal(contract.RefusalForgeError, fmt.Sprintf("Forgejo API HTTP %d", resp.StatusCode))
	}

	data, err := readBounded(resp.Body, c.maxAPIBodyBytes)
	if err != nil {
		if ctxErr := ctx.Err(); errors.Is(ctxErr, context.Canceled) {
			return nil, contract.WrapRefusal(contract.RefusalCancelled, "Forgejo API response cancelled", ctxErr)
		}
		if errors.Is(err, errBodyTooLarge) {
			return nil, contract.NewRefusal(contract.RefusalForgeError, fmt.Sprintf("Forgejo API response exceeded %d bytes", c.maxAPIBodyBytes))
		}
		return nil, c.classifyHTTPError(ctx, "read Forgejo API response body", err)
	}
	if c.redactor.containsRegisteredSecretInBytes(data) {
		return nil, contract.NewRefusal(contract.RefusalHistoryUnreadable, "Forgejo API response contained registered credential")
	}
	if out != nil {
		if err := json.Unmarshal(data, out); err != nil {
			return nil, contract.NewRefusal(contract.RefusalForgeInvalidJSON, "decode Forgejo JSON response: "+c.redactor.sanitize(err.Error()))
		}
	}
	return resp.Header, nil
}

func (c *Client) classifyHTTPError(ctx context.Context, op string, err error) error {
	if ctxErr := ctx.Err(); ctxErr != nil {
		if errors.Is(ctxErr, context.DeadlineExceeded) {
			return contract.WrapRefusal(contract.RefusalForgeTimeout, op+" timed out", ctxErr)
		}
		return contract.WrapRefusal(contract.RefusalCancelled, op+" cancelled", ctxErr)
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return contract.WrapRefusal(contract.RefusalForgeTimeout, op+" timed out", err)
	}
	if errors.Is(err, context.Canceled) {
		return contract.WrapRefusal(contract.RefusalCancelled, op+" cancelled", err)
	}
	var netErr net.Error
	if errors.As(err, &netErr) && netErr.Timeout() {
		return contract.NewRefusal(contract.RefusalForgeTimeout, op+" timed out: "+c.redactor.sanitize(err.Error()))
	}
	return contract.NewRefusal(contract.RefusalForgeError, op+" failed: "+c.redactor.sanitize(err.Error()))
}

func isRateLimitedHeader(h http.Header) bool {
	if h.Get("Retry-After") != "" {
		return true
	}
	return strings.TrimSpace(h.Get("X-RateLimit-Remaining")) == "0"
}

var errBodyTooLarge = errors.New("response body exceeded byte limit")

func readBounded(r io.Reader, limit int64) ([]byte, error) {
	if limit <= 0 || limit == math.MaxInt64 {
		return nil, errors.New("byte limit must be positive and less than math.MaxInt64")
	}
	data, err := io.ReadAll(io.LimitReader(r, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > limit {
		return nil, fmt.Errorf("%w (%d bytes)", errBodyTooLarge, limit)
	}
	return data, nil
}

type forgejoUser struct {
	Login string `json:"login"`
}

// GetIdentity verifies the authenticated Forgejo user login matches the
// configured reviewer identity.
func (c *Client) GetIdentity(ctx context.Context) (string, error) {
	var user forgejoUser
	if _, err := c.doJSON(ctx, http.MethodGet, "/user", nil, nil, &user); err != nil {
		return "", err
	}
	login := strings.TrimSpace(user.Login)
	if login == "" || !identityRe.MatchString(login) {
		return "", contract.NewRefusal(contract.RefusalAppIdentityInvalid, "Forgejo returned empty or invalid user login")
	}
	if !strings.EqualFold(login, c.identity) {
		return "", contract.NewRefusal(
			contract.RefusalAppIdentityMismatch,
			fmt.Sprintf("Forgejo token identity %q does not match configured identity %q", c.redactor.sanitize(login), c.identity),
		)
	}
	return login, nil
}

type forgejoRepo struct {
	FullName string `json:"full_name"`
}

type forgejoBranch struct {
	Ref  string       `json:"ref"`
	SHA  string       `json:"sha"`
	Repo *forgejoRepo `json:"repo"`
}

type forgejoPullRequest struct {
	Number    int           `json:"number"`
	User      forgejoUser   `json:"user"`
	Base      forgejoBranch `json:"base"`
	Head      forgejoBranch `json:"head"`
	State     string        `json:"state"`
	Draft     bool          `json:"draft"`
	Mergeable *bool         `json:"mergeable"`
	Title     string        `json:"title"`
	Body      string        `json:"body"`
	HTMLURL   string        `json:"html_url"`
	CreatedAt string        `json:"created_at"`
	UpdatedAt string        `json:"updated_at"`
}

// GetPullRequest fetches metadata for a single Forgejo pull request.
func (c *Client) GetPullRequest(ctx context.Context, repo string, number int) (*forge.PullRequest, error) {
	owner, name, err := splitRepo(repo)
	if err != nil {
		return nil, err
	}
	if number <= 0 {
		return nil, contract.NewRefusal(contract.RefusalArgumentInvalid, "pull request number must be positive")
	}
	var raw forgejoPullRequest
	apiPath := fmt.Sprintf("/repos/%s/%s/pulls/%d", url.PathEscape(owner), url.PathEscape(name), number)
	if _, err := c.doJSON(ctx, http.MethodGet, apiPath, nil, nil, &raw); err != nil {
		return nil, err
	}
	if raw.Number != number {
		return nil, contract.NewRefusal(contract.RefusalForgeError, fmt.Sprintf("Forgejo PR response number %d does not match requested %d", raw.Number, number))
	}
	author := strings.TrimSpace(raw.User.Login)
	if author == "" {
		return nil, contract.NewRefusal(contract.RefusalForgeError, "Forgejo pull request missing author login")
	}
	if c.redactor.containsSecretFold(author) {
		return nil, contract.NewRefusal(contract.RefusalForgeError, "Forgejo pull request author contains unsafe value")
	}
	baseRepo := ""
	if raw.Base.Repo != nil {
		baseRepo = strings.TrimSpace(raw.Base.Repo.FullName)
	}
	headRepo := ""
	if raw.Head.Repo != nil {
		headRepo = strings.TrimSpace(raw.Head.Repo.FullName)
	}
	isFork := raw.Base.Repo == nil ||
		raw.Head.Repo == nil ||
		baseRepo == "" ||
		headRepo == "" ||
		!strings.EqualFold(baseRepo, owner+"/"+name) ||
		!strings.EqualFold(baseRepo, headRepo)
	var mergeable *bool
	if raw.Mergeable != nil {
		m := *raw.Mergeable
		mergeable = &m
	}
	return &forge.PullRequest{
		Number:           raw.Number,
		Repository:       owner + "/" + name,
		Author:           author,
		BaseRef:          raw.Base.Ref,
		BaseSHA:          strings.ToLower(raw.Base.SHA),
		HeadRef:          raw.Head.Ref,
		HeadSHA:          strings.ToLower(raw.Head.SHA),
		BaseRepoFullName: baseRepo,
		HeadRepoFullName: headRepo,
		IsFork:           isFork,
		State:            strings.ToLower(raw.State),
		Draft:            raw.Draft,
		Mergeable:        mergeable,
		Title:            raw.Title,
		Body:             raw.Body,
		HTMLURL:          raw.HTMLURL,
		CreatedAt:        raw.CreatedAt,
		UpdatedAt:        raw.UpdatedAt,
	}, nil
}

type forgejoReview struct {
	ID          int64       `json:"id"`
	User        forgejoUser `json:"user"`
	State       string      `json:"state"`
	Body        string      `json:"body"`
	CommitID    string      `json:"commit_id"`
	SubmittedAt string      `json:"submitted_at"`
	HTMLURL     string      `json:"html_url"`
	Dismissed   bool        `json:"dismissed"`
}

func normalizeReviewState(state string, dismissed bool) (string, bool) {
	if dismissed {
		return "DISMISSED", true
	}
	switch strings.ToUpper(strings.TrimSpace(state)) {
	case "APPROVED":
		return "APPROVED", true
	case "REQUEST_CHANGES", "CHANGES_REQUESTED":
		return "CHANGES_REQUESTED", true
	case "COMMENT", "COMMENTED":
		return "COMMENTED", true
	case "PENDING":
		return "PENDING", true
	case "DISMISSED":
		return "DISMISSED", true
	default:
		return "", false
	}
}

// ListReviews fetches paginated Forgejo pull-request reviews, failing closed
// with HISTORY_UNREADABLE if pagination exceeds MaxPages or stalls.
func (c *Client) ListReviews(ctx context.Context, repo string, number int) ([]forge.ReviewRecord, error) {
	owner, name, err := splitRepo(repo)
	if err != nil {
		return nil, err
	}
	if number <= 0 {
		return nil, contract.NewRefusal(contract.RefusalArgumentInvalid, "pull request number must be positive")
	}
	apiPath := fmt.Sprintf("/repos/%s/%s/pulls/%d/reviews", url.PathEscape(owner), url.PathEscape(name), number)
	var out []forge.ReviewRecord
	seenIDs := make(map[int64]forge.ReviewRecord)
	skippedIDs := make(map[int64]struct{})
	expectedTotal := 0
	hasExpectedTotal := false

	for page := 1; page <= c.maxPages; page++ {
		q := url.Values{
			"limit": {strconv.Itoa(c.pageSize)},
			"page":  {strconv.Itoa(page)},
		}
		var batch []forgejoReview
		hdr, err := c.doJSON(ctx, http.MethodGet, apiPath, q, nil, &batch)
		if err != nil {
			return nil, err
		}
		if batch == nil {
			return nil, contract.NewRefusal(contract.RefusalHistoryUnreadable, "Forgejo review history returned JSON null")
		}
		hasNext := hasNextPageLink(hdr)
		total, hasTotal, terr := parseTotalCountHeader(hdr)
		if terr != nil {
			return nil, contract.WrapRefusal(contract.RefusalHistoryUnreadable, "invalid Forgejo review X-Total-Count header", terr)
		}
		if hasTotal {
			if hasExpectedTotal && total != expectedTotal {
				return nil, contract.NewRefusal(contract.RefusalHistoryUnreadable, fmt.Sprintf("Forgejo review X-Total-Count changed from %d to %d", expectedTotal, total))
			}
			expectedTotal = total
			hasExpectedTotal = true
		}
		totalSeen := len(seenIDs) + len(skippedIDs)
		if len(batch) == 0 {
			if hasNext {
				return nil, contract.NewRefusal(contract.RefusalHistoryUnreadable, "Forgejo review history returned empty page with rel=next Link")
			}
			if hasExpectedTotal && totalSeen != expectedTotal {
				return nil, contract.NewRefusal(contract.RefusalHistoryUnreadable, fmt.Sprintf("Forgejo review history ended at %d entries, want X-Total-Count %d", totalSeen, expectedTotal))
			}
			return out, nil
		}
		added := 0
		for _, r := range batch {
			if r.ID <= 0 {
				return nil, contract.NewRefusal(contract.RefusalHistoryUnreadable, fmt.Sprintf("Forgejo review record has invalid id %d", r.ID))
			}
			if strings.EqualFold(strings.TrimSpace(r.State), "REQUEST_REVIEW") {
				if _, conflict := seenIDs[r.ID]; conflict {
					return nil, contract.NewRefusal(contract.RefusalHistoryUnreadable, fmt.Sprintf("Forgejo review pagination returned conflicting duplicate id %d", r.ID))
				}
				if _, dup := skippedIDs[r.ID]; dup {
					continue
				}
				skippedIDs[r.ID] = struct{}{}
				added++
				continue
			}
			state, ok := normalizeReviewState(r.State, r.Dismissed)
			if !ok {
				return nil, contract.NewRefusal(contract.RefusalHistoryUnreadable, fmt.Sprintf("Forgejo review id=%d has unsupported state", r.ID))
			}
			if c.redactor.containsSecretFold(r.User.Login) {
				return nil, contract.NewRefusal(contract.RefusalHistoryUnreadable, fmt.Sprintf("Forgejo review id=%d has unsafe author value", r.ID))
			}
			rec := forge.ReviewRecord{
				ID:          r.ID,
				Author:      r.User.Login,
				State:       state,
				Body:        r.Body,
				CommitID:    strings.ToLower(r.CommitID),
				SubmittedAt: r.SubmittedAt,
				HTMLURL:     r.HTMLURL,
			}
			if _, conflict := skippedIDs[rec.ID]; conflict {
				return nil, contract.NewRefusal(contract.RefusalHistoryUnreadable, fmt.Sprintf("Forgejo review pagination returned conflicting duplicate id %d", rec.ID))
			}
			if prev, dup := seenIDs[rec.ID]; dup {
				if prev != rec {
					return nil, contract.NewRefusal(contract.RefusalHistoryUnreadable, fmt.Sprintf("Forgejo review pagination returned conflicting duplicate id %d", rec.ID))
				}
				continue
			}
			seenIDs[rec.ID] = rec
			out = append(out, rec)
			added++
		}
		if added == 0 {
			return nil, contract.NewRefusal(contract.RefusalHistoryUnreadable, "Forgejo review pagination made no forward progress")
		}
		totalSeen = len(seenIDs) + len(skippedIDs)
		if hasExpectedTotal && totalSeen > expectedTotal {
			return nil, contract.NewRefusal(contract.RefusalHistoryUnreadable, "Forgejo review count exceeded X-Total-Count")
		}
		if len(batch) < c.pageSize {
			if !hasNext {
				if hasExpectedTotal && totalSeen != expectedTotal {
					return nil, contract.NewRefusal(contract.RefusalHistoryUnreadable, "Forgejo review history ended before X-Total-Count")
				}
				return out, nil
			}
			if hasExpectedTotal && totalSeen == expectedTotal {
				return nil, contract.NewRefusal(contract.RefusalHistoryUnreadable, "Forgejo review X-Total-Count matched while rel=next Link remained")
			}
			continue
		}
		if hasExpectedTotal && totalSeen == expectedTotal {
			if hasNext {
				return nil, contract.NewRefusal(contract.RefusalHistoryUnreadable, "Forgejo review X-Total-Count matched while rel=next Link remained")
			}
			return out, nil
		}
	}
	return nil, contract.NewRefusal(contract.RefusalHistoryUnreadable, fmt.Sprintf("Forgejo review history exceeded %d pages", c.maxPages))
}

type forgejoComment struct {
	ID        int64       `json:"id"`
	User      forgejoUser `json:"user"`
	Body      string      `json:"body"`
	CreatedAt string      `json:"created_at"`
	UpdatedAt string      `json:"updated_at"`
	HTMLURL   string      `json:"html_url"`
}

func (c *Client) listComments(ctx context.Context, apiPath, label string) ([]forge.CommentRecord, error) {
	var out []forge.CommentRecord
	seenIDs := make(map[int64]forge.CommentRecord)
	expectedTotal := 0
	hasExpectedTotal := false
	for page := 1; page <= c.maxPages; page++ {
		q := url.Values{
			"limit": {strconv.Itoa(c.pageSize)},
			"page":  {strconv.Itoa(page)},
		}
		var batch []forgejoComment
		hdr, err := c.doJSON(ctx, http.MethodGet, apiPath, q, nil, &batch)
		if err != nil {
			return nil, err
		}
		if batch == nil {
			return nil, contract.NewRefusal(contract.RefusalHistoryUnreadable, fmt.Sprintf("Forgejo %s returned JSON null", label))
		}
		hasNext := hasNextPageLink(hdr)
		total, hasTotal, terr := parseTotalCountHeader(hdr)
		if terr != nil {
			return nil, contract.WrapRefusal(contract.RefusalHistoryUnreadable, fmt.Sprintf("invalid Forgejo %s X-Total-Count header", label), terr)
		}
		if hasTotal {
			if hasExpectedTotal && total != expectedTotal {
				return nil, contract.NewRefusal(contract.RefusalHistoryUnreadable, fmt.Sprintf("Forgejo %s X-Total-Count changed from %d to %d", label, expectedTotal, total))
			}
			expectedTotal = total
			hasExpectedTotal = true
		}
		if len(batch) == 0 {
			if hasNext {
				return nil, contract.NewRefusal(contract.RefusalHistoryUnreadable, fmt.Sprintf("Forgejo %s returned empty page with rel=next Link", label))
			}
			if hasExpectedTotal && len(out) != expectedTotal {
				return nil, contract.NewRefusal(contract.RefusalHistoryUnreadable, fmt.Sprintf("Forgejo %s ended at %d entries, want X-Total-Count %d", label, len(out), expectedTotal))
			}
			return out, nil
		}
		added := 0
		for _, cm := range batch {
			if cm.ID <= 0 {
				return nil, contract.NewRefusal(contract.RefusalHistoryUnreadable, fmt.Sprintf("Forgejo %s record has invalid id %d", label, cm.ID))
			}
			if c.redactor.containsSecretFold(cm.User.Login) {
				return nil, contract.NewRefusal(contract.RefusalHistoryUnreadable, fmt.Sprintf("Forgejo %s id=%d has unsafe author value", label, cm.ID))
			}
			rec := forge.CommentRecord{
				ID:        cm.ID,
				Author:    cm.User.Login,
				Body:      cm.Body,
				CreatedAt: cm.CreatedAt,
				UpdatedAt: cm.UpdatedAt,
				HTMLURL:   cm.HTMLURL,
			}
			if prev, dup := seenIDs[rec.ID]; dup {
				if prev != rec {
					return nil, contract.NewRefusal(contract.RefusalHistoryUnreadable, fmt.Sprintf("Forgejo %s pagination returned conflicting duplicate id %d", label, rec.ID))
				}
				continue
			}
			seenIDs[rec.ID] = rec
			out = append(out, rec)
			added++
		}
		if added == 0 {
			return nil, contract.NewRefusal(contract.RefusalHistoryUnreadable, fmt.Sprintf("Forgejo %s pagination made no forward progress", label))
		}
		if hasExpectedTotal && len(out) > expectedTotal {
			return nil, contract.NewRefusal(contract.RefusalHistoryUnreadable, fmt.Sprintf("Forgejo %s count exceeded X-Total-Count", label))
		}
		if len(batch) < c.pageSize {
			if !hasNext {
				if hasExpectedTotal && len(out) != expectedTotal {
					return nil, contract.NewRefusal(contract.RefusalHistoryUnreadable, fmt.Sprintf("Forgejo %s ended before X-Total-Count", label))
				}
				return out, nil
			}
			if hasExpectedTotal && len(out) == expectedTotal {
				return nil, contract.NewRefusal(contract.RefusalHistoryUnreadable, fmt.Sprintf("Forgejo %s X-Total-Count matched while rel=next Link remained", label))
			}
			continue
		}
		if hasExpectedTotal && len(out) == expectedTotal {
			if hasNext {
				return nil, contract.NewRefusal(contract.RefusalHistoryUnreadable, fmt.Sprintf("Forgejo %s X-Total-Count matched while rel=next Link remained", label))
			}
			return out, nil
		}
	}
	return nil, contract.NewRefusal(contract.RefusalHistoryUnreadable, fmt.Sprintf("Forgejo %s exceeded %d pages", label, c.maxPages))
}

// ListIssueComments fetches paginated conversation comments on a pull request.
func (c *Client) ListIssueComments(ctx context.Context, repo string, number int) ([]forge.CommentRecord, error) {
	owner, name, err := splitRepo(repo)
	if err != nil {
		return nil, err
	}
	if number <= 0 {
		return nil, contract.NewRefusal(contract.RefusalArgumentInvalid, "pull request number must be positive")
	}
	apiPath := fmt.Sprintf("/repos/%s/%s/issues/%d/comments", url.PathEscape(owner), url.PathEscape(name), number)
	return c.listComments(ctx, apiPath, "issue comment history")
}

// ListReviewComments fetches paginated inline comments across all reviews on a
// pull request.
func (c *Client) ListReviewComments(ctx context.Context, repo string, number int) ([]forge.CommentRecord, error) {
	owner, name, err := splitRepo(repo)
	if err != nil {
		return nil, err
	}
	reviews, err := c.ListReviews(ctx, repo, number)
	if err != nil {
		return nil, err
	}
	var out []forge.CommentRecord
	for _, r := range reviews {
		if r.ID <= 0 {
			return nil, contract.NewRefusal(contract.RefusalHistoryUnreadable, fmt.Sprintf("Forgejo review record has invalid id %d", r.ID))
		}
		apiPath := fmt.Sprintf("/repos/%s/%s/pulls/%d/reviews/%d/comments", url.PathEscape(owner), url.PathEscape(name), number, r.ID)
		comments, err := c.listComments(ctx, apiPath, fmt.Sprintf("review %d comment history", r.ID))
		if err != nil {
			return nil, err
		}
		out = append(out, comments...)
	}
	return out, nil
}

func parseTotalCountHeader(h http.Header) (int, bool, error) {
	vals := h.Values("X-Total-Count")
	if len(vals) == 0 {
		return 0, false, nil
	}
	if len(vals) > 1 {
		return 0, false, fmt.Errorf("multiple X-Total-Count values (%d)", len(vals))
	}
	raw := strings.TrimSpace(vals[0])
	if raw == "" {
		return 0, false, errors.New("empty X-Total-Count header")
	}
	n, err := strconv.Atoi(raw)
	if err != nil || n < 0 {
		return 0, false, errors.New("invalid X-Total-Count header")
	}
	return n, true, nil
}

func hasNextPageLink(h http.Header) bool {
	for _, headerVal := range h.Values("Link") {
		inURI := false
		start := 0
		for i := 0; i <= len(headerVal); i++ {
			if i < len(headerVal) {
				switch headerVal[i] {
				case '<':
					inURI = true
					continue
				case '>':
					inURI = false
					continue
				case ',':
					if inURI {
						continue
					}
				default:
					continue
				}
			}
			entry := headerVal[start:i]
			start = i + 1
			_, params, ok := strings.Cut(entry, ">")
			if !ok {
				continue
			}
			for param := range strings.SplitSeq(params, ";") {
				k, v, hasEq := strings.Cut(strings.TrimSpace(param), "=")
				if !hasEq || !strings.EqualFold(strings.TrimSpace(k), "rel") {
					continue
				}
				v = strings.TrimSpace(v)
				if len(v) >= 2 && v[0] == '"' && v[len(v)-1] == '"' {
					v = v[1 : len(v)-1]
				}
				for tok := range strings.FieldsSeq(v) {
					if strings.EqualFold(tok, "next") {
						return true
					}
				}
			}
		}
	}
	return false
}

// CompareDiff computes a SHA-addressed diff between baseSHA and headSHA.
// When local_bare_repo_root is configured, it diffs the local bare repository
// strictly read-only with private_path_globs removed before diff generation.
// Without local_bare_repo_root, it fails closed instead of falling back to a
// mutable pull-request diff endpoint.
func (c *Client) CompareDiff(ctx context.Context, repo, baseSHA, headSHA string, maxBytes int64) (*forge.CompareResult, error) {
	if _, _, err := splitRepo(repo); err != nil {
		return nil, err
	}
	if !commitSHARe.MatchString(baseSHA) || !commitSHARe.MatchString(headSHA) {
		return nil, contract.NewRefusal(contract.RefusalRefInvalid, "base and head must be full commit SHAs")
	}
	limit := maxBytes
	if limit <= 0 {
		limit = c.maxDiffBytes
	}
	if c.localBareRepoRoot == "" {
		return nil, contract.NewRefusal(contract.RefusalForgeError, "Forgejo SHA-addressed CompareDiff requires local_bare_repo_root")
	}
	return c.compareLocalDiff(ctx, repo, strings.ToLower(baseSHA), strings.ToLower(headSHA), limit)
}

// DownloadTarball writes a .tar.gz snapshot for ref into dst, bounded by
// maxBytes. When local_bare_repo_root is configured, it streams directly from
// the local bare repository with private_path_globs excluded. When
// private_path_globs is set without local_bare_repo_root, it fails closed to
// avoid exposing unfiltered remote archive contents.
func (c *Client) DownloadTarball(ctx context.Context, repo, ref string, maxBytes int64, dst io.Writer) (int64, error) {
	owner, name, err := splitRepo(repo)
	if err != nil {
		return 0, err
	}
	if !commitSHARe.MatchString(ref) {
		return 0, contract.NewRefusal(contract.RefusalRefInvalid, "tarball ref must be a full commit SHA")
	}
	ref = strings.ToLower(ref)
	if dst == nil {
		return 0, contract.NewRefusal(contract.RefusalArgumentInvalid, "tarball destination writer is nil")
	}
	limit := maxBytes
	if limit <= 0 {
		limit = c.maxTarballBytes
	}
	if c.localBareRepoRoot != "" {
		return c.writeLocalTarGz(ctx, repo, ref, limit, dst)
	}
	if len(c.privatePathGlobs) > 0 {
		return 0, contract.NewRefusal(contract.RefusalConfigInvalid, "private_path_globs requires local_bare_repo_root for filtered tarballs")
	}
	if limit >= math.MaxInt64 {
		return 0, contract.NewRefusal(contract.RefusalConfigInvalid, "tarball byte limit must be less than math.MaxInt64")
	}

	apiPath := fmt.Sprintf("/repos/%s/%s/archive/%s.tar.gz", url.PathEscape(owner), url.PathEscape(name), url.PathEscape(ref))
	req, err := c.newRequest(ctx, http.MethodGet, c.apiURL(apiPath, nil), nil)
	if err != nil {
		return 0, err
	}
	req.Header.Set("Accept", "application/gzip, application/octet-stream")
	resp, err := c.httpClient.Do(req)
	if err != nil {
		return 0, c.classifyHTTPError(ctx, "Forgejo tarball download", err)
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode >= 300 && resp.StatusCode < 400 {
		return 0, contract.NewRefusal(contract.RefusalForgeError, fmt.Sprintf("Forgejo archive endpoint returned redirect HTTP %d", resp.StatusCode))
	}
	if resp.StatusCode == http.StatusTooManyRequests || (resp.StatusCode == http.StatusForbidden && isRateLimitedHeader(resp.Header)) {
		return 0, contract.NewRefusal(contract.RefusalForgeRateLimited, fmt.Sprintf("Forgejo archive rate limited (HTTP %d)", resp.StatusCode))
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return 0, contract.NewRefusal(contract.RefusalForgeError, fmt.Sprintf("Forgejo archive HTTP %d", resp.StatusCode))
	}

	n, err := io.Copy(dst, io.LimitReader(resp.Body, limit+1))
	if err != nil {
		return n, c.classifyHTTPError(ctx, "stream Forgejo tarball", err)
	}
	if n > limit {
		return n, contract.NewRefusal(contract.RefusalDiffTooLarge, fmt.Sprintf("Forgejo tarball exceeded %d bytes", limit))
	}
	return n, nil
}

// GetReviewEvidence fails closed because Forgejo REST does not expose GraphQL
// review edit timestamps or base-ref change timeline events by node ID.
func (c *Client) GetReviewEvidence(_ context.Context, _ string) (*forge.ReviewEvidence, error) {
	return nil, contract.NewRefusal(contract.RefusalForgeError, "Forgejo REST API does not provide GraphQL review edit evidence")
}

type forgejoPostReviewRequest struct {
	CommitID string `json:"commit_id"`
	Event    string `json:"event"`
	Body     string `json:"body"`
}

func mapOutgoingReviewEvent(event string) (apiEvent, normalized string, err error) {
	switch strings.ToUpper(strings.TrimSpace(event)) {
	case "APPROVE":
		return "APPROVED", "APPROVED", nil
	case "REQUEST_CHANGES":
		return "REQUEST_CHANGES", "CHANGES_REQUESTED", nil
	case "COMMENT":
		return "COMMENT", "COMMENTED", nil
	default:
		return "", "", contract.NewRefusal(contract.RefusalArgumentInvalid, fmt.Sprintf("unsupported review event %q", event))
	}
}

func (c *Client) normalizeSubmissionError(kind string, err error) error {
	if err == nil {
		return nil
	}
	var ref *contract.RefusalError
	if errors.As(err, &ref) {
		switch ref.Code {
		case contract.RefusalForgeError, contract.RefusalForgeTimeout, contract.RefusalForgeInvalidJSON:
			return contract.WrapRefusal(
				contract.RefusalHistoryUnreadable,
				fmt.Sprintf("Forgejo %s submission outcome unverifiable", kind),
				errors.New(c.redactor.sanitize(err.Error())),
			)
		default:
			return err
		}
	}
	return contract.WrapRefusal(
		contract.RefusalHistoryUnreadable,
		fmt.Sprintf("Forgejo %s submission outcome unverifiable", kind),
		errors.New(c.redactor.sanitize(err.Error())),
	)
}

// PostReview submits a native Forgejo pull-request review bound to commit_id
// and performs read-back verification via ListReviews to confirm visibility,
// reviewer identity, commit SHA, and review state.
func (c *Client) PostReview(ctx context.Context, req forge.PostReviewRequest) (*contract.PostedReview, error) {
	owner, name, err := splitRepo(req.Repository)
	if err != nil {
		return nil, err
	}
	if req.PullRequest <= 0 {
		return nil, contract.NewRefusal(contract.RefusalArgumentInvalid, "pull request number must be positive")
	}
	if !commitSHARe.MatchString(req.CommitID) {
		return nil, contract.NewRefusal(contract.RefusalRefInvalid, "review commit_id must be a full commit SHA")
	}
	apiEvent, wantState, err := mapOutgoingReviewEvent(req.Event)
	if err != nil {
		return nil, err
	}
	wantCommit := strings.ToLower(req.CommitID)

	apiPath := fmt.Sprintf("/repos/%s/%s/pulls/%d/reviews", url.PathEscape(owner), url.PathEscape(name), req.PullRequest)
	var created forgejoReview
	payload := forgejoPostReviewRequest{
		CommitID: wantCommit,
		Event:    apiEvent,
		Body:     req.Body,
	}
	if _, err := c.doJSON(ctx, http.MethodPost, apiPath, nil, payload, &created); err != nil {
		return nil, c.normalizeSubmissionError("review", err)
	}
	if created.ID <= 0 {
		return nil, contract.NewRefusal(contract.RefusalHistoryUnreadable, "Forgejo review submission returned invalid review ID")
	}

	// Read-back verification: confirm the submitted review is visible on the PR
	// with matching ID, reviewer identity, commit SHA, and normalized state.
	reviews, err := c.ListReviews(ctx, req.Repository, req.PullRequest)
	if err != nil {
		var ref *contract.RefusalError
		if errors.As(err, &ref) && ref.Code == contract.RefusalCancelled {
			return nil, err
		}
		return nil, contract.WrapRefusal(contract.RefusalHistoryUnreadable, "Forgejo review read-back failed", errors.New(c.redactor.sanitize(err.Error())))
	}
	var matched *forge.ReviewRecord
	for i := range reviews {
		if reviews[i].ID == created.ID {
			matched = &reviews[i]
			break
		}
	}
	if matched == nil {
		return nil, contract.NewRefusal(contract.RefusalHistoryUnreadable, fmt.Sprintf("Forgejo review read-back could not find review id=%d", created.ID))
	}
	if !strings.EqualFold(matched.Author, c.identity) {
		return nil, contract.NewRefusal(contract.RefusalAppIdentityMismatch, fmt.Sprintf("Forgejo review read-back author mismatch for id=%d", created.ID))
	}
	if !strings.EqualFold(matched.CommitID, wantCommit) {
		return nil, contract.NewRefusal(contract.RefusalHeadMismatch, fmt.Sprintf("Forgejo review read-back commit_id mismatch for id=%d", created.ID))
	}
	if matched.State != wantState {
		return nil, contract.NewRefusal(contract.RefusalVerdictInconsistent, fmt.Sprintf("Forgejo review read-back state %q does not match %q for id=%d", matched.State, wantState, created.ID))
	}

	return &contract.PostedReview{
		Kind:  "review",
		ID:    strconv.FormatInt(created.ID, 10),
		URL:   matched.HTMLURL,
		Event: matched.State,
	}, nil
}

type forgejoPostCommentRequest struct {
	Body string `json:"body"`
}

// PostComment submits a conversation comment on a Forgejo pull request.
func (c *Client) PostComment(ctx context.Context, req forge.PostCommentRequest) (*contract.PostedReview, error) {
	owner, name, err := splitRepo(req.Repository)
	if err != nil {
		return nil, err
	}
	if req.PullRequest <= 0 {
		return nil, contract.NewRefusal(contract.RefusalArgumentInvalid, "pull request number must be positive")
	}
	apiPath := fmt.Sprintf("/repos/%s/%s/issues/%d/comments", url.PathEscape(owner), url.PathEscape(name), req.PullRequest)
	var created forgejoComment
	if _, err := c.doJSON(ctx, http.MethodPost, apiPath, nil, forgejoPostCommentRequest{Body: req.Body}, &created); err != nil {
		return nil, c.normalizeSubmissionError("comment", err)
	}
	if created.ID <= 0 {
		return nil, contract.NewRefusal(contract.RefusalHistoryUnreadable, "Forgejo comment submission returned invalid ID")
	}
	return &contract.PostedReview{
		Kind: "comment",
		ID:   strconv.FormatInt(created.ID, 10),
		URL:  created.HTMLURL,
	}, nil
}
