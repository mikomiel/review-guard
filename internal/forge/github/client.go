// Package github implements the Forge interface for GitHub REST and GraphQL
// APIs using pure-Go RS256 App JWT authentication and per-route downscoped
// installation tokens.
package github

import (
	"bytes"
	"context"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"maps"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/mikomiel/review-guard/internal/config"
	"github.com/mikomiel/review-guard/internal/contract"
	"github.com/mikomiel/review-guard/internal/forge"
)

const (
	defaultAPIBaseURL        = "https://api.github.com"
	defaultHTTPTimeout       = 30 * time.Second
	defaultTokenReuseMargin  = 300 * time.Second
	defaultMaxAPIBodyBytes   = 8 << 20
	defaultMaxErrorBodyBytes = 64 << 10
	defaultMaxDiffBytes      = 2 << 20
	defaultPageSize          = 100
	defaultMaxPages          = 10
	githubAPIVersion         = "2022-11-28"
	userAgentHeader          = "review-guard/1"
)

var (
	repoSegmentRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,99}$`)
	appSlugRe     = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9-]{0,99}$`)
	identityRe    = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,99}(\[bot\])?$`)
	commitSHARe   = regexp.MustCompile(`^[0-9a-fA-F]{40}([0-9a-fA-F]{24})?$`)
)

// Option configures a GitHub Forge Client.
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

// WithClock overrides the clock used for JWT issuance and token cache expiry.
func WithClock(now func() time.Time) Option {
	return func(c *Client) {
		if now != nil {
			c.now = now
		}
	}
}

// WithTokenReuseMargin sets the minimum remaining lifetime required to reuse a
// cached installation token.
func WithTokenReuseMargin(d time.Duration) Option {
	return func(c *Client) {
		if d >= 0 {
			c.tokenReuseMargin = d
		}
	}
}

// WithMaxTarballBytes overrides the default 64 MiB compressed tarball cap.
func WithMaxTarballBytes(n int64) Option {
	return func(c *Client) {
		if n > 0 {
			c.maxTarballBytes = n
		}
	}
}

// WithMaxDiffBytes overrides the default 2 MiB compare diff cap.
func WithMaxDiffBytes(n int64) Option {
	return func(c *Client) {
		if n > 0 {
			c.maxDiffBytes = n
		}
	}
}

// WithCommandTimeout sets the execution timeout for private_key_cmd.
func WithCommandTimeout(d time.Duration) Option {
	return func(c *Client) {
		if d > 0 {
			c.cmdTimeout = d
		}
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

type cachedToken struct {
	token     string
	expiresAt time.Time
}

// Client implements forge.Forge for GitHub.
type Client struct {
	cfg              config.GitHubConfig
	apiBaseURL       string
	apiBaseParsed    *url.URL
	httpClient       *http.Client
	now              func() time.Time
	tokenReuseMargin time.Duration
	maxTarballBytes  int64
	maxDiffBytes     int64
	cmdTimeout       time.Duration
	maxPages         int
	redactor         *redactor

	appMu          sync.Mutex
	privateKey     *rsa.PrivateKey
	appLoaded      bool
	appIdentity    string
	appPermissions map[string]string

	tokenMu    sync.Mutex
	tokenCache map[string]cachedToken
}

var _ forge.Forge = (*Client)(nil)

func refuseRedirect(*http.Request, []*http.Request) error {
	return http.ErrUseLastResponse
}

// NewClient constructs a validated GitHub API client.
func NewClient(cfg config.GitHubConfig, opts ...Option) (*Client, error) {
	if cfg.AppID <= 0 {
		return nil, contract.NewRefusal(contract.RefusalConfigInvalid, "forge.github.app_id must be positive")
	}
	if cfg.InstallationID <= 0 {
		return nil, contract.NewRefusal(contract.RefusalConfigInvalid, "forge.github.installation_id must be positive")
	}
	if !identityRe.MatchString(cfg.Identity) {
		return nil, contract.NewRefusal(contract.RefusalAppIdentityInvalid, fmt.Sprintf("forge.github.identity %q is invalid", cfg.Identity))
	}

	apiBase := cfg.APIBaseURL
	if apiBase == "" {
		apiBase = defaultAPIBaseURL
	}
	parsedBase, err := validateEndpointURL(apiBase, true)
	if err != nil {
		return nil, err
	}
	apiBase = strings.TrimRight(apiBase, "/")

	c := &Client{
		cfg:           cfg,
		apiBaseURL:    apiBase,
		apiBaseParsed: parsedBase,
		httpClient: &http.Client{
			Timeout:       defaultHTTPTimeout,
			CheckRedirect: refuseRedirect,
		},
		now:              time.Now,
		tokenReuseMargin: defaultTokenReuseMargin,
		maxTarballBytes:  forge.TarballLimit,
		maxDiffBytes:     defaultMaxDiffBytes,
		cmdTimeout:       defaultCmdTimeout,
		maxPages:         defaultMaxPages,
		redactor:         newRedactor(),
		tokenCache:       make(map[string]cachedToken),
	}
	for _, opt := range opts {
		if opt != nil {
			opt(c)
		}
	}
	return c, nil
}

// GetIdentity returns the verified GitHub App bot identity after fetching and
// caching GET /app and checking review permissions.
func (c *Client) GetIdentity(ctx context.Context) (string, error) {
	identity, perms, err := c.ensureApp(ctx)
	if err != nil {
		return "", err
	}
	if err := validateAppPermissions(perms, ReviewTokenPermissions()); err != nil {
		return "", err
	}
	return identity, nil
}

// InstallationToken returns a cached or freshly minted downscoped installation
// token for perms. It refuses overscoped requests before sending and refuses
// overscoped responses without caching them.
func (c *Client) InstallationToken(ctx context.Context, perms map[string]string) (string, error) {
	reqPerms := maps.Clone(perms)
	if err := validateRequestedPermissions(reqPerms); err != nil {
		return "", err
	}

	_, appPerms, err := c.ensureApp(ctx)
	if err != nil {
		return "", err
	}
	if err := validateAppPermissions(appPerms, reqPerms); err != nil {
		return "", err
	}

	cacheKey := canonicalPermissionsKey(c.cfg.AppID, c.cfg.InstallationID, reqPerms)

	c.tokenMu.Lock()
	defer c.tokenMu.Unlock()

	if entry, ok := c.tokenCache[cacheKey]; ok {
		if c.now().Add(c.tokenReuseMargin).Before(entry.expiresAt) {
			return entry.token, nil
		}
		delete(c.tokenCache, cacheKey)
	}

	jwt, err := c.mintAppJWT(ctx)
	if err != nil {
		return "", err
	}

	bodyBytes, err := contract.MarshalDeterministicJSON(struct {
		Permissions map[string]string `json:"permissions"`
	}{
		Permissions: reqPerms,
	})
	if err != nil {
		return "", contract.WrapRefusal(contract.RefusalAppTokenUnavailable, "encode installation token request", err)
	}

	endpoint := fmt.Sprintf("%s/app/installations/%d/access_tokens", c.apiBaseURL, c.cfg.InstallationID)
	req, err := c.newRequest(ctx, http.MethodPost, endpoint, bytes.NewReader(bodyBytes), jwt, "application/vnd.github+json")
	if err != nil {
		return "", err
	}
	req.Header.Set("Content-Type", "application/json")

	raw, status, headers, err := c.doAPI(ctx, req, defaultMaxAPIBodyBytes)
	if err != nil {
		return "", err
	}
	if status < 200 || status >= 300 {
		return "", c.classifyHTTPError(status, headers, raw, contract.RefusalAppTokenRefused, contract.RefusalAppTokenUnavailable, "mint installation token")
	}

	var resp struct {
		Token       string            `json:"token"`
		ExpiresAt   string            `json:"expires_at"`
		Permissions map[string]string `json:"permissions"`
	}
	if err := json.Unmarshal(raw, &resp); err != nil {
		return "", contract.NewRefusal(contract.RefusalAppTokenInvalid, "invalid JSON in installation token response")
	}
	if resp.Token != "" {
		c.redactor.addEphemeral(resp.Token)
	}
	if strings.TrimSpace(resp.Token) == "" {
		return "", contract.NewRefusal(contract.RefusalAppTokenInvalid, "installation token response missing token")
	}
	expiresAt, err := time.Parse(time.RFC3339, resp.ExpiresAt)
	if err != nil {
		return "", contract.NewRefusal(contract.RefusalAppTokenInvalid, "installation token response has invalid expires_at")
	}
	if !expiresAt.After(c.now()) {
		return "", contract.NewRefusal(contract.RefusalAppTokenInvalid, "installation token response is already expired")
	}
	if err := validateGrantedPermissions(reqPerms, resp.Permissions); err != nil {
		return "", err
	}

	c.tokenCache[cacheKey] = cachedToken{
		token:     resp.Token,
		expiresAt: expiresAt,
	}
	return resp.Token, nil
}

func (c *Client) ensureApp(ctx context.Context) (string, map[string]string, error) {
	c.appMu.Lock()
	defer c.appMu.Unlock()

	if c.appLoaded {
		return c.appIdentity, c.appPermissions, nil
	}

	if c.privateKey == nil {
		pemBytes, err := loadPrivateKey(ctx, c.cfg, c.cmdTimeout, c.redactor)
		if err != nil {
			return "", nil, err
		}
		c.redactor.add(string(pemBytes))
		key, err := parseRSAPrivateKey(pemBytes)
		clear(pemBytes)
		if err != nil {
			return "", nil, err
		}
		c.privateKey = key
	}

	jwt, err := signAppJWT(c.cfg.AppID, c.privateKey, c.now())
	if err != nil {
		return "", nil, err
	}
	c.redactor.addEphemeral(jwt)

	endpoint := c.apiBaseURL + "/app"
	req, err := c.newRequest(ctx, http.MethodGet, endpoint, nil, jwt, "application/vnd.github+json")
	if err != nil {
		return "", nil, err
	}

	raw, status, headers, err := c.doAPI(ctx, req, defaultMaxAPIBodyBytes)
	if err != nil {
		return "", nil, err
	}
	if status < 200 || status >= 300 {
		return "", nil, c.classifyHTTPError(status, headers, raw, contract.RefusalAppIdentityUnavailable, contract.RefusalAppIdentityUnavailable, "fetch GitHub App identity")
	}

	var resp struct {
		ID          int64             `json:"id"`
		Slug        string            `json:"slug"`
		Permissions map[string]string `json:"permissions"`
	}
	if err := json.Unmarshal(raw, &resp); err != nil {
		return "", nil, contract.NewRefusal(contract.RefusalAppIdentityInvalid, "invalid JSON in GET /app response")
	}
	if resp.ID != 0 && resp.ID != c.cfg.AppID {
		return "", nil, contract.NewRefusal(contract.RefusalAppIdentityMismatch, fmt.Sprintf("authenticated GitHub App ID %d does not match configured %d", resp.ID, c.cfg.AppID))
	}
	if !appSlugRe.MatchString(resp.Slug) {
		return "", nil, contract.NewRefusal(contract.RefusalAppIdentityInvalid, "GET /app returned invalid or empty slug")
	}
	actualIdentity := resp.Slug + "[bot]"
	if !strings.EqualFold(actualIdentity, c.cfg.Identity) {
		return "", nil, contract.NewRefusal(contract.RefusalAppIdentityMismatch, fmt.Sprintf("authenticated identity %q does not match configured %q", actualIdentity, c.cfg.Identity))
	}
	if len(resp.Permissions) == 0 {
		return "", nil, contract.NewRefusal(contract.RefusalAppPermissionMissing, "GET /app response did not report any permissions")
	}

	c.appIdentity = actualIdentity
	c.appPermissions = maps.Clone(resp.Permissions)
	c.appLoaded = true
	return c.appIdentity, c.appPermissions, nil
}

func (c *Client) mintAppJWT(ctx context.Context) (string, error) {
	c.appMu.Lock()
	key := c.privateKey
	c.appMu.Unlock()
	if key == nil {
		if _, _, err := c.ensureApp(ctx); err != nil {
			return "", err
		}
		c.appMu.Lock()
		key = c.privateKey
		c.appMu.Unlock()
	}
	jwt, err := signAppJWT(c.cfg.AppID, key, c.now())
	if err != nil {
		return "", err
	}
	c.redactor.addEphemeral(jwt)
	return jwt, nil
}

// GetPullRequest fetches metadata for a pull request.
func (c *Client) GetPullRequest(ctx context.Context, repo string, number int) (*forge.PullRequest, error) {
	owner, name, err := validateRepo(repo)
	if err != nil {
		return nil, err
	}
	if number <= 0 {
		return nil, contract.NewRefusal(contract.RefusalArgumentInvalid, "pull request number must be positive")
	}

	token, err := c.InstallationToken(ctx, ReviewTokenPermissions())
	if err != nil {
		return nil, err
	}

	endpoint := fmt.Sprintf("%s/repos/%s/%s/pulls/%d", c.apiBaseURL, url.PathEscape(owner), url.PathEscape(name), number)
	req, err := c.newRequest(ctx, http.MethodGet, endpoint, nil, token, "application/vnd.github+json")
	if err != nil {
		return nil, err
	}

	raw, status, headers, err := c.doAPI(ctx, req, defaultMaxAPIBodyBytes)
	if err != nil {
		return nil, err
	}
	if status < 200 || status >= 300 {
		return nil, c.classifyHTTPError(status, headers, raw, contract.RefusalForgeError, contract.RefusalForgeError, "get pull request")
	}

	var resp struct {
		Number         int    `json:"number"`
		NodeID         string `json:"node_id"`
		State          string `json:"state"`
		Draft          bool   `json:"draft"`
		Mergeable      *bool  `json:"mergeable"`
		MergeableState string `json:"mergeable_state"`
		Title          string `json:"title"`
		Body           string `json:"body"`
		HTMLURL        string `json:"html_url"`
		CreatedAt      string `json:"created_at"`
		UpdatedAt      string `json:"updated_at"`
		User           struct {
			Login string `json:"login"`
		} `json:"user"`
		Base struct {
			Ref  string `json:"ref"`
			SHA  string `json:"sha"`
			Repo struct {
				FullName string `json:"full_name"`
			} `json:"repo"`
		} `json:"base"`
		Head struct {
			Ref  string `json:"ref"`
			SHA  string `json:"sha"`
			Repo struct {
				FullName string `json:"full_name"`
			} `json:"repo"`
		} `json:"head"`
	}
	if err := json.Unmarshal(raw, &resp); err != nil {
		return nil, contract.NewRefusal(contract.RefusalForgeInvalidJSON, "invalid JSON in pull request response")
	}

	baseSHA, err := validateCommitSHA(resp.Base.SHA, "pull request base SHA")
	if err != nil {
		return nil, err
	}
	headSHA, err := validateCommitSHA(resp.Head.SHA, "pull request head SHA")
	if err != nil {
		return nil, err
	}
	canonRepo := owner + "/" + name
	isFork := resp.Head.Repo.FullName == "" || !strings.EqualFold(resp.Head.Repo.FullName, resp.Base.Repo.FullName)
	var mergeable *bool
	if resp.Mergeable != nil {
		m := *resp.Mergeable
		mergeable = &m
	}

	return &forge.PullRequest{
		Number:           resp.Number,
		Repository:       canonRepo,
		NodeID:           resp.NodeID,
		Author:           resp.User.Login,
		BaseRef:          resp.Base.Ref,
		BaseSHA:          baseSHA,
		HeadRef:          resp.Head.Ref,
		HeadSHA:          headSHA,
		BaseRepoFullName: resp.Base.Repo.FullName,
		HeadRepoFullName: resp.Head.Repo.FullName,
		IsFork:           isFork,
		State:            resp.State,
		Draft:            resp.Draft,
		Mergeable:        mergeable,
		MergeableState:   strings.ToLower(strings.TrimSpace(resp.MergeableState)),
		Title:            resp.Title,
		Body:             resp.Body,
		HTMLURL:          resp.HTMLURL,
		CreatedAt:        resp.CreatedAt,
		UpdatedAt:        resp.UpdatedAt,
	}, nil
}

// ListReviews returns paginated pull-request reviews capped at maxPages x 100.
func (c *Client) ListReviews(ctx context.Context, repo string, number int) ([]forge.ReviewRecord, error) {
	owner, name, err := validateRepo(repo)
	if err != nil {
		return nil, err
	}
	if number <= 0 {
		return nil, contract.NewRefusal(contract.RefusalArgumentInvalid, "pull request number must be positive")
	}

	token, err := c.InstallationToken(ctx, ReviewTokenPermissions())
	if err != nil {
		return nil, err
	}

	type rawReview struct {
		ID          int64  `json:"id"`
		NodeID      string `json:"node_id"`
		State       string `json:"state"`
		Body        string `json:"body"`
		CommitID    string `json:"commit_id"`
		SubmittedAt string `json:"submitted_at"`
		HTMLURL     string `json:"html_url"`
		User        struct {
			Login string `json:"login"`
		} `json:"user"`
	}

	var results []forge.ReviewRecord
	path := fmt.Sprintf("/repos/%s/%s/pulls/%d/reviews", url.PathEscape(owner), url.PathEscape(name), number)
	err = c.paginate(ctx, path, token, "list reviews", func(pageRaw []byte) (int, error) {
		var page []rawReview
		if err := json.Unmarshal(pageRaw, &page); err != nil {
			return 0, contract.NewRefusal(contract.RefusalForgeInvalidJSON, "invalid JSON in pull request reviews response")
		}
		for _, item := range page {
			results = append(results, forge.ReviewRecord{
				ID:          item.ID,
				NodeID:      item.NodeID,
				Author:      item.User.Login,
				State:       item.State,
				Body:        item.Body,
				CommitID:    item.CommitID,
				SubmittedAt: item.SubmittedAt,
				HTMLURL:     item.HTMLURL,
			})
		}
		return len(page), nil
	})
	if err != nil {
		return nil, err
	}
	return results, nil
}

// ListIssueComments returns paginated conversation comments on a pull request.
func (c *Client) ListIssueComments(ctx context.Context, repo string, number int) ([]forge.CommentRecord, error) {
	path, token, err := c.prepareCommentList(ctx, repo, number, "issues")
	if err != nil {
		return nil, err
	}
	return c.listComments(ctx, path, token, "list issue comments")
}

// ListReviewComments returns paginated inline review comments on a pull request.
func (c *Client) ListReviewComments(ctx context.Context, repo string, number int) ([]forge.CommentRecord, error) {
	path, token, err := c.prepareCommentList(ctx, repo, number, "pulls")
	if err != nil {
		return nil, err
	}
	return c.listComments(ctx, path, token, "list review comments")
}

func (c *Client) prepareCommentList(ctx context.Context, repo string, number int, scope string) (string, string, error) {
	owner, name, err := validateRepo(repo)
	if err != nil {
		return "", "", err
	}
	if number <= 0 {
		return "", "", contract.NewRefusal(contract.RefusalArgumentInvalid, "pull request number must be positive")
	}
	perms := ReviewTokenPermissions()
	if scope == "issues" {
		perms = IssueCommentReadPermissions()
	}
	token, err := c.InstallationToken(ctx, perms)
	if err != nil {
		return "", "", err
	}
	path := fmt.Sprintf("/repos/%s/%s/%s/%d/comments", url.PathEscape(owner), url.PathEscape(name), scope, number)
	return path, token, nil
}

func (c *Client) listComments(ctx context.Context, path, token, op string) ([]forge.CommentRecord, error) {
	type rawComment struct {
		ID        int64  `json:"id"`
		NodeID    string `json:"node_id"`
		Body      string `json:"body"`
		CreatedAt string `json:"created_at"`
		UpdatedAt string `json:"updated_at"`
		HTMLURL   string `json:"html_url"`
		User      struct {
			Login string `json:"login"`
		} `json:"user"`
	}

	var results []forge.CommentRecord
	err := c.paginate(ctx, path, token, op, func(pageRaw []byte) (int, error) {
		var page []rawComment
		if err := json.Unmarshal(pageRaw, &page); err != nil {
			return 0, contract.NewRefusal(contract.RefusalForgeInvalidJSON, fmt.Sprintf("invalid JSON in %s response", op))
		}
		for _, item := range page {
			results = append(results, forge.CommentRecord{
				ID:        item.ID,
				NodeID:    item.NodeID,
				Author:    item.User.Login,
				Body:      item.Body,
				CreatedAt: item.CreatedAt,
				UpdatedAt: item.UpdatedAt,
				HTMLURL:   item.HTMLURL,
			})
		}
		return len(page), nil
	})
	if err != nil {
		return nil, err
	}
	return results, nil
}

func (c *Client) paginate(ctx context.Context, path, token, op string, decode func([]byte) (int, error)) error {
	for page := 1; page <= c.maxPages; page++ {
		endpoint := fmt.Sprintf("%s%s?per_page=%d&page=%d", c.apiBaseURL, path, defaultPageSize, page)
		req, err := c.newRequest(ctx, http.MethodGet, endpoint, nil, token, "application/vnd.github+json")
		if err != nil {
			return err
		}
		raw, status, headers, err := c.doAPI(ctx, req, defaultMaxAPIBodyBytes)
		if err != nil {
			return err
		}
		if status < 200 || status >= 300 {
			return c.classifyHTTPError(status, headers, raw, contract.RefusalForgeError, contract.RefusalForgeError, op)
		}
		count, err := decode(raw)
		if err != nil {
			return err
		}
		hasNext := hasNextPageLink(headers.Get("Link"))
		if page == c.maxPages && (count >= defaultPageSize || hasNext) {
			return contract.NewRefusal(contract.RefusalHistoryUnreadable, fmt.Sprintf("%s exceeded %d-page limit (%d items per page)", op, c.maxPages, defaultPageSize))
		}
		if count < defaultPageSize && !hasNext {
			return nil
		}
	}
	return contract.NewRefusal(contract.RefusalHistoryUnreadable, fmt.Sprintf("%s exceeded %d-page limit", op, c.maxPages))
}

// CompareDiff fetches SHA-addressed compare metadata and diff bytes via
// GET /repos/{owner}/{repo}/compare/{base}...{head}, verifying ancestry via
// merge_base_commit.sha and enforcing maxBytes.
func (c *Client) CompareDiff(ctx context.Context, repo, baseSHA, headSHA string, maxBytes int64) (*forge.CompareResult, error) {
	owner, name, err := validateRepo(repo)
	if err != nil {
		return nil, err
	}
	baseSHA, err = validateCommitSHA(baseSHA, "base SHA")
	if err != nil {
		return nil, err
	}
	headSHA, err = validateCommitSHA(headSHA, "head SHA")
	if err != nil {
		return nil, err
	}
	if maxBytes <= 0 {
		maxBytes = c.maxDiffBytes
	}

	token, err := c.InstallationToken(ctx, ReviewTokenPermissions())
	if err != nil {
		return nil, err
	}

	endpoint := fmt.Sprintf("%s/repos/%s/%s/compare/%s...%s", c.apiBaseURL, url.PathEscape(owner), url.PathEscape(name), baseSHA, headSHA)

	metaReq, err := c.newRequest(ctx, http.MethodGet, endpoint, nil, token, "application/vnd.github+json")
	if err != nil {
		return nil, err
	}
	metaRaw, metaStatus, metaHeaders, err := c.doAPI(ctx, metaReq, defaultMaxAPIBodyBytes)
	if err != nil {
		return nil, err
	}
	if metaStatus < 200 || metaStatus >= 300 {
		err := c.classifyHTTPError(metaStatus, metaHeaders, metaRaw, contract.RefusalForgeError, contract.RefusalForgeError, "compare commits")
		if metaStatus == http.StatusNotFound || metaStatus == http.StatusUnprocessableEntity {
			if ref, ok := errors.AsType[*contract.RefusalError](err); ok {
				return nil, contract.WrapRefusal(ref.Code, ref.Detail, forge.ErrCompareNotAncestor)
			}
		}
		return nil, err
	}

	var meta struct {
		Status       string `json:"status"`
		AheadBy      int    `json:"ahead_by"`
		BehindBy     int    `json:"behind_by"`
		TotalCommits int    `json:"total_commits"`
		BaseCommit   struct {
			SHA string `json:"sha"`
		} `json:"base_commit"`
		MergeBaseCommit struct {
			SHA string `json:"sha"`
		} `json:"merge_base_commit"`
		Commits []struct {
			SHA string `json:"sha"`
		} `json:"commits"`
		Files []struct {
			Filename         string `json:"filename"`
			PreviousFilename string `json:"previous_filename"`
		} `json:"files"`
	}
	if err := json.Unmarshal(metaRaw, &meta); err != nil {
		return nil, contract.NewRefusal(contract.RefusalForgeInvalidJSON, "invalid JSON in compare metadata response")
	}

	if meta.BaseCommit.SHA != "" && !strings.EqualFold(meta.BaseCommit.SHA, baseSHA) {
		return nil, contract.NewRefusal(contract.RefusalBaseMismatch, fmt.Sprintf("compare base_commit %s does not match expected %s", meta.BaseCommit.SHA, baseSHA))
	}
	if meta.MergeBaseCommit.SHA == "" {
		return nil, contract.NewRefusal(contract.RefusalBaseMismatch, "compare response missing merge_base_commit.sha")
	}
	if !strings.EqualFold(meta.MergeBaseCommit.SHA, baseSHA) {
		return nil, contract.WrapRefusal(contract.RefusalBaseMismatch, fmt.Sprintf("merge base %s does not match expected base %s", meta.MergeBaseCommit.SHA, baseSHA), forge.ErrCompareNotAncestor)
	}
	if meta.Status == "identical" && baseSHA != headSHA {
		return nil, contract.NewRefusal(contract.RefusalHeadMismatch, "compare reported identical for distinct base and head SHAs")
	}
	if len(meta.Commits) > 0 && meta.TotalCommits <= len(meta.Commits) {
		lastSHA := meta.Commits[len(meta.Commits)-1].SHA
		if lastSHA != "" && !strings.EqualFold(lastSHA, headSHA) {
			return nil, contract.NewRefusal(contract.RefusalHeadMismatch, fmt.Sprintf("compare head commit %s does not match expected %s", lastSHA, headSHA))
		}
	}

	diffReq, err := c.newRequest(ctx, http.MethodGet, endpoint, nil, token, "application/vnd.github.diff")
	if err != nil {
		return nil, err
	}
	diffBytes, diffStatus, diffHeaders, err := c.doAPI(ctx, diffReq, maxBytes)
	if err != nil {
		return nil, err
	}
	if diffStatus < 200 || diffStatus >= 300 {
		return nil, c.classifyHTTPError(diffStatus, diffHeaders, diffBytes, contract.RefusalForgeError, contract.RefusalForgeError, "fetch compare diff")
	}

	diffPaths, parseErr := parseDiffChangedPaths(diffBytes)
	if len(meta.Files) >= githubCompareFilesCap {
		if parseErr != nil {
			return nil, contract.WrapRefusal(contract.RefusalHistoryUnreadable, "compare metadata hit 300-file cap and compare diff paths could not be parsed", parseErr)
		}
		if len(diffBytes) > 0 && len(diffPaths) == 0 {
			return nil, contract.NewRefusal(contract.RefusalHistoryUnreadable, "compare metadata hit 300-file cap and compare diff yielded no paths")
		}
		if len(diffPaths) < len(meta.Files) {
			return nil, contract.NewRefusal(contract.RefusalHistoryUnreadable, "compare metadata hit 300-file cap and compare diff parsing was incomplete")
		}
	}

	pathSet := make(map[string]struct{}, len(meta.Files)+len(diffPaths))
	for _, f := range meta.Files {
		if f.Filename != "" {
			pathSet[f.Filename] = struct{}{}
		}
		if f.PreviousFilename != "" {
			pathSet[f.PreviousFilename] = struct{}{}
		}
	}
	for _, p := range diffPaths {
		if p != "" {
			pathSet[p] = struct{}{}
		}
	}
	changedPaths := slices.Sorted(maps.Keys(pathSet))
	digest := sha256.Sum256(diffBytes)

	return &forge.CompareResult{
		Status:       meta.Status,
		MergeBaseSHA: strings.ToLower(meta.MergeBaseCommit.SHA),
		BaseSHA:      baseSHA,
		HeadSHA:      headSHA,
		AheadBy:      meta.AheadBy,
		BehindBy:     meta.BehindBy,
		TotalCommits: meta.TotalCommits,
		Diff:         diffBytes,
		DiffSHA256:   hex.EncodeToString(digest[:]),
		DiffBytes:    int64(len(diffBytes)),
		ChangedPaths: changedPaths,
	}, nil
}

// DownloadTarball streams the compressed tarball for an exact commit SHA into
// dst, enforcing maxBytes (default 64 MiB) and allowing at most one validated
// https:// or loopback redirect with Authorization stripped cross-origin.
func (c *Client) DownloadTarball(ctx context.Context, repo, ref string, maxBytes int64, dst io.Writer) (int64, error) {
	owner, name, err := validateRepo(repo)
	if err != nil {
		return 0, err
	}
	sha, err := validateCommitSHA(ref, "tarball ref SHA")
	if err != nil {
		return 0, err
	}
	if dst == nil {
		return 0, contract.NewRefusal(contract.RefusalArgumentInvalid, "tarball destination writer must not be nil")
	}
	if maxBytes <= 0 {
		maxBytes = c.maxTarballBytes
	}

	token, err := c.InstallationToken(ctx, ReviewTokenPermissions())
	if err != nil {
		return 0, err
	}

	endpoint := fmt.Sprintf("%s/repos/%s/%s/tarball/%s", c.apiBaseURL, url.PathEscape(owner), url.PathEscape(name), sha)
	firstReq, err := c.newRequest(ctx, http.MethodGet, endpoint, nil, token, "application/vnd.github+json")
	if err != nil {
		return 0, err
	}

	resp, err := c.doRaw(ctx, firstReq)
	if err != nil {
		return 0, err
	}
	defer func() {
		if resp != nil {
			_ = resp.Body.Close()
		}
	}()

	if isRedirectStatus(resp.StatusCode) {
		location := resp.Header.Get("Location")
		_ = resp.Body.Close()
		resp = nil
		if strings.TrimSpace(location) == "" {
			return 0, contract.NewRefusal(contract.RefusalForgeError, "tarball redirect missing Location header")
		}
		targetURL, err := firstReq.URL.Parse(location)
		if err != nil {
			return 0, contract.NewRefusal(contract.RefusalForgeError, "tarball redirect URL is invalid")
		}
		allowLoopbackHTTP := strings.EqualFold(c.apiBaseParsed.Scheme, "http") && isLoopbackHost(c.apiBaseParsed.Hostname())
		if _, err := validateEndpointURL(targetURL.String(), allowLoopbackHTTP); err != nil {
			return 0, contract.WrapRefusal(contract.RefusalForgeError, "tarball redirect target rejected", err)
		}

		nextReq, err := http.NewRequestWithContext(ctx, http.MethodGet, targetURL.String(), nil)
		if err != nil {
			return 0, contract.NewRefusal(contract.RefusalForgeError, "build tarball redirect request")
		}
		nextReq.Header.Set("User-Agent", userAgentHeader)
		if sameOrigin(firstReq.URL, targetURL) {
			nextReq.Header.Set("Authorization", "Bearer "+token)
			nextReq.Header.Set("Accept", "application/vnd.github+json")
			nextReq.Header.Set("X-GitHub-Api-Version", githubAPIVersion)
		} else {
			nextReq.Header.Set("Accept", "*/*")
		}

		resp, err = c.doRaw(ctx, nextReq)
		if err != nil {
			return 0, err
		}
		if isRedirectStatus(resp.StatusCode) {
			return 0, contract.NewRefusal(contract.RefusalForgeError, "tarball download exceeded single redirect limit")
		}
	}

	if resp.StatusCode != http.StatusOK {
		errRaw, _, _ := readBounded(resp.Body, defaultMaxErrorBodyBytes)
		return 0, c.classifyHTTPError(resp.StatusCode, resp.Header, errRaw, contract.RefusalForgeError, contract.RefusalForgeError, "download tarball")
	}

	n, err := copyBounded(dst, resp.Body, maxBytes)
	if err != nil {
		if errors.Is(err, errOutputLimitExceeded) {
			return n, contract.NewRefusal(contract.RefusalDiffTooLarge, fmt.Sprintf("tarball exceeds %d-byte limit", maxBytes))
		}
		return n, c.mapTransportError(ctx, err, "read tarball stream")
	}
	return n, nil
}

const reviewEvidenceQuery = `query($id: ID!) {
  node(id: $id) {
    __typename
    ... on PullRequestReview {
      id
      submittedAt
      updatedAt
      lastEditedAt
      pullRequest {
        timelineItems(last: 100, itemTypes: [BASE_REF_CHANGED_EVENT, AUTOMATIC_BASE_CHANGE_SUCCEEDED_EVENT]) {
          totalCount
          pageInfo {
            hasPreviousPage
          }
          nodes {
            __typename
            ... on BaseRefChangedEvent {
              createdAt
              previousRefName
              currentRefName
            }
            ... on AutomaticBaseChangeSucceededEvent {
              createdAt
              oldBase
              newBase
            }
          }
        }
      }
    }
  }
}`

// GetReviewEvidence fetches edit timestamps and base-ref change timeline events
// for a pull-request review GraphQL node ID.
func (c *Client) GetReviewEvidence(ctx context.Context, nodeID string) (*forge.ReviewEvidence, error) {
	if strings.TrimSpace(nodeID) == "" {
		return nil, contract.NewRefusal(contract.RefusalArgumentInvalid, "review node ID must not be empty")
	}

	token, err := c.InstallationToken(ctx, ReviewTokenPermissions())
	if err != nil {
		return nil, err
	}

	payload, err := contract.MarshalDeterministicJSON(struct {
		Query     string            `json:"query"`
		Variables map[string]string `json:"variables"`
	}{
		Query:     reviewEvidenceQuery,
		Variables: map[string]string{"id": nodeID},
	})
	if err != nil {
		return nil, contract.WrapRefusal(contract.RefusalForgeError, "encode GraphQL query", err)
	}

	req, err := c.newRequest(ctx, http.MethodPost, c.graphQLURL(), bytes.NewReader(payload), token, "application/vnd.github+json")
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")

	raw, status, headers, err := c.doAPI(ctx, req, defaultMaxAPIBodyBytes)
	if err != nil {
		return nil, err
	}
	if status < 200 || status >= 300 {
		return nil, c.classifyHTTPError(status, headers, raw, contract.RefusalForgeError, contract.RefusalForgeError, "GraphQL review evidence")
	}

	var resp struct {
		Errors []struct {
			Type    string `json:"type"`
			Message string `json:"message"`
		} `json:"errors"`
		Data struct {
			Node *struct {
				TypeName     string `json:"__typename"`
				ID           string `json:"id"`
				SubmittedAt  string `json:"submittedAt"`
				UpdatedAt    string `json:"updatedAt"`
				LastEditedAt string `json:"lastEditedAt"`
				PullRequest  *struct {
					TimelineItems struct {
						TotalCount int `json:"totalCount"`
						PageInfo   struct {
							HasPreviousPage bool `json:"hasPreviousPage"`
						} `json:"pageInfo"`
						Nodes []struct {
							TypeName        string `json:"__typename"`
							CreatedAt       string `json:"createdAt"`
							PreviousRefName string `json:"previousRefName"`
							CurrentRefName  string `json:"currentRefName"`
							OldBase         string `json:"oldBase"`
							NewBase         string `json:"newBase"`
						} `json:"nodes"`
					} `json:"timelineItems"`
				} `json:"pullRequest"`
			} `json:"node"`
		} `json:"data"`
	}
	if err := json.Unmarshal(raw, &resp); err != nil {
		return nil, contract.NewRefusal(contract.RefusalForgeInvalidJSON, "invalid JSON in GraphQL review evidence response")
	}

	if len(resp.Errors) > 0 {
		for _, gerr := range resp.Errors {
			if strings.EqualFold(gerr.Type, "RATE_LIMITED") || containsRateLimitText(gerr.Message) {
				return nil, contract.NewRefusal(contract.RefusalForgeRateLimited, c.redactor.sanitize(gerr.Message))
			}
		}
		return nil, contract.NewRefusal(contract.RefusalForgeError, "GraphQL error: "+c.redactor.sanitize(resp.Errors[0].Message))
	}

	if resp.Data.Node == nil {
		return nil, contract.NewRefusal(contract.RefusalForgeError, "GraphQL review node not found")
	}
	if resp.Data.Node.TypeName != "PullRequestReview" {
		return nil, contract.NewRefusal(contract.RefusalForgeError, fmt.Sprintf("unexpected GraphQL node type %q", resp.Data.Node.TypeName))
	}

	ev := &forge.ReviewEvidence{
		NodeID:       resp.Data.Node.ID,
		SubmittedAt:  resp.Data.Node.SubmittedAt,
		UpdatedAt:    resp.Data.Node.UpdatedAt,
		LastEditedAt: resp.Data.Node.LastEditedAt,
	}
	if ev.NodeID == "" {
		ev.NodeID = nodeID
	}

	if resp.Data.Node.PullRequest != nil {
		tl := resp.Data.Node.PullRequest.TimelineItems
		if tl.PageInfo.HasPreviousPage || tl.TotalCount > len(tl.Nodes) {
			return nil, contract.NewRefusal(contract.RefusalHistoryUnreadable, "base-ref timeline events exceeded page limit")
		}
		for _, node := range tl.Nodes {
			switch node.TypeName {
			case "BaseRefChangedEvent":
				ev.BaseRefEvents = append(ev.BaseRefEvents, forge.BaseRefEvent{
					Type:            node.TypeName,
					CreatedAt:       node.CreatedAt,
					PreviousRefName: node.PreviousRefName,
					CurrentRefName:  node.CurrentRefName,
				})
			case "AutomaticBaseChangeSucceededEvent":
				ev.BaseRefEvents = append(ev.BaseRefEvents, forge.BaseRefEvent{
					Type:            node.TypeName,
					CreatedAt:       node.CreatedAt,
					PreviousRefName: node.OldBase,
					CurrentRefName:  node.NewBase,
				})
			}
		}
		ev.BaseRefChanged = len(ev.BaseRefEvents) > 0
	}
	return ev, nil
}

// PostReview submits a SHA-anchored pull-request review.
func (c *Client) PostReview(ctx context.Context, req forge.PostReviewRequest) (*contract.PostedReview, error) {
	owner, name, err := validateRepo(req.Repository)
	if err != nil {
		return nil, err
	}
	if req.PullRequest <= 0 {
		return nil, contract.NewRefusal(contract.RefusalArgumentInvalid, "pull request number must be positive")
	}
	commitSHA, err := validateCommitSHA(req.CommitID, "review commit ID")
	if err != nil {
		return nil, err
	}
	switch req.Event {
	case "APPROVE", "REQUEST_CHANGES", "COMMENT":
	default:
		return nil, contract.NewRefusal(contract.RefusalArgumentInvalid, fmt.Sprintf("invalid review event %q", req.Event))
	}
	if req.Event != "APPROVE" && strings.TrimSpace(req.Body) == "" {
		return nil, contract.NewRefusal(contract.RefusalArgumentInvalid, "review body is required for non-APPROVE events")
	}

	token, err := c.InstallationToken(ctx, ReviewTokenPermissions())
	if err != nil {
		return nil, err
	}

	payload, err := contract.MarshalDeterministicJSON(struct {
		CommitID string `json:"commit_id"`
		Event    string `json:"event"`
		Body     string `json:"body"`
	}{
		CommitID: commitSHA,
		Event:    req.Event,
		Body:     req.Body,
	})
	if err != nil {
		return nil, contract.WrapRefusal(contract.RefusalForgeError, "encode review payload", err)
	}

	endpoint := fmt.Sprintf("%s/repos/%s/%s/pulls/%d/reviews", c.apiBaseURL, url.PathEscape(owner), url.PathEscape(name), req.PullRequest)
	httpReq, err := c.newRequest(ctx, http.MethodPost, endpoint, bytes.NewReader(payload), token, "application/vnd.github+json")
	if err != nil {
		return nil, err
	}
	httpReq.Header.Set("Content-Type", "application/json")

	raw, status, headers, err := c.doAPI(ctx, httpReq, defaultMaxAPIBodyBytes)
	if err != nil {
		return nil, err
	}
	if status < 200 || status >= 300 {
		return nil, c.classifyHTTPError(status, headers, raw, contract.RefusalForgeError, contract.RefusalForgeError, "post review")
	}

	var resp struct {
		ID      int64  `json:"id"`
		HTMLURL string `json:"html_url"`
		State   string `json:"state"`
	}
	if err := json.Unmarshal(raw, &resp); err != nil {
		return nil, contract.NewRefusal(contract.RefusalForgeInvalidJSON, "invalid JSON in post review response")
	}
	event := resp.State
	if event == "" {
		event = req.Event
	}
	return &contract.PostedReview{
		Kind:  "review",
		ID:    strconv.FormatInt(resp.ID, 10),
		URL:   resp.HTMLURL,
		Event: event,
	}, nil
}

// PostComment submits a conversation comment on a pull request.
func (c *Client) PostComment(ctx context.Context, req forge.PostCommentRequest) (*contract.PostedReview, error) {
	owner, name, err := validateRepo(req.Repository)
	if err != nil {
		return nil, err
	}
	if req.PullRequest <= 0 {
		return nil, contract.NewRefusal(contract.RefusalArgumentInvalid, "pull request number must be positive")
	}
	if strings.TrimSpace(req.Body) == "" {
		return nil, contract.NewRefusal(contract.RefusalArgumentInvalid, "comment body must not be empty")
	}

	token, err := c.InstallationToken(ctx, IssueCommentWritePermissions())
	if err != nil {
		return nil, err
	}

	payload, err := contract.MarshalDeterministicJSON(struct {
		Body string `json:"body"`
	}{
		Body: req.Body,
	})
	if err != nil {
		return nil, contract.WrapRefusal(contract.RefusalForgeError, "encode comment payload", err)
	}

	endpoint := fmt.Sprintf("%s/repos/%s/%s/issues/%d/comments", c.apiBaseURL, url.PathEscape(owner), url.PathEscape(name), req.PullRequest)
	httpReq, err := c.newRequest(ctx, http.MethodPost, endpoint, bytes.NewReader(payload), token, "application/vnd.github+json")
	if err != nil {
		return nil, err
	}
	httpReq.Header.Set("Content-Type", "application/json")

	raw, status, headers, err := c.doAPI(ctx, httpReq, defaultMaxAPIBodyBytes)
	if err != nil {
		return nil, err
	}
	if status < 200 || status >= 300 {
		return nil, c.classifyHTTPError(status, headers, raw, contract.RefusalForgeError, contract.RefusalForgeError, "post comment")
	}

	var resp struct {
		ID      int64  `json:"id"`
		HTMLURL string `json:"html_url"`
	}
	if err := json.Unmarshal(raw, &resp); err != nil {
		return nil, contract.NewRefusal(contract.RefusalForgeInvalidJSON, "invalid JSON in post comment response")
	}
	return &contract.PostedReview{
		Kind: "comment",
		ID:   strconv.FormatInt(resp.ID, 10),
		URL:  resp.HTMLURL,
	}, nil
}

func (c *Client) graphQLURL() string {
	if strings.HasSuffix(c.apiBaseURL, "/api/v3") {
		return strings.TrimSuffix(c.apiBaseURL, "/v3") + "/graphql"
	}
	return c.apiBaseURL + "/graphql"
}

func (c *Client) newRequest(ctx context.Context, method, endpoint string, body io.Reader, bearer, accept string) (*http.Request, error) {
	req, err := http.NewRequestWithContext(ctx, method, endpoint, body)
	if err != nil {
		return nil, contract.NewRefusal(contract.RefusalForgeError, "build HTTP request: "+c.redactor.sanitize(err.Error()))
	}
	req.Header.Set("Accept", accept)
	req.Header.Set("User-Agent", userAgentHeader)
	req.Header.Set("X-GitHub-Api-Version", githubAPIVersion)
	if bearer != "" {
		req.Header.Set("Authorization", "Bearer "+bearer)
	}
	return req, nil
}

func (c *Client) doRaw(ctx context.Context, req *http.Request) (*http.Response, error) {
	resp, err := c.httpClient.Do(req)
	if err != nil {
		return nil, c.mapTransportError(ctx, err, "HTTP request")
	}
	return resp, nil
}

func (c *Client) doAPI(ctx context.Context, req *http.Request, maxBytes int64) ([]byte, int, http.Header, error) {
	resp, err := c.doRaw(ctx, req)
	if err != nil {
		return nil, 0, nil, err
	}
	defer func() { _ = resp.Body.Close() }()

	if isRedirectStatus(resp.StatusCode) {
		return nil, 0, nil, contract.NewRefusal(contract.RefusalForgeError, fmt.Sprintf("unexpected HTTP %d redirect from forge API", resp.StatusCode))
	}

	limit := maxBytes
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		limit = defaultMaxErrorBodyBytes
	}
	body, overflow, err := readBounded(resp.Body, limit)
	if err != nil {
		return nil, 0, nil, c.mapTransportError(ctx, err, "read HTTP response")
	}
	if overflow && resp.StatusCode >= 200 && resp.StatusCode < 300 {
		if req.Header.Get("Accept") == "application/vnd.github.diff" {
			return nil, 0, nil, contract.NewRefusal(contract.RefusalDiffTooLarge, fmt.Sprintf("compare diff exceeds %d-byte limit", limit))
		}
		return nil, 0, nil, contract.NewRefusal(contract.RefusalForgeError, fmt.Sprintf("forge API response exceeds %d-byte limit", limit))
	}
	return body, resp.StatusCode, resp.Header, nil
}

func (c *Client) mapTransportError(ctx context.Context, err error, op string) error {
	if errors.Is(ctx.Err(), context.Canceled) || errors.Is(err, context.Canceled) {
		return contract.NewRefusal(contract.RefusalCancelled, fmt.Sprintf("%s canceled", op))
	}
	if errors.Is(ctx.Err(), context.DeadlineExceeded) || errors.Is(err, context.DeadlineExceeded) {
		return contract.NewRefusal(contract.RefusalForgeTimeout, fmt.Sprintf("%s timed out", op))
	}
	if nerr, ok := errors.AsType[net.Error](err); ok && nerr.Timeout() {
		return contract.NewRefusal(contract.RefusalForgeTimeout, fmt.Sprintf("%s timed out", op))
	}
	return contract.NewRefusal(contract.RefusalForgeError, fmt.Sprintf("%s failed: %s", op, c.redactor.sanitize(err.Error())))
}

func (c *Client) classifyHTTPError(status int, headers http.Header, body []byte, authCode, defaultCode contract.RefusalCode, op string) error {
	snippet := c.extractErrorSnippet(body)
	if status == http.StatusTooManyRequests || (status == http.StatusForbidden && isRateLimited(headers, body)) {
		if snippet != "" {
			return contract.NewRefusal(contract.RefusalForgeRateLimited, fmt.Sprintf("%s: HTTP %d: %s", op, status, snippet))
		}
		return contract.NewRefusal(contract.RefusalForgeRateLimited, fmt.Sprintf("%s: HTTP %d rate limited", op, status))
	}
	code := defaultCode
	if status == http.StatusUnauthorized || status == http.StatusForbidden || status == http.StatusNotFound || status == http.StatusUnprocessableEntity {
		code = authCode
	}
	if snippet != "" {
		return contract.NewRefusal(code, fmt.Sprintf("%s: HTTP %d: %s", op, status, snippet))
	}
	return contract.NewRefusal(code, fmt.Sprintf("%s: HTTP %d", op, status))
}

func (c *Client) extractErrorSnippet(body []byte) string {
	trimmed := bytes.TrimSpace(body)
	if len(trimmed) == 0 {
		return ""
	}
	var payload struct {
		Message string `json:"message"`
	}
	if err := json.Unmarshal(trimmed, &payload); err == nil && payload.Message != "" {
		return c.redactor.sanitize(payload.Message)
	}
	return c.redactor.sanitize(string(trimmed))
}

func isRateLimited(headers http.Header, body []byte) bool {
	if headers.Get("X-RateLimit-Remaining") == "0" || strings.TrimSpace(headers.Get("Retry-After")) != "" {
		return true
	}
	return containsRateLimitText(string(body))
}

func containsRateLimitText(s string) bool {
	lower := strings.ToLower(s)
	return strings.Contains(lower, "rate limit") || strings.Contains(lower, "secondary rate limit")
}

func isRedirectStatus(status int) bool {
	switch status {
	case http.StatusMovedPermanently, http.StatusFound, http.StatusSeeOther, http.StatusTemporaryRedirect, http.StatusPermanentRedirect:
		return true
	default:
		return false
	}
}

func hasNextPageLink(header string) bool {
	if header == "" {
		return false
	}
	for part := range strings.SplitSeq(header, ",") {
		params := strings.Split(part, ";")
		for _, param := range params[1:] {
			k, v, ok := strings.Cut(strings.TrimSpace(param), "=")
			if !ok || !strings.EqualFold(strings.TrimSpace(k), "rel") {
				continue
			}
			v = strings.Trim(strings.TrimSpace(v), `"`)
			for tok := range strings.FieldsSeq(v) {
				if strings.EqualFold(tok, "next") {
					return true
				}
			}
		}
	}
	return false
}

func copyBounded(dst io.Writer, src io.Reader, limit int64) (int64, error) {
	n, err := io.Copy(dst, io.LimitReader(src, limit))
	if err != nil {
		return n, err
	}
	var probe [1]byte
	extra, rerr := io.ReadFull(src, probe[:])
	if extra > 0 {
		return n, errOutputLimitExceeded
	}
	if rerr != nil && !errors.Is(rerr, io.EOF) {
		return n, rerr
	}
	return n, nil
}

func validateRepo(repo string) (string, string, error) {
	owner, name, ok := strings.Cut(repo, "/")
	if !ok || strings.Contains(name, "/") {
		return "", "", contract.NewRefusal(contract.RefusalArgumentInvalid, fmt.Sprintf("repository %q must be in OWNER/NAME form", repo))
	}
	if !repoSegmentRe.MatchString(owner) || !repoSegmentRe.MatchString(name) || owner == "." || owner == ".." || name == "." || name == ".." {
		return "", "", contract.NewRefusal(contract.RefusalArgumentInvalid, fmt.Sprintf("repository %q contains invalid owner or name segment", repo))
	}
	return owner, name, nil
}

func validateCommitSHA(sha, label string) (string, error) {
	if sha == "" || strings.TrimSpace(sha) != sha || !commitSHARe.MatchString(sha) {
		return "", contract.NewRefusal(contract.RefusalRefInvalid, fmt.Sprintf("%s must be a full 40- or 64-character hex commit SHA", label))
	}
	return strings.ToLower(sha), nil
}

func validateEndpointURL(raw string, allowLoopbackHTTP bool) (*url.URL, error) {
	if raw == "" || strings.TrimSpace(raw) != raw || strings.ContainsRune(raw, 0) {
		return nil, contract.NewRefusal(contract.RefusalConfigInvalid, "endpoint URL is invalid")
	}
	u, err := url.Parse(raw)
	if err != nil {
		return nil, contract.WrapRefusal(contract.RefusalConfigInvalid, "endpoint URL parse failed", err)
	}
	if u.User != nil {
		return nil, contract.NewRefusal(contract.RefusalConfigInvalid, "endpoint URL must not contain userinfo")
	}
	if u.Fragment != "" {
		return nil, contract.NewRefusal(contract.RefusalConfigInvalid, "endpoint URL must not contain a fragment")
	}
	host := u.Hostname()
	if u.Host == "" || host == "" {
		return nil, contract.NewRefusal(contract.RefusalConfigInvalid, "endpoint URL must include a host")
	}
	switch strings.ToLower(u.Scheme) {
	case "https":
		return u, nil
	case "http":
		if allowLoopbackHTTP && isLoopbackHost(host) {
			return u, nil
		}
		return nil, contract.NewRefusal(contract.RefusalConfigInvalid, "endpoint URL must use https:// (or http:// on loopback when allowed)")
	default:
		return nil, contract.NewRefusal(contract.RefusalConfigInvalid, fmt.Sprintf("endpoint URL scheme %q is not allowed", u.Scheme))
	}
}

func isLoopbackHost(host string) bool {
	if strings.EqualFold(host, "localhost") {
		return true
	}
	addr, err := netip.ParseAddr(host)
	return err == nil && addr.IsLoopback()
}

func sameOrigin(a, b *url.URL) bool {
	if a == nil || b == nil {
		return false
	}
	if !strings.EqualFold(a.Scheme, b.Scheme) {
		return false
	}
	if !strings.EqualFold(a.Hostname(), b.Hostname()) {
		return false
	}
	return effectivePort(a) == effectivePort(b)
}

func effectivePort(u *url.URL) string {
	if p := u.Port(); p != "" {
		return p
	}
	if strings.EqualFold(u.Scheme, "https") {
		return "443"
	}
	if strings.EqualFold(u.Scheme, "http") {
		return "80"
	}
	return ""
}
