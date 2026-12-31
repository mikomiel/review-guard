package github

import (
	"context"
	"encoding/base64"
	"encoding/json/v2"
	"maps"
	"net/http"
	"strings"

	"github.com/mikomiel/review-guard/internal/contract"
	"github.com/mikomiel/review-guard/internal/gitproof"
)

const defaultGitRemoteBase = "https://github.com"

// RateLimitInfo captures quota details returned by GitHub's /rate_limit API.
type RateLimitInfo struct {
	Limit     int   `json:"limit"`
	Remaining int   `json:"remaining"`
	Reset     int64 `json:"reset"`
}

// ProbeResult summarizes read-only GitHub App health, permissions, and quota.
type ProbeResult struct {
	Identity    string            `json:"identity"`
	Permissions map[string]string `json:"permissions"`
	CoreRate    RateLimitInfo     `json:"core_rate"`
	GraphQLRate RateLimitInfo     `json:"graphql_rate"`
}

// Probe verifies App identity, App permissions, downscoped review installation
// token minting, and REST/GraphQL rate-limit headroom without returning any
// private keys or tokens.
func (c *Client) Probe(ctx context.Context) (*ProbeResult, error) {
	identity, err := c.GetIdentity(ctx)
	if err != nil {
		return nil, err
	}

	c.appMu.Lock()
	perms := maps.Clone(c.appPermissions)
	c.appMu.Unlock()

	token, err := c.InstallationToken(ctx, ReviewTokenPermissions())
	if err != nil {
		return nil, err
	}
	if _, err := c.InstallationToken(ctx, IssueCommentWritePermissions()); err != nil {
		return nil, err
	}

	endpoint := c.apiBaseURL + "/rate_limit"
	req, err := c.newRequest(ctx, http.MethodGet, endpoint, nil, token, "application/vnd.github+json")
	if err != nil {
		return nil, err
	}
	raw, status, headers, err := c.doAPI(ctx, req, defaultMaxAPIBodyBytes)
	if err != nil {
		return nil, err
	}
	if status < 200 || status >= 300 {
		return nil, c.classifyHTTPError(status, headers, raw, contract.RefusalForgeError, contract.RefusalForgeError, "fetch rate limit")
	}

	var resp struct {
		Resources struct {
			Core    RateLimitInfo `json:"core"`
			GraphQL RateLimitInfo `json:"graphql"`
		} `json:"resources"`
	}
	if err := json.Unmarshal(raw, &resp); err != nil {
		return nil, contract.NewRefusal(contract.RefusalForgeInvalidJSON, "invalid JSON in rate_limit response")
	}

	return &ProbeResult{
		Identity:    identity,
		Permissions: perms,
		CoreRate:    resp.Resources.Core,
		GraphQLRate: resp.Resources.GraphQL,
	}, nil
}

// GitFetchOptions mints a minimal read-only installation token and builds
// gitproof.FetchOptions with an x-access-token Basic Authorization header.
func (c *Client) GitFetchOptions(ctx context.Context, repo, baseRef, headRef string) (gitproof.FetchOptions, error) {
	owner, name, err := validateRepo(repo)
	if err != nil {
		return gitproof.FetchOptions{}, err
	}

	remoteBase := c.cfg.GitRemoteBase
	if remoteBase == "" {
		remoteBase = defaultGitRemoteBase
	}
	if _, err := validateEndpointURL(remoteBase, true); err != nil {
		return gitproof.FetchOptions{}, err
	}

	token, err := c.InstallationToken(ctx, map[string]string{
		"contents": "read",
		"metadata": "read",
	})
	if err != nil {
		return gitproof.FetchOptions{}, err
	}

	basic := base64.StdEncoding.EncodeToString([]byte("x-access-token:" + token))
	c.redactor.addEphemeral(basic)

	return gitproof.FetchOptions{
		RemoteURL: strings.TrimRight(remoteBase, "/") + "/" + owner + "/" + name + ".git",
		BaseRef:   baseRef,
		HeadRef:   headRef,
		ExtraHeaders: []gitproof.HTTPHeader{
			{Name: "Authorization", Value: "Basic " + basic},
		},
	}, nil
}
