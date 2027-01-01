package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net/netip"
	"net/url"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/mikomiel/review-guard/internal/buildinfo"
	"github.com/mikomiel/review-guard/internal/config"
	"github.com/mikomiel/review-guard/internal/contract"
	"github.com/mikomiel/review-guard/internal/engine"
	"github.com/mikomiel/review-guard/internal/forge"
	"github.com/mikomiel/review-guard/internal/forge/github"
	"github.com/mikomiel/review-guard/internal/gitproof"
	"github.com/mikomiel/review-guard/internal/mcpserver"
	"github.com/mikomiel/review-guard/internal/prompt"
	"github.com/mikomiel/review-guard/internal/verdict"
)

func runMCP(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	if err := ctx.Err(); err != nil {
		_, _ = fmt.Fprintf(stderr, "%s: %v\n", binaryName, err)
		return contract.ExitUnexpected
	}

	fs := flag.NewFlagSet(binaryName+" mcp", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.Usage = func() {}
	cfgPath := fs.String("config", "", "path to TOML configuration file")
	forgeName := fs.String("forge", "", "forge adapter: github or forgejo (auto-selected when only one is enabled)")

	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			if werr := writeMCPUsage(stdout); werr != nil {
				_, _ = fmt.Fprintf(stderr, "%s: write usage: %v\n", binaryName, werr)
				return contract.ExitUnexpected
			}
			return contract.ExitOK
		}
		return contract.ExitRefusal
	}
	if rest := fs.Args(); len(rest) != 0 {
		_, _ = fmt.Fprintf(stderr, "%s: unexpected arguments for mcp: %v\n", binaryName, rest)
		return contract.ExitRefusal
	}
	if strings.TrimSpace(*cfgPath) == "" {
		_, _ = fmt.Fprintf(stderr, "%s: mcp --config is required\n", binaryName)
		return contract.ExitRefusal
	}

	cfg, err := config.LoadFile(*cfgPath)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "%s: %v\n", binaryName, err)
		return contract.ExitCodeFor(err)
	}
	profile, err := prompt.LoadProfile(cfg.PromptsFile)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "%s: %v\n", binaryName, err)
		return contract.ExitCodeFor(err)
	}
	var maxDiffBytes int64
	if cfg.Policy.MaxDiffBytes != nil {
		maxDiffBytes = *cfg.Policy.MaxDiffBytes
	}
	sel, err := selectForge(cfg, *forgeName, maxDiffBytes)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "%s: %v\n", binaryName, err)
		return contract.ExitCodeFor(err)
	}

	allowed := make([]string, 0, len(cfg.Reviewers))
	for name := range cfg.Reviewers {
		allowed = append(allowed, name)
	}
	slices.Sort(allowed)

	logger := slog.New(slog.NewJSONHandler(stderr, &slog.HandlerOptions{Level: slog.LevelInfo}))
	deps := mcpserver.Deps{
		Verify: func(callCtx context.Context, req mcpserver.VerifyInput) (*contract.ReviewResult, error) {
			res := contract.ReviewResult{
				Schema:      contract.SchemaVersion,
				Repository:  req.Repository,
				PullRequest: req.PullRequest,
			}
			err := executeVerifyWithForge(callCtx, sel.client, maxDiffBytes, req.Repository, req.PullRequest, req.ExpectedBase, req.ExpectedHead, &res)
			if err != nil {
				return &res, err
			}
			res.OK = true
			return &res, nil
		},
		Review: func(callCtx context.Context, req mcpserver.ReviewInput) (*contract.ReviewResult, error) {
			mode := engine.PostMode(req.Post)
			if mode == "" {
				mode = engine.PostNone
			}
			engReq := engine.RunRequest{
				Repository:     req.Repository,
				PullRequest:    req.PullRequest,
				Post:           mode,
				ExpectedBase:   req.ExpectedBase,
				ExpectedHead:   req.ExpectedHead,
				SinceHead:      req.SinceHead,
				Focus:          req.Focus,
				NoCleanRefresh: req.NoCleanRefresh,
			}
			return executeReviewWithForge(callCtx, cfg, sel, profile, req.Reviewer, engReq, stderr)
		},
		Status: func(callCtx context.Context, req mcpserver.StatusInput) (*mcpserver.StatusOutput, error) {
			return executeStatusWithForge(callCtx, sel.client, req)
		},
		PreReview: func(callCtx context.Context, req mcpserver.PreReviewInput) (*mcpserver.PreReviewOutput, error) {
			return executePreReview(callCtx, cfg, profile, req)
		},
	}

	srv, err := mcpserver.New(mcpserver.Options{
		Version:          buildinfo.Version(),
		Mode:             "configured (review_pr defaults to post=\"none\"; post=\"comment\" or \"review\" allowed)",
		AllowedReviewers: allowed,
		Logger:           logger,
		Secrets:          collectConfiguredSecrets(cfg),
	}, deps)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "%s: init mcp server: %v\n", binaryName, err)
		return contract.ExitUnexpected
	}

	if err := srv.Run(ctx, &mcp.StdioTransport{}); err != nil {
		_, _ = fmt.Fprintf(stderr, "%s: mcp server stopped: %v\n", binaryName, err)
		return contract.ExitCodeFor(err)
	}
	return contract.ExitOK
}

func executeStatusWithClient(ctx context.Context, client *github.Client, req mcpserver.StatusInput) (*mcpserver.StatusOutput, error) {
	return executeStatusWithForge(ctx, client, req)
}

func executeStatusWithForge(ctx context.Context, client forge.Forge, req mcpserver.StatusInput) (*mcpserver.StatusOutput, error) {
	identity, err := client.GetIdentity(ctx)
	if err != nil {
		return nil, err
	}
	pr, err := client.GetPullRequest(ctx, req.Repository, req.PullRequest)
	if err != nil {
		return nil, err
	}
	reviews, err := client.ListReviews(ctx, req.Repository, req.PullRequest)
	if err != nil {
		return nil, err
	}
	comments, err := client.ListIssueComments(ctx, req.Repository, req.PullRequest)
	if err != nil {
		return nil, err
	}

	reviewInfos := make([]gitproof.ReviewInfo, 0, len(reviews))
	ownReviews := make([]mcpserver.OwnReviewStatus, 0)
	matchingMarkers := make([]string, 0)

	var latestOwnCR int64
	var latestOwnCRTime time.Time
	var latestOwnApproveTime time.Time
	var latestOwnApproveID int64
	hasOwnApprove := false

	for _, r := range reviews {
		reviewInfos = append(reviewInfos, gitproof.ReviewInfo{
			ID:          r.ID,
			Author:      r.Author,
			State:       r.State,
			SubmittedAt: r.SubmittedAt,
			Body:        r.Body,
		})
		if !strings.EqualFold(r.Author, identity) {
			continue
		}
		recBase, recHead, _ := verdict.ExtractRecordedChange(r.Body, verdict.DefaultLegacyMarkerPrefix)
		matches := matchesRecordedChange(r.Body, pr.BaseSHA, pr.HeadSHA)
		if matches {
			matchingMarkers = append(matchingMarkers, fmt.Sprintf("review:%d", r.ID))
		}
		ownReviews = append(ownReviews, mcpserver.OwnReviewStatus{
			ID:           r.ID,
			State:        r.State,
			SubmittedAt:  r.SubmittedAt,
			RecordedBase: recBase,
			RecordedHead: recHead,
			MatchesHead:  matches,
			HTMLURL:      r.HTMLURL,
		})

		state := strings.ToUpper(r.State)
		if state != "CHANGES_REQUESTED" && state != "APPROVED" {
			continue
		}
		ts, parseErr := time.Parse(time.RFC3339Nano, r.SubmittedAt)
		if parseErr != nil {
			return nil, contract.NewRefusal(contract.RefusalHistoryUnreadable, fmt.Sprintf("own review id=%d has invalid submitted_at timestamp", r.ID))
		}
		switch state {
		case "CHANGES_REQUESTED":
			if latestOwnCR == 0 || ts.After(latestOwnCRTime) || (ts.Equal(latestOwnCRTime) && r.ID > latestOwnCR) {
				latestOwnCR = r.ID
				latestOwnCRTime = ts
			}
		case "APPROVED":
			if !hasOwnApprove || ts.After(latestOwnApproveTime) || (ts.Equal(latestOwnApproveTime) && r.ID > latestOwnApproveID) {
				hasOwnApprove = true
				latestOwnApproveTime = ts
				latestOwnApproveID = r.ID
			}
		}
	}

	openCRs := []int64{}
	if latestOwnCR != 0 && (!hasOwnApprove || latestOwnCRTime.After(latestOwnApproveTime) || (latestOwnCRTime.Equal(latestOwnApproveTime) && latestOwnCR > latestOwnApproveID)) {
		openCRs = append(openCRs, latestOwnCR)
	}

	for _, c := range comments {
		if !strings.EqualFold(c.Author, identity) {
			continue
		}
		if matchesRecordedChange(c.Body, pr.BaseSHA, pr.HeadSHA) {
			matchingMarkers = append(matchingMarkers, fmt.Sprintf("comment:%d", c.ID))
		}
	}

	vetoed, vetoReason := gitproof.HasExternalChangeRequest(reviewInfos, identity)
	return &mcpserver.StatusOutput{
		Repository:         pr.Repository,
		PullRequest:        pr.Number,
		State:              pr.State,
		Draft:              pr.Draft,
		IsFork:             pr.IsFork,
		BaseRef:            pr.BaseRef,
		BaseSHA:            pr.BaseSHA,
		HeadRef:            pr.HeadRef,
		HeadSHA:            pr.HeadSHA,
		Author:             pr.Author,
		ReviewerIdentity:   identity,
		IdentityIsAuthor:   strings.EqualFold(identity, pr.Author),
		OwnReviews:         ownReviews,
		MatchingMarkers:    matchingMarkers,
		OpenChangeRequests: openCRs,
		ExternalVeto:       vetoed,
		ExternalVetoReason: vetoReason,
	}, nil
}

func matchesRecordedChange(body, baseSHA, headSHA string) bool {
	if baseSHA != "" {
		if recBase, recHead, ok := verdict.ExtractRecordedChange(body, verdict.DefaultLegacyMarkerPrefix); ok && recBase != "" {
			return strings.EqualFold(recBase, baseSHA) && strings.EqualFold(recHead, headSHA)
		}
	}
	return verdict.NamesHead(body, headSHA, verdict.DefaultLegacyMarkerPrefix)
}

func isHTTPLoopbackURL(rawURL string) bool {
	if rawURL == "" {
		return false
	}
	u, err := url.Parse(rawURL)
	if err != nil || !strings.EqualFold(u.Scheme, "http") {
		return false
	}
	host := u.Hostname()
	if strings.EqualFold(host, "localhost") {
		return true
	}
	addr, err := netip.ParseAddr(host)
	return err == nil && addr.IsLoopback()
}

func collectConfiguredSecrets(cfg *config.Config) []string {
	// docs/configuration.md permits placeholders for unauthenticated loopback http:// servers;
	// skip values unique to them so diff paths are not corrupted.
	var out []string
	seen := make(map[string]struct{})
	addEnv := func(name string) {
		if name == "" {
			return
		}
		val := os.Getenv(name)
		if val == "" {
			return
		}
		if _, dup := seen[val]; dup {
			return
		}
		seen[val] = struct{}{}
		out = append(out, val)
	}
	addEnv(cfg.Forge.GitHub.PrivateKeyEnv)
	addEnv(cfg.Forge.Forgejo.TokenEnv)
	addEnv(cfg.Triggers.WebhookSecretEnv)
	primaryURL := cfg.Classifier.Primary.URL
	if primaryURL == "" {
		primaryURL = cfg.Classifier.PrimaryURL
	}
	if !isHTTPLoopbackURL(primaryURL) {
		addEnv(cfg.Classifier.Primary.APIKeyEnv)
	}
	if !isHTTPLoopbackURL(cfg.Classifier.Failover.URL) {
		addEnv(cfg.Classifier.Failover.APIKeyEnv)
	}
	for _, rev := range cfg.Reviewers {
		if !isHTTPLoopbackURL(rev.BaseURL) {
			addEnv(rev.APIKeyEnv)
		}
	}
	return out
}

func writeMCPUsage(w io.Writer) error {
	_, err := fmt.Fprintf(w,
		"Usage: %s mcp --config PATH [--forge NAME]\n\n"+
			"Options:\n"+
			"  --config PATH   Path to TOML configuration file\n"+
			"  --forge NAME    Forge adapter: github or forgejo (auto-selected when unique)\n"+
			"  -h, --help      Print this usage message\n",
		binaryName,
	)
	return err
}
