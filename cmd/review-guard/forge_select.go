package main

import (
	"context"
	"fmt"
	"strings"

	"github.com/mikomiel/review-guard/internal/config"
	"github.com/mikomiel/review-guard/internal/contract"
	"github.com/mikomiel/review-guard/internal/engine"
	"github.com/mikomiel/review-guard/internal/forge"
	"github.com/mikomiel/review-guard/internal/forge/forgejo"
	"github.com/mikomiel/review-guard/internal/forge/github"
)

type forgeSelection struct {
	kind              string
	client            forge.Forge
	gitFetch          engine.GitFetchOptionsProvider
	proveCleanRefresh func(ctx context.Context, repo, reviewedBase, reviewedHead, base, head string) contract.CleanRefreshResult
	forgeURL          string
	githubClient      *github.Client
	forgejoClient     *forgejo.Client
}

func githubConfigEnabled(cfg config.GitHubConfig) bool {
	return (cfg.Enabled == nil || *cfg.Enabled) && cfg.AppID > 0
}

func forgejoConfigEnabled(cfg config.ForgejoConfig) bool {
	return (cfg.Enabled == nil || *cfg.Enabled) && strings.TrimSpace(cfg.BaseURL) != ""
}

func selectForge(cfg *config.Config, requested string, maxDiffBytes int64) (forgeSelection, error) {
	kind := strings.ToLower(strings.TrimSpace(requested))
	switch kind {
	case "", "github", "forgejo":
	default:
		return forgeSelection{}, contract.NewRefusal(contract.RefusalArgumentInvalid, fmt.Sprintf("invalid --forge value %q (expected github or forgejo)", requested))
	}

	ghEnabled := githubConfigEnabled(cfg.Forge.GitHub)
	fjEnabled := forgejoConfigEnabled(cfg.Forge.Forgejo)
	if kind == "" {
		switch {
		case ghEnabled && fjEnabled:
			return forgeSelection{}, contract.NewRefusal(contract.RefusalConfigInvalid, "both forge.github and forge.forgejo are enabled; specify --forge github or --forge forgejo")
		case ghEnabled:
			kind = "github"
		case fjEnabled:
			kind = "forgejo"
		default:
			return forgeSelection{}, contract.NewRefusal(contract.RefusalAppConfigMissing, "neither forge.github nor forge.forgejo is enabled in configuration")
		}
	}

	if kind == "github" {
		if !ghEnabled {
			return forgeSelection{}, contract.NewRefusal(contract.RefusalAppConfigMissing, "forge.github is not enabled in configuration")
		}
		client, err := github.NewClient(cfg.Forge.GitHub, github.WithMaxDiffBytes(maxDiffBytes))
		if err != nil {
			return forgeSelection{}, err
		}
		return forgeSelection{
			kind:         "github",
			client:       client,
			gitFetch:     client,
			forgeURL:     cfg.Forge.GitHub.APIBaseURL,
			githubClient: client,
		}, nil
	}

	if !fjEnabled {
		return forgeSelection{}, contract.NewRefusal(contract.RefusalAppConfigMissing, "forge.forgejo is not enabled in configuration")
	}
	client, err := forgejo.New(cfg.Forge.Forgejo, forgejo.WithMaxDiffBytes(maxDiffBytes))
	if err != nil {
		return forgeSelection{}, err
	}
	var prove func(ctx context.Context, repo, reviewedBase, reviewedHead, base, head string) contract.CleanRefreshResult
	if strings.TrimSpace(cfg.Forge.Forgejo.LocalBareRepoRoot) != "" {
		prove = func(ctx context.Context, repo, reviewedBase, reviewedHead, base, head string) contract.CleanRefreshResult {
			res, err := client.CheckCleanRefresh(ctx, forgejo.CleanRefreshRequest{
				Repository:   repo,
				ReviewedBase: reviewedBase,
				ReviewedHead: reviewedHead,
				BaseSHA:      base,
				HeadSHA:      head,
			})
			if err != nil {
				return contract.CleanRefreshResult{Approved: false, Reason: err.Error()}
			}
			return res
		}
	}
	return forgeSelection{
		kind:              "forgejo",
		client:            client,
		proveCleanRefresh: prove,
		forgeURL:          cfg.Forge.Forgejo.BaseURL,
		forgejoClient:     client,
	}, nil
}
