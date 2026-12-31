package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"strings"

	"github.com/mikomiel/review-guard/internal/config"
	"github.com/mikomiel/review-guard/internal/contract"
	"github.com/mikomiel/review-guard/internal/daemon"
	"github.com/mikomiel/review-guard/internal/engine"
	"github.com/mikomiel/review-guard/internal/forge/github"
	"github.com/mikomiel/review-guard/internal/prompt"
)

func runPoll(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	if err := ctx.Err(); err != nil {
		_, _ = fmt.Fprintf(stderr, "%s: %v\n", binaryName, err)
		return contract.ExitUnexpected
	}

	fs := flag.NewFlagSet(binaryName+" poll", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.Usage = func() {}
	cfgPath := fs.String("config", "", "path to TOML configuration file")
	once := fs.Bool("once", false, "run a single poll pass and exit")
	dryRun := fs.Bool("dry-run", false, "classify candidates without running reviews or mutating GitHub")

	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			if werr := writePollUsage(stdout); werr != nil {
				_, _ = fmt.Fprintf(stderr, "%s: write usage: %v\n", binaryName, werr)
				return contract.ExitUnexpected
			}
			return contract.ExitOK
		}
		return contract.ExitRefusal
	}
	if rest := fs.Args(); len(rest) != 0 {
		_, _ = fmt.Fprintf(stderr, "%s: unexpected arguments for poll: %v\n", binaryName, rest)
		return contract.ExitRefusal
	}
	if strings.TrimSpace(*cfgPath) == "" {
		_, _ = fmt.Fprintf(stderr, "%s: poll --config is required\n", binaryName)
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
	ghCfg := cfg.Forge.GitHub
	if (ghCfg.Enabled != nil && !*ghCfg.Enabled) || ghCfg.AppID <= 0 {
		err := contract.NewRefusal(contract.RefusalAppConfigMissing, "forge.github is not enabled in configuration")
		_, _ = fmt.Fprintf(stderr, "%s: %v\n", binaryName, err)
		return contract.ExitCodeFor(err)
	}

	var maxDiffBytes int64
	if cfg.Policy.MaxDiffBytes != nil {
		maxDiffBytes = *cfg.Policy.MaxDiffBytes
	}
	// Reuse one shared GitHub client across all poll passes and reviews.
	client, err := github.NewClient(ghCfg, github.WithMaxDiffBytes(maxDiffBytes))
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "%s: %v\n", binaryName, err)
		return contract.ExitCodeFor(err)
	}

	return executePollWithClient(ctx, cfg, client, profile, *once, *dryRun, stdout, stderr)
}

func executePollWithClient(
	ctx context.Context,
	cfg *config.Config,
	client *github.Client,
	profile prompt.Profile,
	once bool,
	dryRun bool,
	stdout, stderr io.Writer,
) int {
	var maxDiffBytes int64
	if cfg.Policy.MaxDiffBytes != nil {
		maxDiffBytes = *cfg.Policy.MaxDiffBytes
	}

	poller, err := daemon.NewPoller(daemon.Options{
		Triggers: cfg.Triggers,
		Source:   client,
		DryRun:   dryRun,
		ReviewPR: func(runCtx context.Context, pr github.PolledPullRequest) (*contract.ReviewResult, error) {
			return executeReviewWithClient(runCtx, cfg, client, profile, "", engine.RunRequest{
				Repository:    pr.Repository,
				PullRequest:   pr.Number,
				Post:          engine.PostReview,
				ExpectedBase:  pr.BaseSHA,
				ExpectedHead:  pr.HeadSHA,
				RequireOpen:   true,
				DisallowDraft: !cfg.Triggers.AllowDrafts,
			}, stderr)
		},
		RefreshPR: func(runCtx context.Context, pr github.PolledPullRequest) (*contract.ReviewResult, error) {
			// Zero-LLM clean refresh only: nil Reviewer and nil Router prevent any model call.
			eng, err := engine.New(engine.Options{
				Forge:                client,
				GitFetch:             client,
				Policy:               &cfg.Policy,
				MaxDiffBytes:         maxDiffBytes,
				AllowFork:            cfg.Policy.AllowForkReviews,
				ForkAllowedReviewers: cfg.Policy.ForkAllowedReviewers,
				Stderr:               stderr,
			})
			if err != nil {
				return nil, err
			}
			return eng.Review(runCtx, engine.RunRequest{
				Repository:    pr.Repository,
				PullRequest:   pr.Number,
				Post:          engine.PostReview,
				ExpectedBase:  pr.BaseSHA,
				ExpectedHead:  pr.HeadSHA,
				RefreshOnly:   true,
				RequireOpen:   true,
				DisallowDraft: !cfg.Triggers.AllowDrafts,
			})
		},
	})
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "%s: %v\n", binaryName, err)
		return contract.ExitCodeFor(err)
	}

	if once || dryRun {
		report, err := poller.PollOnce(ctx)
		if err != nil {
			_, _ = fmt.Fprintf(stderr, "%s: %v\n", binaryName, err)
			if report != nil {
				if wcode := writeJSON(stdout, stderr, report); wcode != contract.ExitOK {
					return wcode
				}
			}
			return contract.ExitCodeFor(err)
		}
		return writeJSON(stdout, stderr, report)
	}

	err = poller.Run(ctx, func(report *daemon.PollReport) error {
		data, merr := contract.MarshalDeterministicJSON(report)
		if merr != nil {
			return fmt.Errorf("encode poll report: %w", merr)
		}
		data = append(data, '\n')
		if _, werr := stdout.Write(data); werr != nil {
			return fmt.Errorf("write poll report: %w", werr)
		}
		return nil
	})
	if err == nil || errors.Is(err, context.Canceled) {
		return contract.ExitOK
	}
	_, _ = fmt.Fprintf(stderr, "%s: %v\n", binaryName, err)
	return contract.ExitCodeFor(err)
}

func writePollUsage(w io.Writer) error {
	_, err := fmt.Fprintf(w,
		"Usage: %s poll --config PATH [--once] [--dry-run]\n\n"+
			"Options:\n"+
			"  --config PATH    Path to TOML configuration file\n"+
			"  --once           Run a single poll pass and exit\n"+
			"  --dry-run        Run a single non-mutating pass and print candidate decisions as JSON\n"+
			"  -h, --help       Print this usage message\n",
		binaryName,
	)
	return err
}
