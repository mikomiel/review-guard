package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/mikomiel/review-guard/internal/classifier"
	"github.com/mikomiel/review-guard/internal/config"
	"github.com/mikomiel/review-guard/internal/contract"
	"github.com/mikomiel/review-guard/internal/engine"
	"github.com/mikomiel/review-guard/internal/forge/github"
	"github.com/mikomiel/review-guard/internal/mcpserver"
	"github.com/mikomiel/review-guard/internal/prompt"
	"github.com/mikomiel/review-guard/internal/reviewer"
	"github.com/mikomiel/review-guard/internal/reviewer/cli"
	"github.com/mikomiel/review-guard/internal/reviewer/direct"
	"github.com/mikomiel/review-guard/internal/routing"
	"github.com/mikomiel/review-guard/internal/stoprule"
)

func runReview(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	start := time.Now()
	if err := ctx.Err(); err != nil {
		_, _ = fmt.Fprintf(stderr, "%s: %v\n", binaryName, err)
		return contract.ExitUnexpected
	}

	fs := flag.NewFlagSet(binaryName+" review", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.Usage = func() {}
	cfgPath := fs.String("config", "", "path to TOML configuration file")
	forgeName := fs.String("forge", "", "forge adapter: github or forgejo (auto-selected when only one is enabled)")
	repo := fs.String("repository", "", "target repository in OWNER/NAME form")
	prNum := fs.Int("pull-request", 0, "pull request number")
	postMode := fs.String("post", string(engine.PostNone), "post mode: none, review, or comment")
	reviewerName := fs.String("reviewer", "", "configured reviewer name (defaults to routing.default_reviewer)")
	expectedBase := fs.String("expected-base", "", "optional expected base commit SHA")
	expectedHead := fs.String("expected-head", "", "optional expected head commit SHA")
	sinceHead := fs.String("since-head", "", "optional prior reviewed head commit SHA")
	focus := fs.String("focus", "", "optional narrow focus note for the reviewer")
	noCleanRefresh := fs.Bool("no-clean-refresh", false, "disable clean-refresh zero-LLM approval shortcut")

	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			if werr := writeReviewUsage(stdout); werr != nil {
				_, _ = fmt.Fprintf(stderr, "%s: write usage: %v\n", binaryName, werr)
				return contract.ExitUnexpected
			}
			return contract.ExitOK
		}
		return contract.ExitRefusal
	}

	if rest := fs.Args(); len(rest) != 0 {
		_, _ = fmt.Fprintf(stderr, "%s: unexpected arguments for review: %v\n", binaryName, rest)
		return contract.ExitRefusal
	}
	if strings.TrimSpace(*cfgPath) == "" {
		_, _ = fmt.Fprintf(stderr, "%s: review --config is required\n", binaryName)
		return contract.ExitRefusal
	}
	if strings.TrimSpace(*repo) == "" {
		_, _ = fmt.Fprintf(stderr, "%s: review --repository is required\n", binaryName)
		return contract.ExitRefusal
	}
	if *prNum <= 0 {
		_, _ = fmt.Fprintf(stderr, "%s: review --pull-request must be positive\n", binaryName)
		return contract.ExitRefusal
	}

	mode := engine.PostMode(strings.TrimSpace(*postMode))
	switch mode {
	case engine.PostNone, engine.PostReview, engine.PostComment:
	default:
		_, _ = fmt.Fprintf(stderr, "%s: invalid review --post mode %q (expected none, review, or comment)\n", binaryName, *postMode)
		return contract.ExitRefusal
	}

	req := engine.RunRequest{
		Repository:     *repo,
		PullRequest:    *prNum,
		Post:           mode,
		ExpectedBase:   *expectedBase,
		ExpectedHead:   *expectedHead,
		SinceHead:      *sinceHead,
		Focus:          *focus,
		NoCleanRefresh: *noCleanRefresh,
	}

	result, secrets, err := executeReview(ctx, *cfgPath, *forgeName, *reviewerName, req, stderr)
	if result == nil {
		result = &contract.ReviewResult{
			Schema:      contract.SchemaVersion,
			Repository:  *repo,
			PullRequest: *prNum,
		}
	}
	if result.Schema == "" {
		result.Schema = contract.SchemaVersion
	}
	if result.Seconds == 0 {
		result.Seconds = time.Since(start).Seconds()
	}
	result = mcpserver.ScrubReviewResult(result, secrets)
	if err != nil {
		result.OK = false
		if ref, ok := errors.AsType[*contract.RefusalError](err); ok {
			result.RefusalCode = ref.Code
			result.RefusalDetail = mcpserver.ScrubString(ref.Detail, secrets)
		} else if result.RefusalDetail == "" {
			result.RefusalDetail = mcpserver.ScrubString(err.Error(), secrets)
		}
		_, _ = fmt.Fprintf(stderr, "%s: %s\n", binaryName, mcpserver.ScrubString(err.Error(), secrets))
		if wcode := writeJSON(stdout, stderr, result); wcode != contract.ExitOK {
			return wcode
		}
		return contract.ExitCodeFor(err)
	}
	return writeJSON(stdout, stderr, result)
}

func executeReview(ctx context.Context, cfgPath, requestedForge, requestedReviewer string, req engine.RunRequest, stderr io.Writer) (*contract.ReviewResult, []string, error) {
	result := &contract.ReviewResult{
		Schema:      contract.SchemaVersion,
		Repository:  req.Repository,
		PullRequest: req.PullRequest,
	}

	cfg, err := config.LoadFile(cfgPath)
	if err != nil {
		return result, nil, err
	}
	secrets := collectConfiguredSecrets(cfg)
	profile, err := prompt.LoadProfile(cfg.PromptsFile)
	if err != nil {
		return result, secrets, err
	}

	var maxDiffBytes int64
	if cfg.Policy.MaxDiffBytes != nil {
		maxDiffBytes = *cfg.Policy.MaxDiffBytes
	}

	sel, err := selectForge(cfg, requestedForge, maxDiffBytes)
	if err != nil {
		return result, secrets, err
	}
	res, err := executeReviewWithForge(ctx, cfg, sel, profile, requestedReviewer, req, stderr)
	return res, secrets, err
}

func executeReviewWithClient(
	ctx context.Context,
	cfg *config.Config,
	client *github.Client,
	profile prompt.Profile,
	requestedReviewer string,
	req engine.RunRequest,
	stderr io.Writer,
) (*contract.ReviewResult, error) {
	sel := forgeSelection{
		kind:         "github",
		client:       client,
		gitFetch:     client,
		forgeURL:     cfg.Forge.GitHub.APIBaseURL,
		githubClient: client,
	}
	return executeReviewWithForge(ctx, cfg, sel, profile, requestedReviewer, req, stderr)
}

func executeReviewWithForge(
	ctx context.Context,
	cfg *config.Config,
	sel forgeSelection,
	profile prompt.Profile,
	requestedReviewer string,
	req engine.RunRequest,
	stderr io.Writer,
) (*contract.ReviewResult, error) {
	result := &contract.ReviewResult{
		Schema:      contract.SchemaVersion,
		Repository:  req.Repository,
		PullRequest: req.PullRequest,
	}

	overrideName := strings.TrimSpace(requestedReviewer)
	if overrideName != "" {
		if _, ok := cfg.Reviewers[overrideName]; !ok {
			return result, contract.NewRefusal(contract.RefusalConfigInvalid, fmt.Sprintf("reviewer %q is not configured", overrideName))
		}
	}

	var maxDiffBytes int64
	if cfg.Policy.MaxDiffBytes != nil {
		maxDiffBytes = *cfg.Policy.MaxDiffBytes
	}

	router, err := routing.NewRouter(cfg, reviewerFactory(cfg))
	if err != nil {
		return result, err
	}
	clf, err := classifier.NewClient(cfg.Classifier)
	if err != nil {
		return result, err
	}

	eng, err := engine.New(engine.Options{
		Forge:                sel.client,
		Router:               router,
		Classifier:           clf,
		Policy:               &cfg.Policy,
		GitFetch:             sel.gitFetch,
		ProveCleanRefresh:    sel.proveCleanRefresh,
		MaxDiffBytes:         maxDiffBytes,
		AllowFork:            cfg.Policy.AllowForkReviews,
		ForkAllowedReviewers: cfg.Policy.ForkAllowedReviewers,
		Stderr:               stderr,
		StateDir:             cfg.State.Dir,
		ForgeURL:             sel.forgeURL,
		StopRule:             stoprule.Config{Enabled: cfg.StopRule.Enabled, MaxRejections: cfg.StopRule.MaxRejections},
		Profile:              profile,
	})
	if err != nil {
		return result, err
	}
	req.Reviewer = overrideName
	return eng.Review(ctx, req)
}

// reviewerFactory builds the configured reviewer backends by name.
func reviewerFactory(cfg *config.Config) routing.Factory {
	return func(name string) (reviewer.Reviewer, error) { return newReviewer(cfg, name) }
}

func writeReviewUsage(w io.Writer) error {
	_, err := fmt.Fprintf(w,
		"Usage: %s review --config PATH --repository OWNER/NAME --pull-request N [options]\n\n"+
			"Options:\n"+
			"  --config PATH           Path to TOML configuration file\n"+
			"  --forge NAME            Forge adapter: github or forgejo (auto-selected when unique)\n"+
			"  --repository OWNER/NAME Target repository\n"+
			"  --pull-request N        Pull request number\n"+
			"  --post MODE             Post mode: none, review, or comment (default none)\n"+
			"  --reviewer NAME         Configured reviewer name\n"+
			"  --expected-base SHA     Expected base commit SHA\n"+
			"  --expected-head SHA     Expected head commit SHA\n"+
			"  --since-head SHA        Prior reviewed head commit SHA for interdiff\n"+
			"  --focus TEXT            Optional narrow focus note for the reviewer\n"+
			"  --no-clean-refresh      Disable zero-LLM clean-refresh approval\n"+
			"  -h, --help              Print this usage message\n",
		binaryName,
	)
	return err
}

// newReviewer builds a configured reviewer. A named but missing API key is
// refused here, before any request or process, so that it costs no attempt.
func newReviewer(cfg *config.Config, name string) (reviewer.Reviewer, error) {
	revCfg, ok := cfg.Reviewers[name]
	if !ok {
		return nil, contract.NewRefusal(contract.RefusalReviewerUnavailable, fmt.Sprintf("reviewer %q is not configured", name))
	}
	if revCfg.APIKeyEnv != "" && os.Getenv(revCfg.APIKeyEnv) == "" {
		return nil, contract.NewRefusal(contract.RefusalReviewerUnavailable, fmt.Sprintf("environment variable %s from api_key_env is not set", revCfg.APIKeyEnv))
	}
	switch revCfg.Kind {
	case "direct":
		return direct.New(revCfg, direct.Options{})
	case "pi", "vibe", "claude", "codex", "command":
		return cli.New(revCfg, cli.Options{})
	default:
		return nil, contract.NewRefusal(contract.RefusalReviewerUnavailable, fmt.Sprintf("reviewer %q kind %q is not supported", name, revCfg.Kind))
	}
}
