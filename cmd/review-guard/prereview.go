package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/mikomiel/review-guard/internal/config"
	"github.com/mikomiel/review-guard/internal/contract"
	"github.com/mikomiel/review-guard/internal/mcpserver"
	"github.com/mikomiel/review-guard/internal/prereview"
	"github.com/mikomiel/review-guard/internal/prompt"
	"github.com/mikomiel/review-guard/internal/routing"
)

func runPreReview(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	start := time.Now()
	if err := ctx.Err(); err != nil {
		_, _ = fmt.Fprintf(stderr, "%s: %v\n", binaryName, err)
		return contract.ExitUnexpected
	}

	fs := flag.NewFlagSet(binaryName+" pre-review", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.Usage = func() {}
	cfgPath := fs.String("config", "", "path to TOML configuration file")
	dir := fs.String("dir", ".", "local Git worktree directory")
	baseRef := fs.String("base-ref", "", "optional base branch or commit ref")
	repo := fs.String("repository", "", "optional repository label in OWNER/NAME form")
	reviewerName := fs.String("reviewer", "", "optional configured reviewer name")
	focus := fs.String("focus", "", "optional narrow focus note for the reviewer")

	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			if werr := writePreReviewUsage(stdout); werr != nil {
				_, _ = fmt.Fprintf(stderr, "%s: write usage: %v\n", binaryName, werr)
				return contract.ExitUnexpected
			}
			return contract.ExitOK
		}
		return contract.ExitRefusal
	}
	if rest := fs.Args(); len(rest) != 0 {
		_, _ = fmt.Fprintf(stderr, "%s: unexpected arguments for pre-review: %v\n", binaryName, rest)
		return contract.ExitRefusal
	}
	if strings.TrimSpace(*cfgPath) == "" {
		_, _ = fmt.Fprintf(stderr, "%s: pre-review --config is required\n", binaryName)
		return contract.ExitRefusal
	}

	var secrets []string
	writeErr := func(out *mcpserver.PreReviewOutput, err error) int {
		scrubbed := mcpserver.NormalizePreReviewOutput(out, secrets)
		scrubbed.OK = false
		scrubbed.Outcome = contract.OutcomeFor(nil, err)
		if ref, ok := errors.AsType[*contract.RefusalError](err); ok {
			scrubbed.RefusalCode = ref.Code
		}
		scrubbed.RefusalDetail = mcpserver.ScrubString(err.Error(), secrets)
		if scrubbed.Seconds == 0 {
			scrubbed.Seconds = time.Since(start).Seconds()
		}
		if wcode := writeJSON(stdout, stderr, &scrubbed); wcode != contract.ExitOK {
			return wcode
		}
		return contract.ExitCodeFor(err)
	}

	absDir, err := filepath.Abs(*dir)
	if err != nil {
		return writeErr(emptyPreReviewOutput(), contract.WrapRefusal(contract.RefusalArgumentInvalid, "resolve --dir", err))
	}
	cfg, err := config.LoadFile(*cfgPath)
	if err != nil {
		return writeErr(emptyPreReviewOutput(), err)
	}
	secrets = collectConfiguredSecrets(cfg)
	profile, err := prompt.LoadProfile(cfg.PromptsFile)
	if err != nil {
		return writeErr(emptyPreReviewOutput(), err)
	}

	out, err := executePreReview(ctx, cfg, profile, mcpserver.PreReviewInput{
		Workdir:    absDir,
		BaseRef:    *baseRef,
		Repository: *repo,
		Reviewer:   *reviewerName,
		Focus:      *focus,
	})
	if err != nil {
		return writeErr(out, err)
	}
	scrubbed := mcpserver.NormalizePreReviewOutput(out, secrets)
	return writeJSON(stdout, stderr, &scrubbed)
}

func executePreReview(ctx context.Context, cfg *config.Config, profile prompt.Profile, req mcpserver.PreReviewInput) (*mcpserver.PreReviewOutput, error) {
	start := time.Now()
	out := emptyPreReviewOutput()
	finishErr := func(err error) (*mcpserver.PreReviewOutput, error) {
		out.OK = false
		out.Outcome = contract.OutcomeFor(nil, err)
		if ref, ok := errors.AsType[*contract.RefusalError](err); ok {
			out.RefusalCode = ref.Code
		}
		out.RefusalDetail = err.Error()
		out.Seconds = time.Since(start).Seconds()
		return out, err
	}

	overrideName := strings.TrimSpace(req.Reviewer)
	if overrideName != "" {
		if _, ok := cfg.Reviewers[overrideName]; !ok {
			return finishErr(contract.NewRefusal(contract.RefusalConfigInvalid, fmt.Sprintf("reviewer %q is not configured", overrideName)))
		}
	}
	var maxDiffBytes int64
	if cfg.Policy.MaxDiffBytes != nil {
		maxDiffBytes = *cfg.Policy.MaxDiffBytes
	}
	var scanTimeout time.Duration
	if cfg.PreReview.SecretScanTimeoutSeconds != nil && *cfg.PreReview.SecretScanTimeoutSeconds > 0 {
		scanTimeout = time.Duration(*cfg.PreReview.SecretScanTimeoutSeconds) * time.Second
	}
	router, err := routing.NewRouter(cfg, reviewerFactory(cfg))
	if err != nil {
		return finishErr(err)
	}

	res, err := prereview.Run(ctx, prereview.RunOptions{
		Dir:               req.Workdir,
		BaseRef:           req.BaseRef,
		AllowedRoots:      cfg.PreReview.AllowedRoots,
		Repository:        req.Repository,
		Focus:             req.Focus,
		Reviewer:          overrideName,
		Profile:           profile,
		Router:            router,
		SecretScanCmd:     cfg.PreReview.SecretScanCmd,
		SecretScanTimeout: scanTimeout,
		MaxDiffBytes:      maxDiffBytes,
	})
	populatePreReviewOutput(out, res)
	if err != nil {
		return finishErr(err)
	}
	out.OK = true
	out.Outcome = contract.OutcomeOK
	out.Seconds = time.Since(start).Seconds()
	return out, nil
}

func emptyPreReviewOutput() *mcpserver.PreReviewOutput {
	return &mcpserver.PreReviewOutput{
		Schema:           contract.SchemaVersion,
		ChangedPaths:     []string{},
		UntrackedPaths:   []string{},
		FallbackAttempts: []contract.FallbackAttempt{},
		FilesRead:        []contract.FileRead{},
	}
}

func populatePreReviewOutput(out *mcpserver.PreReviewOutput, res *prereview.Result) {
	if res == nil {
		return
	}
	if res.Report != nil {
		out.RepoRoot = res.Report.RepoRoot
		out.BaseRef = res.Report.BaseRef
		out.HeadSHA = res.Report.HeadSHA
		out.UnbornHead = res.Report.UnbornHead
		out.DiffBytes = res.Report.DiffBytes
		if res.Report.ChangedPaths != nil {
			out.ChangedPaths = slices.Clone(res.Report.ChangedPaths)
		}
		if res.Report.UntrackedPaths != nil {
			out.UntrackedPaths = slices.Clone(res.Report.UntrackedPaths)
		}
	}
	if res.SecretScan != nil {
		sc := *res.SecretScan
		out.SecretScan = &sc
	}
	out.Verdict = res.Verdict
	out.Prompt = res.Prompt
	out.Tier = res.Tier
	out.TierReason = res.TierReason
	out.Stage = res.Stage
	out.Stage1Reviewer = res.Stage1Reviewer
	out.Stage1Model = res.Stage1Model
	out.Stage1Verdict = res.Stage1Verdict
	out.ReviewerUsed = res.ReviewerUsed
	out.ReviewerModel = res.ReviewerModel
	out.PrimaryReviewer = res.PrimaryReviewer
	out.PrimaryRefusal = res.PrimaryRefusal
	if res.FallbackAttempts != nil {
		out.FallbackAttempts = slices.Clone(res.FallbackAttempts)
	}
	if res.FilesRead != nil {
		out.FilesRead = slices.Clone(res.FilesRead)
	}
	if res.Usage != (contract.Usage{}) {
		u := res.Usage
		out.Usage = &u
	}
}

func writePreReviewUsage(w io.Writer) error {
	_, err := fmt.Fprintf(w,
		"Usage: %s pre-review --config PATH [--dir PATH] [options]\n\n"+
			"Options:\n"+
			"  --config PATH           Path to TOML configuration file\n"+
			"  --dir PATH              Local Git worktree directory (default .)\n"+
			"  --base-ref REF          Optional base branch or commit ref\n"+
			"  --repository OWNER/NAME Optional repository label for prompt addons\n"+
			"  --reviewer NAME         Optional configured reviewer name override\n"+
			"  --focus TEXT            Optional narrow focus note for the reviewer\n"+
			"  -h, --help              Print this usage message\n",
		binaryName,
	)
	return err
}
