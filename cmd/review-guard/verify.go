package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/mikomiel/review-guard/internal/config"
	"github.com/mikomiel/review-guard/internal/contract"
	"github.com/mikomiel/review-guard/internal/forge"
	"github.com/mikomiel/review-guard/internal/forge/github"
)

func runVerify(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	start := time.Now()
	if err := ctx.Err(); err != nil {
		_, _ = fmt.Fprintf(stderr, "%s: %v\n", binaryName, err)
		return contract.ExitUnexpected
	}

	fs := flag.NewFlagSet(binaryName+" verify", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.Usage = func() {}
	cfgPath := fs.String("config", "", "path to TOML configuration file")
	forgeName := fs.String("forge", "", "forge adapter: github or forgejo (auto-selected when only one is enabled)")
	repo := fs.String("repository", "", "target repository in OWNER/NAME form")
	prNum := fs.Int("pull-request", 0, "pull request number")
	expectedBase := fs.String("expected-base", "", "optional expected base commit SHA")
	expectedHead := fs.String("expected-head", "", "optional expected head commit SHA")

	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			if werr := writeVerifyUsage(stdout); werr != nil {
				_, _ = fmt.Fprintf(stderr, "%s: write usage: %v\n", binaryName, werr)
				return contract.ExitUnexpected
			}
			return contract.ExitOK
		}
		return contract.ExitRefusal
	}

	if rest := fs.Args(); len(rest) != 0 {
		_, _ = fmt.Fprintf(stderr, "%s: unexpected arguments for verify: %v\n", binaryName, rest)
		return contract.ExitRefusal
	}
	if strings.TrimSpace(*cfgPath) == "" {
		_, _ = fmt.Fprintf(stderr, "%s: verify --config is required\n", binaryName)
		return contract.ExitRefusal
	}
	if strings.TrimSpace(*repo) == "" {
		_, _ = fmt.Fprintf(stderr, "%s: verify --repository is required\n", binaryName)
		return contract.ExitRefusal
	}
	if *prNum <= 0 {
		_, _ = fmt.Fprintf(stderr, "%s: verify --pull-request must be positive\n", binaryName)
		return contract.ExitRefusal
	}

	result := contract.ReviewResult{
		Schema:      contract.SchemaVersion,
		Repository:  *repo,
		PullRequest: *prNum,
	}

	err := executeVerify(ctx, *cfgPath, *forgeName, *repo, *prNum, *expectedBase, *expectedHead, &result)
	result.Seconds = time.Since(start).Seconds()
	if err != nil {
		return writeVerifyError(stdout, stderr, &result, err)
	}
	result.OK = true
	return writeJSON(stdout, stderr, result)
}

func validateVerifySHA(raw, field string) error {
	if raw == "" {
		return nil
	}
	if strings.TrimSpace(raw) != raw || (len(raw) != 40 && len(raw) != 64) {
		return contract.NewRefusal(contract.RefusalRefInvalid, fmt.Sprintf("%s must be a full 40- or 64-character hex commit SHA", field))
	}
	for i := range len(raw) {
		ch := raw[i]
		if !((ch >= '0' && ch <= '9') || (ch >= 'a' && ch <= 'f') || (ch >= 'A' && ch <= 'F')) {
			return contract.NewRefusal(contract.RefusalRefInvalid, fmt.Sprintf("%s must be a full 40- or 64-character hex commit SHA", field))
		}
	}
	return nil
}

func executeVerify(ctx context.Context, cfgPath, requestedForge, repo string, prNum int, expectedBase, expectedHead string, result *contract.ReviewResult) error {
	if err := validateVerifySHA(expectedBase, "--expected-base"); err != nil {
		return err
	}
	if err := validateVerifySHA(expectedHead, "--expected-head"); err != nil {
		return err
	}
	cfg, err := config.LoadFile(cfgPath)
	if err != nil {
		return err
	}
	sel, err := selectForge(cfg, requestedForge, *cfg.Policy.MaxDiffBytes)
	if err != nil {
		return err
	}
	return executeVerifyWithForge(ctx, sel.client, *cfg.Policy.MaxDiffBytes, repo, prNum, expectedBase, expectedHead, result)
}

func executeVerifyWithClient(
	ctx context.Context,
	client *github.Client,
	maxDiffBytes int64,
	repo string,
	prNum int,
	expectedBase, expectedHead string,
	result *contract.ReviewResult,
) error {
	return executeVerifyWithForge(ctx, client, maxDiffBytes, repo, prNum, expectedBase, expectedHead, result)
}

func executeVerifyWithForge(
	ctx context.Context,
	client forge.Forge,
	maxDiffBytes int64,
	repo string,
	prNum int,
	expectedBase, expectedHead string,
	result *contract.ReviewResult,
) error {
	if err := validateVerifySHA(expectedBase, "--expected-base"); err != nil {
		return err
	}
	if err := validateVerifySHA(expectedHead, "--expected-head"); err != nil {
		return err
	}

	identity, err := client.GetIdentity(ctx)
	if err != nil {
		return err
	}
	result.ReviewerIdentity = identity

	pr, err := client.GetPullRequest(ctx, repo, prNum)
	if err != nil {
		return err
	}
	result.Repository = pr.Repository
	result.PullRequest = pr.Number
	result.Base = pr.BaseSHA
	result.Head = pr.HeadSHA
	result.Author = pr.Author
	if strings.EqualFold(identity, pr.Author) {
		return contract.NewRefusal(contract.RefusalIdentityIsAuthor, fmt.Sprintf("reviewer identity %q cannot review its own pull request", identity))
	}

	if expectedBase != "" && !strings.EqualFold(pr.BaseSHA, expectedBase) {
		return contract.NewRefusal(contract.RefusalBaseMismatch, fmt.Sprintf("pull request base %s does not match expected %s", pr.BaseSHA, expectedBase))
	}
	if expectedHead != "" && !strings.EqualFold(pr.HeadSHA, expectedHead) {
		return contract.NewRefusal(contract.RefusalHeadMismatch, fmt.Sprintf("pull request head %s does not match expected %s", pr.HeadSHA, expectedHead))
	}
	if (pr.State == "" || strings.EqualFold(pr.State, "open")) && pr.HasMergeConflict() {
		return contract.NewRefusal(contract.RefusalMergeConflict, "pull request has a merge conflict")
	}

	diff, err := client.CompareDiff(ctx, repo, pr.BaseSHA, pr.HeadSHA, maxDiffBytes)
	if err != nil {
		return err
	}
	result.DiffSHA256 = diff.DiffSHA256
	result.DiffBytes = diff.DiffBytes
	result.ChangedPaths = diff.ChangedPaths
	return nil
}

func writeVerifyError(stdout, stderr io.Writer, result *contract.ReviewResult, err error) int {
	exitCode := contract.ExitCodeFor(err)
	result.OK = false
	if ref, ok := errors.AsType[*contract.RefusalError](err); ok {
		result.RefusalCode = ref.Code
		result.RefusalDetail = ref.Detail
	}
	_, _ = fmt.Fprintf(stderr, "%s: %v\n", binaryName, err)
	if wcode := writeJSON(stdout, stderr, result); wcode != contract.ExitOK {
		return wcode
	}
	return exitCode
}

func writeVerifyUsage(w io.Writer) error {
	_, err := fmt.Fprintf(w,
		"Usage: %s verify --config PATH --repository OWNER/NAME --pull-request N [--forge NAME] [--expected-base SHA] [--expected-head SHA]\n\n"+
			"Options:\n"+
			"  --config PATH           Path to TOML configuration file\n"+
			"  --forge NAME            Forge adapter: github or forgejo (auto-selected when unique)\n"+
			"  --repository OWNER/NAME Target repository\n"+
			"  --pull-request N        Pull request number\n"+
			"  --expected-base SHA     Expected base commit SHA\n"+
			"  --expected-head SHA     Expected head commit SHA\n"+
			"  -h, --help              Print this usage message\n",
		binaryName,
	)
	return err
}
