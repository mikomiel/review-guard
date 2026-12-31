package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/mikomiel/review-guard/internal/buildinfo"
	"github.com/mikomiel/review-guard/internal/config"
	"github.com/mikomiel/review-guard/internal/contract"
	"github.com/mikomiel/review-guard/internal/eval"
	"github.com/mikomiel/review-guard/internal/prompt"
)

func runEvalCompare(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet(binaryName+" eval compare", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.Usage = func() {}
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			_, werr := fmt.Fprintf(stdout, "Usage: %s eval compare A.json[#reviewer] B.json[#reviewer]\n\n"+
				"Compares two eval reports of the same corpus. It sends nothing. Add #reviewer\n"+
				"when a report has more than one reviewer.\n", binaryName)
			return contract.ExitCodeFor(werr)
		}
		return contract.ExitRefusal
	}
	fail := func(err error) int {
		_, _ = fmt.Fprintf(stderr, "%s: eval compare: %v\n", binaryName, err)
		return contract.ExitCodeFor(err)
	}
	if fs.NArg() != 2 {
		return fail(contract.NewRefusal(contract.RefusalArgumentInvalid, "exactly two reports are required"))
	}
	comparison, err := eval.Compare(fs.Arg(0), fs.Arg(1))
	if err != nil {
		return fail(err)
	}
	comparison.WriteSummary(stderr)
	return writeJSON(stdout, stderr, comparison)
}

func runEval(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	if len(args) > 0 && args[0] == "compare" {
		return runEvalCompare(args[1:], stdout, stderr)
	}
	fs := flag.NewFlagSet(binaryName+" eval", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.Usage = func() {}
	corpusPath := fs.String("corpus", "", "JSON corpus `file`")
	cfgPath := fs.String("config", "", "TOML configuration `file`")
	reviewers := fs.String("reviewer", eval.RoutingName, "comma list of reviewer `names`; @routing runs the configured tiers")
	runs := fs.Int("runs", 1, "reviews of each case by each reviewer")
	only := fs.String("only", "", "run only the case with this `id`")
	output := fs.String("output", "", "also write the JSON report to this new `file`")
	maxCalls := fs.Int("max-calls", 0, "hard limit on model calls, required with --accept-cost")
	acceptCost := fs.Bool("accept-cost", false, "agree to paid model calls; without it only the plan is printed")
	includeFindings := fs.Bool("include-findings", false, "copy finding text into the report; it can quote private code")
	repoRoot := fs.String("repo-root", "", "`directory` that holds OWNER/NAME.git, the bare repository of the git cases")
	repository := fs.String("repository", "", "`OWNER/NAME` of the bare repository below --repo-root")

	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			_, werr := fmt.Fprintf(stdout, "Usage: %s eval --corpus FILE --config FILE [options]\n"+
				"       %s eval compare A.json[#reviewer] B.json[#reviewer]\n\nOptions:\n", binaryName, binaryName)
			fs.SetOutput(stdout)
			fs.PrintDefaults()
			return contract.ExitCodeFor(werr)
		}
		return contract.ExitRefusal
	}
	fail := func(err error) int {
		_, _ = fmt.Fprintf(stderr, "%s: eval: %v\n", binaryName, err)
		return contract.ExitCodeFor(err)
	}
	refuse := func(detail string) int {
		return fail(contract.NewRefusal(contract.RefusalArgumentInvalid, detail))
	}
	if len(fs.Args()) != 0 || *corpusPath == "" || *cfgPath == "" {
		return refuse("--corpus and --config are required and no other arguments are allowed")
	}

	cfg, err := config.LoadFile(*cfgPath)
	if err != nil {
		return fail(err)
	}
	profile, err := prompt.LoadProfile(cfg.PromptsFile)
	if err != nil {
		return fail(err)
	}
	corpus, digest, err := eval.LoadCorpus(*corpusPath)
	if err != nil {
		return fail(err)
	}
	if *repoRoot != "" {
		if *repoRoot, err = filepath.Abs(*repoRoot); err != nil {
			return refuse(fmt.Sprintf("resolve --repo-root: %v", err))
		}
	}
	names := strings.Split(*reviewers, ",")
	for i := range names {
		names[i] = strings.TrimSpace(names[i])
	}
	ev, err := eval.Prepare(ctx, eval.Options{
		Config: cfg, Factory: reviewerFactory(cfg),
		Corpus: corpus, CorpusSHA256: digest,
		Reviewers: names, Runs: *runs, Only: *only,
		MaxCalls: *maxCalls, IncludeFindings: *includeFindings,
		Version: buildinfo.Version(), Profile: profile,
		RepoRoot: *repoRoot, Repository: *repository,
	})
	if err != nil {
		return fail(err)
	}
	if !*acceptCost {
		if code := writeJSON(stdout, stderr, ev.Plan()); code != contract.ExitOK {
			return code
		}
		return refuse(fmt.Sprintf("nothing was sent: %d reviews are planned with at most %d model calls; add --accept-cost and --max-calls N to run them",
			ev.Plan().Reviews, ev.Plan().MaxModelCalls))
	}

	if *maxCalls < ev.Plan().Reviews {
		return refuse(fmt.Sprintf("--max-calls must be at least the %d planned reviews", ev.Plan().Reviews))
	}

	// Create the file before the first paid call. O_EXCL refuses an existing
	// file and a symlink.
	var out *os.File
	if *output != "" {
		if out, err = os.OpenFile(*output, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600); err != nil {
			return refuse(fmt.Sprintf("create --output file: %v", err))
		}
	}
	report := ev.Run(ctx)
	report.WriteSummary(stderr)
	code := writeJSON(stdout, stderr, report)
	if out != nil {
		if werr := writeJSON(out, stderr, report); werr != contract.ExitOK {
			code = werr
		}
		if err := out.Close(); err != nil {
			return fail(err)
		}
	}
	if code == contract.ExitOK && !report.Complete {
		return contract.ExitRefusal
	}
	return code
}
