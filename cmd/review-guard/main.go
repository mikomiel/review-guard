package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"syscall"

	"github.com/mikomiel/review-guard/internal/buildinfo"
	"github.com/mikomiel/review-guard/internal/contract"
)

const binaryName = "review-guard"

type versionOutput struct {
	Name    string `json:"name"`
	Version string `json:"version"`
}

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	os.Exit(run(ctx, os.Args[1:], os.Stdout, os.Stderr))
}

func run(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	if err := ctx.Err(); err != nil {
		_, _ = fmt.Fprintf(stderr, "%s: %v\n", binaryName, err)
		return contract.ExitUnexpected
	}

	fs := flag.NewFlagSet(binaryName, flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.Usage = func() {}
	showVersion := fs.Bool("version", false, "print version information as JSON")

	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			if werr := writeUsage(stdout); werr != nil {
				_, _ = fmt.Fprintf(stderr, "%s: write usage: %v\n", binaryName, werr)
				return contract.ExitUnexpected
			}
			return contract.ExitOK
		}
		return contract.ExitRefusal
	}

	rest := fs.Args()
	if *showVersion {
		if len(rest) != 0 {
			_, _ = fmt.Fprintf(stderr, "%s: unexpected arguments with --version: %v\n", binaryName, rest)
			return contract.ExitRefusal
		}
		return writeJSON(stdout, stderr, versionOutput{Name: binaryName, Version: buildinfo.Version()})
	}

	if len(rest) == 0 {
		_ = writeUsage(stderr)
		return contract.ExitRefusal
	}

	switch rest[0] {
	case "version":
		if len(rest) != 1 {
			_, _ = fmt.Fprintf(stderr, "%s: unexpected arguments for version: %v\n", binaryName, rest[1:])
			return contract.ExitRefusal
		}
		return writeJSON(stdout, stderr, versionOutput{Name: binaryName, Version: buildinfo.Version()})
	case "config":
		return runConfig(ctx, rest[1:], stdout, stderr)
	case "doctor":
		return runDoctor(ctx, rest[1:], stdout, stderr)
	case "eval":
		return runEval(ctx, rest[1:], stdout, stderr)
	case "init-app":
		return runInitApp(ctx, rest[1:], stdout, stderr)
	case "mcp":
		return runMCP(ctx, rest[1:], stdout, stderr)
	case "poll":
		return runPoll(ctx, rest[1:], stdout, stderr)
	case "review":
		return runReview(ctx, rest[1:], stdout, stderr)
	case "serve":
		return runServe(ctx, rest[1:], stdout, stderr)
	case "verify":
		return runVerify(ctx, rest[1:], stdout, stderr)
	default:
		_, _ = fmt.Fprintf(stderr, "%s: unknown command %q\n", binaryName, rest[0])
		return contract.ExitRefusal
	}
}

func writeJSON(stdout, stderr io.Writer, v any) int {
	data, err := contract.MarshalDeterministicJSON(v)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "%s: encode json output: %v\n", binaryName, err)
		return contract.ExitUnexpected
	}
	data = append(data, '\n')
	if _, err := stdout.Write(data); err != nil {
		_, _ = fmt.Fprintf(stderr, "%s: write json output: %v\n", binaryName, err)
		return contract.ExitUnexpected
	}
	return contract.ExitOK
}

func writeUsage(w io.Writer) error {
	_, err := fmt.Fprintf(w,
		"Usage: %s [options] [command]\n\n"+
			"Commands:\n"+
			"  config init    Write a starter TOML configuration\n"+
			"  doctor         Validate configuration, local git, and optional forge probe\n"+
			"  eval           Score reviewers on your own cases\n"+
			"  init-app       Generate a least-privilege GitHub App Manifest\n"+
			"  mcp            Run the stdio MCP server\n"+
			"  poll           Poll GitHub pull requests for review labels and clean refreshes\n"+
			"  review         Run an exact-head pull request review\n"+
			"  serve          Run the HTTP webhook server for GitHub pull request events\n"+
			"  verify         Verify forge identity, pull request SHAs, and compare diff\n"+
			"  version        Print version information as JSON\n\n"+
			"Options:\n"+
			"  -version, --version    Print version information as JSON\n"+
			"  -h, --help             Print this usage message\n",
		binaryName,
	)
	return err
}
