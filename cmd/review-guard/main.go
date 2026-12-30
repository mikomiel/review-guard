package main

import (
	"context"
	"encoding/json/v2"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"syscall"

	"github.com/mikomiel/review-guard/internal/buildinfo"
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
		return 1
	}

	fs := flag.NewFlagSet(binaryName, flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.Usage = func() {}
	showVersion := fs.Bool("version", false, "print version information as JSON")

	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			if werr := writeUsage(stdout); werr != nil {
				_, _ = fmt.Fprintf(stderr, "%s: write usage: %v\n", binaryName, werr)
				return 1
			}
			return 0
		}
		return 2
	}

	rest := fs.Args()
	if *showVersion {
		if len(rest) != 0 {
			_, _ = fmt.Fprintf(stderr, "%s: unexpected arguments with --version: %v\n", binaryName, rest)
			return 2
		}
		return writeJSON(stdout, stderr, versionOutput{Name: binaryName, Version: buildinfo.Version()})
	}

	if len(rest) == 0 {
		_ = writeUsage(stderr)
		return 2
	}

	switch rest[0] {
	case "version":
		if len(rest) != 1 {
			_, _ = fmt.Fprintf(stderr, "%s: unexpected arguments for version: %v\n", binaryName, rest[1:])
			return 2
		}
		return writeJSON(stdout, stderr, versionOutput{Name: binaryName, Version: buildinfo.Version()})
	default:
		_, _ = fmt.Fprintf(stderr, "%s: unknown command %q\n", binaryName, rest[0])
		return 2
	}
}

func writeJSON(stdout, stderr io.Writer, v any) int {
	data, err := json.Marshal(v, json.Deterministic(true))
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "%s: encode json output: %v\n", binaryName, err)
		return 1
	}
	data = append(data, '\n')
	if _, err := stdout.Write(data); err != nil {
		_, _ = fmt.Fprintf(stderr, "%s: write json output: %v\n", binaryName, err)
		return 1
	}
	return 0
}

func writeUsage(w io.Writer) error {
	_, err := fmt.Fprintf(w,
		"Usage: %s [options] [command]\n\n"+
			"Commands:\n"+
			"  version    Print version information as JSON\n\n"+
			"Options:\n"+
			"  -version, --version    Print version information as JSON\n"+
			"  -h, --help             Print this usage message\n",
		binaryName,
	)
	return err
}
