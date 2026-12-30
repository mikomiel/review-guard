package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"strings"

	"github.com/mikomiel/review-guard/internal/contract"
	"github.com/mikomiel/review-guard/internal/initapp"
)

type initAppOutput struct {
	Schema       string           `json:"schema"`
	OK           bool             `json:"ok"`
	Manifest     initapp.Manifest `json:"manifest"`
	Instructions string           `json:"instructions"`
}

func runInitApp(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	if err := ctx.Err(); err != nil {
		_, _ = fmt.Fprintf(stderr, "%s: %v\n", binaryName, err)
		return contract.ExitUnexpected
	}

	fs := flag.NewFlagSet(binaryName+" init-app", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.Usage = func() {}
	name := fs.String("name", "", "GitHub App name (default review-guard)")
	appURL := fs.String("url", "", "GitHub App homepage URL (https:// only)")
	redirectURL := fs.String("redirect-url", "", "optional manifest creation redirect URL")
	webhookURL := fs.String("webhook-url", "", "optional https:// webhook URL (enables webhooks)")
	public := fs.Bool("public", false, "mark the GitHub App as public")
	format := fs.String("format", "json", "output format: json or manifest")

	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			if werr := writeInitAppUsage(stdout); werr != nil {
				_, _ = fmt.Fprintf(stderr, "%s: write usage: %v\n", binaryName, werr)
				return contract.ExitUnexpected
			}
			return contract.ExitOK
		}
		return contract.ExitRefusal
	}

	if rest := fs.Args(); len(rest) != 0 {
		_, _ = fmt.Fprintf(stderr, "%s: unexpected arguments for init-app: %v\n", binaryName, rest)
		return contract.ExitRefusal
	}

	outFormat := strings.TrimSpace(*format)
	if outFormat != "json" && outFormat != "manifest" {
		_, _ = fmt.Fprintf(stderr, "%s: invalid init-app --format %q (expected json or manifest)\n", binaryName, *format)
		return contract.ExitRefusal
	}

	manifest, err := initapp.BuildManifest(initapp.Options{
		Name:        *name,
		URL:         *appURL,
		RedirectURL: *redirectURL,
		WebhookURL:  *webhookURL,
		Public:      *public,
	})
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "%s: %v\n", binaryName, err)
		return contract.ExitCodeFor(err)
	}

	if outFormat == "manifest" {
		return writeJSON(stdout, stderr, manifest)
	}
	return writeJSON(stdout, stderr, initAppOutput{
		Schema:       contract.SchemaVersion,
		OK:           true,
		Manifest:     manifest,
		Instructions: initapp.Instructions(manifest),
	})
}

func writeInitAppUsage(w io.Writer) error {
	_, err := fmt.Fprintf(w,
		"Usage: %s init-app [--name NAME] [--url URL] [--redirect-url URL] [--webhook-url URL] [--public] [--format json|manifest]\n\n"+
			"Options:\n"+
			"  --name NAME            GitHub App name (default review-guard)\n"+
			"  --url URL              GitHub App homepage URL (https:// only)\n"+
			"  --redirect-url URL     Optional manifest creation redirect URL\n"+
			"  --webhook-url URL      Optional https:// webhook URL (enables webhooks)\n"+
			"  --public               Mark the GitHub App as public\n"+
			"  --format FORMAT        Output format: json or manifest (default json)\n"+
			"  -h, --help             Print this usage message\n",
		binaryName,
	)
	return err
}
