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

	"github.com/mikomiel/review-guard/internal/config"
	"github.com/mikomiel/review-guard/internal/contract"
)

type configInitOutput struct {
	OK     bool   `json:"ok"`
	Path   string `json:"path"`
	Tiered bool   `json:"tiered"`
}

func runConfig(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	if err := ctx.Err(); err != nil {
		_, _ = fmt.Fprintf(stderr, "%s: %v\n", binaryName, err)
		return contract.ExitUnexpected
	}
	if len(args) == 0 {
		_ = writeConfigUsage(stderr)
		return contract.ExitRefusal
	}
	switch args[0] {
	case "-h", "--help", "help":
		if err := writeConfigUsage(stdout); err != nil {
			_, _ = fmt.Fprintf(stderr, "%s: write usage: %v\n", binaryName, err)
			return contract.ExitUnexpected
		}
		return contract.ExitOK
	case "init":
		return runConfigInit(ctx, args[1:], stdout, stderr)
	default:
		_, _ = fmt.Fprintf(stderr, "%s: unknown config subcommand %q\n", binaryName, args[0])
		return contract.ExitRefusal
	}
}

func runConfigInit(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	if err := ctx.Err(); err != nil {
		_, _ = fmt.Fprintf(stderr, "%s: %v\n", binaryName, err)
		return contract.ExitUnexpected
	}

	fs := flag.NewFlagSet(binaryName+" config init", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.Usage = func() {}
	output := fs.String("output", "review-guard.toml", "output file path, or - for stdout")
	tiered := fs.Bool("tiered", false, "write the tiered multi-reviewer starter config")
	force := fs.Bool("force", false, "overwrite an existing output file")

	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			if werr := writeConfigInitUsage(stdout); werr != nil {
				_, _ = fmt.Fprintf(stderr, "%s: write usage: %v\n", binaryName, werr)
				return contract.ExitUnexpected
			}
			return contract.ExitOK
		}
		return contract.ExitRefusal
	}

	if rest := fs.Args(); len(rest) != 0 {
		_, _ = fmt.Fprintf(stderr, "%s: unexpected arguments for config init: %v\n", binaryName, rest)
		return contract.ExitRefusal
	}
	if strings.TrimSpace(*output) == "" {
		_, _ = fmt.Fprintf(stderr, "%s: config init --output must not be empty\n", binaryName)
		return contract.ExitRefusal
	}

	content := config.StarterTOML(*tiered)
	if *output == "-" {
		if _, err := io.WriteString(stdout, content); err != nil {
			_, _ = fmt.Fprintf(stderr, "%s: write starter config: %v\n", binaryName, err)
			return contract.ExitUnexpected
		}
		return contract.ExitOK
	}

	if *force {
		if err := writeFileAtomic(*output, content); err != nil {
			_, _ = fmt.Fprintf(stderr, "%s: %v\n", binaryName, err)
			return contract.ExitUnexpected
		}
	} else if err := writeFileExclusive(*output, content); err != nil {
		if errors.Is(err, os.ErrExist) {
			_, _ = fmt.Fprintf(stderr, "%s: refuse to overwrite existing file %q (pass --force to overwrite)\n", binaryName, *output)
			return contract.ExitRefusal
		}
		_, _ = fmt.Fprintf(stderr, "%s: %v\n", binaryName, err)
		return contract.ExitUnexpected
	}

	return writeJSON(stdout, stderr, configInitOutput{
		OK:     true,
		Path:   *output,
		Tiered: *tiered,
	})
}

func writeFileExclusive(path, content string) error {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o644)
	if err != nil {
		if errors.Is(err, os.ErrExist) {
			return err
		}
		return fmt.Errorf("open %q: %w", path, err)
	}
	committed := false
	defer func() {
		if !committed {
			_ = os.Remove(path)
		}
	}()

	if _, err := f.WriteString(content); err != nil {
		_ = f.Close()
		return fmt.Errorf("write %q: %w", path, err)
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return fmt.Errorf("sync %q: %w", path, err)
	}
	if err := f.Close(); err != nil {
		return fmt.Errorf("close %q: %w", path, err)
	}
	committed = true
	return nil
}

func writeFileAtomic(path, content string) error {
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, ".review-guard-init-*")
	if err != nil {
		return fmt.Errorf("create temp file in %q: %w", dir, err)
	}
	tmpPath := tmp.Name()
	committed := false
	defer func() {
		if !committed {
			_ = os.Remove(tmpPath)
		}
	}()

	if err := tmp.Chmod(0o644); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("chmod %q: %w", tmpPath, err)
	}
	if _, err := tmp.WriteString(content); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("write %q: %w", tmpPath, err)
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("sync %q: %w", tmpPath, err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("close %q: %w", tmpPath, err)
	}
	if err := os.Rename(tmpPath, path); err != nil {
		return fmt.Errorf("rename %q to %q: %w", tmpPath, path, err)
	}
	committed = true
	return nil
}

func writeConfigUsage(w io.Writer) error {
	_, err := fmt.Fprintf(w,
		"Usage: %s config <subcommand> [options]\n\n"+
			"Subcommands:\n"+
			"  init    Write a starter TOML configuration\n",
		binaryName,
	)
	return err
}

func writeConfigInitUsage(w io.Writer) error {
	_, err := fmt.Fprintf(w,
		"Usage: %s config init [--output PATH] [--tiered] [--force]\n\n"+
			"Options:\n"+
			"  --output PATH    Output file path, or - for stdout (default review-guard.toml)\n"+
			"  --tiered         Write the tiered multi-reviewer starter config\n"+
			"  --force          Overwrite an existing output file\n"+
			"  -h, --help       Print this usage message\n",
		binaryName,
	)
	return err
}
