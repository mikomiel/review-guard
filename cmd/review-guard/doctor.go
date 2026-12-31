package main

import (
	"bytes"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strings"
	"time"

	"github.com/mikomiel/review-guard/internal/config"
	"github.com/mikomiel/review-guard/internal/contract"
	"github.com/mikomiel/review-guard/internal/forge/github"
	"github.com/mikomiel/review-guard/internal/prompt"
	"github.com/mikomiel/review-guard/internal/routing"
)

const (
	doctorGitTimeout  = 5 * time.Second
	doctorMaxGitBytes = 4096
)

type doctorReviewerStatus struct {
	Kind         string `json:"kind"`
	APIKeyEnvSet bool   `json:"api_key_env_set"`
}

type doctorReport struct {
	Schema             string                          `json:"schema"`
	OK                 bool                            `json:"ok"`
	ConfigValid        bool                            `json:"config_valid"`
	GitHubEnabled      bool                            `json:"github_enabled"`
	ForgejoEnabled     bool                            `json:"forgejo_enabled,omitzero"`
	KeySource          string                          `json:"key_source"`
	KeyEnvSet          *bool                           `json:"key_env_set,omitzero"`
	ForgejoTokenSource string                          `json:"forgejo_token_source,omitzero"`
	ForgejoTokenEnvSet *bool                           `json:"forgejo_token_env_set,omitzero"`
	ForgejoIdentity    string                          `json:"forgejo_identity,omitzero"`
	Reviewers          map[string]doctorReviewerStatus `json:"reviewers,omitzero"`
	GitAvailable       bool                            `json:"git_available"`
	GitVersion         string                          `json:"git_version,omitzero"`
	Probe              *github.ProbeResult             `json:"probe,omitzero"`
	Warnings           []string                        `json:"warnings,omitzero"`
	RefusalCode        contract.RefusalCode            `json:"refusal_code,omitzero"`
	RefusalDetail      string                          `json:"refusal_detail,omitzero"`
}

type boundedBuf struct {
	buf   bytes.Buffer
	limit int
}

func (b *boundedBuf) Write(p []byte) (int, error) {
	rem := b.limit - b.buf.Len()
	if rem > 0 {
		if len(p) > rem {
			_, _ = b.buf.Write(p[:rem])
		} else {
			_, _ = b.buf.Write(p)
		}
	}
	return len(p), nil
}

func runDoctor(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	if err := ctx.Err(); err != nil {
		_, _ = fmt.Fprintf(stderr, "%s: %v\n", binaryName, err)
		return contract.ExitUnexpected
	}

	fs := flag.NewFlagSet(binaryName+" doctor", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.Usage = func() {}
	cfgPath := fs.String("config", "", "path to TOML configuration file")
	forgeName := fs.String("forge", "", "forge adapter for --probe: github or forgejo (auto-selected when only one is enabled)")
	probe := fs.Bool("probe", false, "verify forge identity and (for GitHub) token minting and rate limits")

	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			if werr := writeDoctorUsage(stdout); werr != nil {
				_, _ = fmt.Fprintf(stderr, "%s: write usage: %v\n", binaryName, werr)
				return contract.ExitUnexpected
			}
			return contract.ExitOK
		}
		return contract.ExitRefusal
	}

	if rest := fs.Args(); len(rest) != 0 {
		_, _ = fmt.Fprintf(stderr, "%s: unexpected arguments for doctor: %v\n", binaryName, rest)
		return contract.ExitRefusal
	}
	if strings.TrimSpace(*cfgPath) == "" {
		_, _ = fmt.Fprintf(stderr, "%s: doctor --config is required\n", binaryName)
		return contract.ExitRefusal
	}

	report := doctorReport{
		Schema:    contract.SchemaVersion,
		KeySource: "none",
	}
	err := executeDoctor(ctx, *cfgPath, *forgeName, *probe, &report)
	if err != nil {
		report.OK = false
		exitCode := contract.ExitCodeFor(err)
		if ref, ok := errors.AsType[*contract.RefusalError](err); ok {
			report.RefusalCode = ref.Code
			report.RefusalDetail = ref.Detail
		}
		_, _ = fmt.Fprintf(stderr, "%s: %v\n", binaryName, err)
		if wcode := writeJSON(stdout, stderr, report); wcode != contract.ExitOK {
			return wcode
		}
		return exitCode
	}
	if !report.GitAvailable {
		report.OK = false
		report.RefusalDetail = "git binary is unavailable"
		_, _ = fmt.Fprintf(stderr, "%s: git binary is unavailable\n", binaryName)
		if wcode := writeJSON(stdout, stderr, report); wcode != contract.ExitOK {
			return wcode
		}
		return contract.ExitRefusal
	}
	report.OK = true
	return writeJSON(stdout, stderr, report)
}

func executeDoctor(ctx context.Context, cfgPath, requestedForge string, doProbe bool, report *doctorReport) error {
	report.GitAvailable, report.GitVersion = detectGitVersion(ctx)

	cfg, err := config.LoadFile(cfgPath)
	if err != nil {
		return err
	}
	if _, err := prompt.LoadProfile(cfg.PromptsFile); err != nil {
		return err
	}
	report.ConfigValid = true
	report.Warnings = routing.SingleProviderWarnings(cfg)

	ghCfg := cfg.Forge.GitHub
	report.GitHubEnabled = githubConfigEnabled(ghCfg)

	switch {
	case ghCfg.PrivateKeyFile != "":
		report.KeySource = "file"
	case ghCfg.PrivateKeyEnv != "":
		report.KeySource = "env"
		envSet := os.Getenv(ghCfg.PrivateKeyEnv) != ""
		report.KeyEnvSet = &envSet
	case len(ghCfg.PrivateKeyCmd) > 0:
		report.KeySource = "cmd"
	default:
		report.KeySource = "none"
	}

	fjCfg := cfg.Forge.Forgejo
	report.ForgejoEnabled = forgejoConfigEnabled(fjCfg)
	switch {
	case fjCfg.TokenFile != "":
		report.ForgejoTokenSource = "file"
	case fjCfg.TokenEnv != "":
		report.ForgejoTokenSource = "env"
		envSet := os.Getenv(fjCfg.TokenEnv) != ""
		report.ForgejoTokenEnvSet = &envSet
	case report.ForgejoEnabled:
		report.ForgejoTokenSource = "none"
	}

	if len(cfg.Reviewers) > 0 {
		reviewers := make(map[string]doctorReviewerStatus, len(cfg.Reviewers))
		for name, rc := range cfg.Reviewers {
			reviewers[name] = doctorReviewerStatus{
				Kind:         rc.Kind,
				APIKeyEnvSet: rc.APIKeyEnv != "" && os.Getenv(rc.APIKeyEnv) != "",
			}
		}
		report.Reviewers = reviewers
	}

	if doProbe {
		var maxDiffBytes int64
		if cfg.Policy.MaxDiffBytes != nil {
			maxDiffBytes = *cfg.Policy.MaxDiffBytes
		}
		sel, err := selectForge(cfg, requestedForge, maxDiffBytes)
		if err != nil {
			return err
		}
		if sel.kind == "forgejo" {
			identity, err := sel.forgejoClient.GetIdentity(ctx)
			if err != nil {
				return err
			}
			report.ForgejoIdentity = identity
		} else {
			res, err := sel.githubClient.Probe(ctx)
			if err != nil {
				return err
			}
			report.Probe = res
		}
	}
	return nil
}

func detectGitVersion(ctx context.Context) (bool, string) {
	gitCtx, cancel := context.WithTimeout(ctx, doctorGitTimeout)
	defer cancel()

	cmd := exec.CommandContext(gitCtx, "git", "--version")
	cmd.Stdin = nil
	cmd.WaitDelay = 2 * time.Second
	var out, errOut boundedBuf
	out.limit = doctorMaxGitBytes
	errOut.limit = doctorMaxGitBytes
	cmd.Stdout = &out
	cmd.Stderr = &errOut

	if err := cmd.Run(); err != nil {
		return false, ""
	}
	line, _, _ := strings.Cut(strings.ReplaceAll(out.buf.String(), "\r", ""), "\n")
	return true, strings.TrimSpace(line)
}

func writeDoctorUsage(w io.Writer) error {
	_, err := fmt.Fprintf(w,
		"Usage: %s doctor --config PATH [--forge NAME] [--probe]\n\n"+
			"Options:\n"+
			"  --config PATH    Path to TOML configuration file\n"+
			"  --forge NAME     Forge adapter for --probe: github or forgejo (auto-selected when unique)\n"+
			"  --probe          Verify forge identity and (for GitHub) token minting and rate limits\n"+
			"  -h, --help       Print this usage message\n",
		binaryName,
	)
	return err
}
