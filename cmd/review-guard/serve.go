package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net"
	"strconv"
	"strings"

	"github.com/mikomiel/review-guard/internal/config"
	"github.com/mikomiel/review-guard/internal/contract"
	"github.com/mikomiel/review-guard/internal/daemon"
	"github.com/mikomiel/review-guard/internal/engine"
	"github.com/mikomiel/review-guard/internal/forge/github"
	"github.com/mikomiel/review-guard/internal/prompt"
)

func runServe(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	if err := ctx.Err(); err != nil {
		_, _ = fmt.Fprintf(stderr, "%s: %v\n", binaryName, err)
		return contract.ExitUnexpected
	}

	fs := flag.NewFlagSet(binaryName+" serve", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.Usage = func() {}
	cfgPath := fs.String("config", "", "path to TOML configuration file")
	listenOverride := fs.String("listen", "", "optional listen address override (host:port; allows port 0)")

	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			if werr := writeServeUsage(stdout); werr != nil {
				_, _ = fmt.Fprintf(stderr, "%s: write usage: %v\n", binaryName, werr)
				return contract.ExitUnexpected
			}
			return contract.ExitOK
		}
		return contract.ExitRefusal
	}
	if rest := fs.Args(); len(rest) != 0 {
		_, _ = fmt.Fprintf(stderr, "%s: unexpected arguments for serve: %v\n", binaryName, rest)
		return contract.ExitRefusal
	}
	if strings.TrimSpace(*cfgPath) == "" {
		_, _ = fmt.Fprintf(stderr, "%s: serve --config is required\n", binaryName)
		return contract.ExitRefusal
	}
	if *listenOverride != "" {
		if err := validateServeListenAddr(*listenOverride); err != nil {
			_, _ = fmt.Fprintf(stderr, "%s: invalid serve --listen %q: %v\n", binaryName, *listenOverride, err)
			return contract.ExitRefusal
		}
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

	secret, err := daemon.LoadWebhookSecret(cfg.Triggers)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "%s: %v\n", binaryName, err)
		return contract.ExitCodeFor(err)
	}

	listenAddr := cfg.Triggers.ListenAddr
	if *listenOverride != "" {
		listenAddr = *listenOverride
	}
	if err := validateServeListenAddr(listenAddr); err != nil {
		_, _ = fmt.Fprintf(stderr, "%s: invalid listen address %q: %v\n", binaryName, listenAddr, err)
		return contract.ExitRefusal
	}

	var maxDiffBytes int64
	if cfg.Policy.MaxDiffBytes != nil {
		maxDiffBytes = *cfg.Policy.MaxDiffBytes
	}
	// Reuse one shared GitHub client across all webhook deliveries and reviews.
	client, err := github.NewClient(ghCfg, github.WithMaxDiffBytes(maxDiffBytes))
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "%s: %v\n", binaryName, err)
		return contract.ExitCodeFor(err)
	}

	logger := slog.New(slog.NewJSONHandler(stderr, nil))
	srv, err := daemon.NewWebhookServer(daemon.WebhookOptions{
		Triggers:    cfg.Triggers,
		Secret:      secret,
		Logger:      logger,
		RemoveLabel: client.RemoveLabel,
		FetchPRState: func(fetchCtx context.Context, repo string, number int) (*daemon.LivePRState, error) {
			pr, err := client.GetPullRequest(fetchCtx, repo, number)
			if err != nil {
				return nil, err
			}
			st := &daemon.LivePRState{
				State:          pr.State,
				Draft:          pr.Draft,
				Author:         pr.Author,
				BaseSHA:        pr.BaseSHA,
				HeadSHA:        pr.HeadSHA,
				Mergeable:      pr.Mergeable,
				MergeableState: pr.MergeableState,
			}
			if len(cfg.Triggers.SkipLabels) > 0 {
				ws, err := client.GetPullRequestWatchState(fetchCtx, repo, number)
				if err != nil || ws == nil {
					if err == nil {
						err = errors.New("watch state unavailable")
					}
					return nil, err
				}
				st.Labels = ws.Labels
				st.LabelActors = ws.LabelActors
				if strings.TrimSpace(ws.Author) != "" {
					st.Author = ws.Author
				}
				if ws.State != "" && !strings.EqualFold(ws.State, "OPEN") {
					st.State = ws.State
				}
			}
			return st, nil
		},
		ReviewPR: func(runCtx context.Context, req daemon.WebhookRequest) (*contract.ReviewResult, error) {
			return executeReviewWithClient(runCtx, cfg, client, profile, "", engine.RunRequest{
				Repository:    req.Repository,
				PullRequest:   req.PullRequest,
				Post:          engine.PostReview,
				ExpectedBase:  req.BaseSHA,
				ExpectedHead:  req.HeadSHA,
				RequireOpen:   true,
				DisallowDraft: !cfg.Triggers.AllowDrafts,
			}, stderr)
		},
		RefreshPR: func(runCtx context.Context, req daemon.WebhookRequest) (*contract.ReviewResult, error) {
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
				Repository:    req.Repository,
				PullRequest:   req.PullRequest,
				Post:          engine.PostReview,
				ExpectedBase:  req.BaseSHA,
				ExpectedHead:  req.HeadSHA,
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

	ln, err := net.Listen("tcp", listenAddr)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "%s: listen %q: %v\n", binaryName, listenAddr, err)
		return contract.ExitUnexpected
	}
	logger.Info("webhook server listening", "listen_addr", ln.Addr().String())

	err = srv.Serve(ctx, ln)
	if err == nil || errors.Is(err, context.Canceled) {
		return contract.ExitOK
	}
	_, _ = fmt.Fprintf(stderr, "%s: %v\n", binaryName, err)
	return contract.ExitCodeFor(err)
}

func validateServeListenAddr(addr string) error {
	if addr == "" || strings.TrimSpace(addr) != addr {
		return errors.New("address must be non-empty without surrounding whitespace")
	}
	for i := range len(addr) {
		c := addr[i]
		if c < 0x20 || c == 0x7f {
			return errors.New("address must not contain control characters")
		}
	}
	_, portStr, err := net.SplitHostPort(addr)
	if err != nil {
		return err
	}
	if portStr == "" {
		return errors.New("port must not be empty")
	}
	for i := range len(portStr) {
		if portStr[i] < '0' || portStr[i] > '9' {
			return errors.New("port must be numeric")
		}
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 0 || port > 65535 {
		return errors.New("port must be between 0 and 65535")
	}
	return nil
}

func writeServeUsage(w io.Writer) error {
	_, err := fmt.Fprintf(w,
		"Usage: %s serve --config PATH [--listen ADDR]\n\n"+
			"Options:\n"+
			"  --config PATH    Path to TOML configuration file\n"+
			"  --listen ADDR    Optional listen address override (host:port; allows port 0)\n"+
			"  -h, --help       Print this usage message\n",
		binaryName,
	)
	return err
}
