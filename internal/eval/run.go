package eval

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"sync/atomic"
	"time"

	"github.com/mikomiel/review-guard/internal/config"
	"github.com/mikomiel/review-guard/internal/contract"
	"github.com/mikomiel/review-guard/internal/forge/forgejo"
	"github.com/mikomiel/review-guard/internal/gitproof"
	"github.com/mikomiel/review-guard/internal/prompt"
	"github.com/mikomiel/review-guard/internal/reviewer"
	"github.com/mikomiel/review-guard/internal/routing"
	"github.com/mikomiel/review-guard/internal/snapshot"
)

// RoutingName selects the configured tiers, fallback chains, and stages
// instead of one reviewer. It cannot collide with a reviewer name.
const RoutingName = "@routing"

// The reviewer sees these neutral values, never the case id or kind.
const (
	fakeRepository = "example-org/example-repo"
	fakeAuthor     = "contributor"
	fakeIdentity   = "review-guard[bot]"
	fakeBase       = "1f3d5b7a9c0e2f4d6b8a0c1e3f5d7b9a2c4e6f80"
	fakeHead       = "8a6c4e2f0b9d7f5e3c1a0b8d6f4e2c0a9b7d5f3e"
)

// Options configures an evaluation.
type Options struct {
	Config       *config.Config
	Factory      routing.Factory
	Corpus       *Corpus
	CorpusSHA256 string
	Reviewers    []string
	Runs         int
	Only         string
	// MaxCalls is the hard limit on model calls for Run.
	MaxCalls int
	// IncludeFindings copies finding text into the report.
	IncludeFindings bool
	Version         string
	Profile         prompt.Profile // zero value: built-in profile
	// RepoRoot/Repository.git is the bare repository of the git cases. Both are
	// required when a selected case uses git, and refused otherwise.
	RepoRoot   string
	Repository string
}

// Plan states what an evaluation can cost before anything is sent.
type Plan struct {
	Cases         []string `json:"cases"`
	Reviewers     []string `json:"reviewers"`
	Runs          int      `json:"runs"`
	Reviews       int      `json:"reviews"`
	MaxModelCalls int      `json:"max_model_calls"`
	// OutsideDiff lists defect cases whose defect path is not in the diff. This
	// is a warning: a defect can show in an unchanged file.
	OutsideDiff []string `json:"outside_diff,omitzero"`
	// The digests and the prompt make the free plan a freeze record.
	CorpusSHA256 string               `json:"corpus_sha256"`
	Prompt       *contract.PromptInfo `json:"prompt,omitzero"`
	ConfigSHA256 string               `json:"config_sha256"`
	// PrivateGlobsSHA256 is set when private globs filtered the git cases.
	PrivateGlobsSHA256 string `json:"private_globs_sha256,omitzero"`
}

// preparedCase holds diff and tarball only for an inline case. A git case is
// read again for each review, so memory does not grow with their number.
type preparedCase struct {
	Case
	tier    routing.Tier
	diff    []byte
	tarball []byte
	// defectInHead is false for a deleted file, which nobody can read.
	defectInHead bool
}

// Evaluation is a validated evaluation that is ready to run.
type Evaluation struct {
	opts   Options
	plan   Plan
	cases  []preparedCase
	meter  callMeter
	router *routing.Router
	reader *forgejo.LocalReader // nil without git cases
}

// Prepare validates the selection and builds every snapshot once, so that a
// bad case is refused before the first model call.
func Prepare(ctx context.Context, opts Options) (*Evaluation, error) {
	if opts.Runs < 1 || opts.Runs > 100 {
		return nil, invalid("runs must be between 1 and 100")
	}
	if slices.Contains(opts.Reviewers, RoutingName) && opts.Config.Classifier.EffectiveTierMode() == "escalate_only" {
		return nil, contract.NewRefusal(contract.RefusalConfigInvalid, `eval with @routing does not support classifier.tier.mode="escalate_only"; set classifier.tier.mode="off" or select explicit reviewers`)
	}
	for i, name := range opts.Reviewers {
		if _, ok := opts.Config.Reviewers[name]; !ok && name != RoutingName {
			return nil, contract.NewRefusal(contract.RefusalConfigInvalid, fmt.Sprintf("reviewer %q is not configured", name))
		}
		if slices.Contains(opts.Reviewers[:i], name) {
			return nil, invalid("reviewer %q is listed twice", name)
		}
	}
	ev := &Evaluation{opts: opts, plan: Plan{Reviewers: opts.Reviewers, Runs: opts.Runs}, meter: callMeter{limit: int64(opts.MaxCalls)}}
	var err error
	if ev.opts.Profile, err = opts.Profile.Resolve(); err != nil {
		return nil, err
	}
	if ev.router, err = routing.NewRouter(opts.Config, ev.meteredFactory); err != nil {
		return nil, err
	}
	ev.plan.CorpusSHA256, ev.plan.Prompt = opts.CorpusSHA256, ev.opts.Profile.Info()
	if ev.plan.ConfigSHA256, err = ev.router.Fingerprint(); err != nil {
		return nil, err
	}
	var selected []Case
	usesGit := false
	for _, tc := range opts.Corpus.Cases {
		if opts.Only == "" || tc.ID == opts.Only {
			selected = append(selected, tc)
			usesGit = usesGit || tc.Git != nil
		}
	}
	switch {
	case len(selected) == 0:
		return nil, invalid("no case has the id %q", opts.Only)
	case usesGit && (opts.RepoRoot == "" || opts.Repository == ""):
		return nil, invalid("--repo-root and --repository are required, because a selected case uses git")
	case usesGit:
		if ev.reader, err = forgejo.NewLocalReader(opts.RepoRoot, opts.Config.Forge.Forgejo.PrivatePathGlobs); err != nil {
			return nil, err
		}
		ev.plan.PrivateGlobsSHA256 = ev.privateGlobsDigest()
	case opts.RepoRoot != "" || opts.Repository != "":
		return nil, invalid("--repo-root and --repository are refused, because no selected case uses git")
	}
	for _, tc := range selected {
		pc, err := ev.prepareCase(ctx, tc)
		if ctx.Err() != nil {
			return nil, contract.WrapRefusal(contract.RefusalCancelled, "evaluation cancelled", ctx.Err())
		}
		if err != nil {
			return nil, fmt.Errorf("case %q: %w", tc.ID, err)
		}
		ev.cases = append(ev.cases, pc)
		ev.plan.Cases = append(ev.plan.Cases, tc.ID)
		for _, name := range opts.Reviewers {
			for _, backend := range ev.backends(name, pc.tier) {
				ev.plan.MaxModelCalls += opts.Runs * maxCalls(opts.Config.Reviewers[backend])
			}
		}
	}
	ev.plan.Reviews = len(ev.cases) * len(opts.Reviewers) * opts.Runs
	return ev, nil
}

// Plan returns the planned size of the evaluation.
func (ev *Evaluation) Plan() Plan { return ev.plan }

// backends lists every reviewer that one review in the tier can use, with
// fallbacks and the second stage.
func (ev *Evaluation) backends(name string, tier routing.Tier) []string {
	if name != RoutingName {
		return []string{name}
	}
	r := ev.opts.Config.Routing
	switch tier {
	case routing.TierDocs:
		return r.DocsChain()
	case routing.TierProtected:
		return append(r.ProtectedStage1Chain(), r.ProtectedStage2Chain()...)
	default:
		return r.OrdinaryChain()
	}
}

// maxCalls is the call count that one review can reach. A subprocess counts as
// one call because review-guard cannot see its requests.
func maxCalls(rc config.ReviewerConfig) int {
	if rc.Kind == "direct" {
		return rc.MaxTurns
	}
	return 1
}

func (ev *Evaluation) prepareCase(ctx context.Context, tc Case) (pc preparedCase, err error) {
	pc.Case = tc
	if tc.Git == nil {
		if pc.diff, err = gitproof.DiffTrees(ctx, tc.Base, tc.Head); err != nil {
			return pc, err
		}
		if pc.tarball, err = packTree(tc.Head); err != nil {
			return pc, err
		}
	}
	snap, err := ev.buildSnapshot(ctx, pc)
	if err != nil {
		return pc, err
	}
	defer func() { err = errors.Join(err, snap.Cleanup()) }()
	if snap.DiffBytes == 0 {
		return pc, invalid("the change has an empty diff")
	}
	pc.tier = routing.Classify(snap.ChangedPaths, snap.DiffBytes, ev.opts.Config.Policy).Tier
	if tc.Defect == nil {
		return pc, nil
	}
	inDiff := slices.Contains(snap.ChangedPaths, tc.Defect.Path)
	if tc.Kind == KindDefect && !inDiff {
		ev.plan.OutsideDiff = append(ev.plan.OutsideDiff, tc.ID)
	}
	if tc.Git == nil {
		_, pc.defectInHead = tc.Head[tc.Defect.Path]
		return pc, nil // LoadCorpus checked the place.
	}
	text, inHead, err := readTreeFile(snap.RepositoryDir, tc.Defect.Path)
	if err != nil {
		return pc, err
	}
	pc.defectInHead = inHead
	// A path that is changed but not in the head tree was deleted.
	return pc, tc.Defect.checkPlace(text, inDiff, inHead)
}

// readTreeFile reads a regular file of the built tree through os.Root. It
// reports false when the tree has no such file.
func readTreeFile(dir, name string) (string, bool, error) {
	root, err := os.OpenRoot(dir)
	if err != nil {
		return "", false, fmt.Errorf("open built tree: %w", err)
	}
	defer func() { _ = root.Close() }()
	if info, err := root.Lstat(name); err != nil || !info.Mode().IsRegular() {
		return "", false, nil
	}
	data, err := root.ReadFile(name)
	return string(data), err == nil, err
}

func packTree(files map[string]string) ([]byte, error) {
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	for _, name := range slices.Sorted(maps.Keys(files)) {
		// Like a forge tarball, one top directory holds the tree.
		hdr := &tar.Header{Name: "tree/" + name, Typeflag: tar.TypeReg, Mode: 0o600, Size: int64(len(files[name]))}
		if err := tw.WriteHeader(hdr); err != nil {
			return nil, err
		}
		if _, err := tw.Write([]byte(files[name])); err != nil {
			return nil, err
		}
	}
	err := errors.Join(tw.Close(), gz.Close())
	return buf.Bytes(), err
}

func (ev *Evaluation) buildSnapshot(ctx context.Context, pc preparedCase) (*snapshot.Snapshot, error) {
	opts := snapshot.BuildOptions{
		Repository: fakeRepository, PullRequest: 1,
		Base: fakeBase, Head: fakeHead,
		PRAuthor: fakeAuthor, ReviewerIdentity: fakeIdentity,
		Title: pc.Title, Body: pc.Body,
		CandidateDiff: pc.diff, TarballBytes: pc.tarball,
	}
	if limit := ev.opts.Config.Policy.MaxDiffBytes; limit != nil {
		opts.MaxDiffBytes = *limit
	}
	if pc.Git == nil {
		return snapshot.Build(ctx, opts)
	}

	if opts.MaxDiffBytes <= 0 {
		opts.MaxDiffBytes = snapshot.DefaultMaxDiffBytes // the reader has a smaller default
	}
	change, err := ev.reader.CompareDiff(ctx, ev.opts.Repository, pc.Git.Base, pc.Git.Head, opts.MaxDiffBytes)
	if err != nil {
		return nil, err
	}
	opts.CandidateDiff, opts.ChangedPaths = change.Diff, change.ChangedPaths
	tree, packed := io.Pipe()
	done := make(chan struct{})
	go func() {
		defer close(done)
		_, err := ev.reader.DownloadTarball(ctx, ev.opts.Repository, pc.Git.Head, 0, packed)
		_ = packed.CloseWithError(err)
	}()
	opts.TarballReader = tree
	snap, err := snapshot.Build(ctx, opts)
	// Stop the reader when Build failed before the end of the tree.
	_ = tree.Close()
	<-done
	return snap, err
}

// privateGlobsDigest makes the private globs visible in the report, because the
// commit ids do not fix the filtered tree. Order and repeats do not matter.
func (ev *Evaluation) privateGlobsDigest() string {
	globs := slices.Compact(slices.Sorted(slices.Values(ev.opts.Config.Forge.Forgejo.PrivatePathGlobs)))
	if len(globs) == 0 {
		return ""
	}
	h := sha256.New()
	for _, glob := range globs {
		_, _ = io.WriteString(h, glob+"\x00")
	}
	return hex.EncodeToString(h.Sum(nil))
}

// callMeter enforces the hard limit across all reviewers of an evaluation.
type callMeter struct {
	limit   int64
	used    atomic.Int64
	stopped atomic.Bool
}

func (m *callMeter) take() bool {
	if m.used.Add(1) > m.limit {
		m.used.Add(-1)
		m.stopped.Store(true)
		return false
	}
	return true
}

// meteredReviewer takes one call for each turn of a direct reviewer, or for
// each start of a subprocess. It cancels the review before a call over the
// limit; the cancellation is not retryable, so no fallback starts.
type meteredReviewer struct {
	inner   reviewer.Reviewer
	perTurn bool
	meter   *callMeter
}

func (r *meteredReviewer) Review(ctx context.Context, req reviewer.Request) (reviewer.Result, error) {
	if !r.perTurn {
		if !r.meter.take() {
			return reviewer.Result{}, contract.NewRefusal(contract.RefusalCancelled, "model call limit reached")
		}
		return r.inner.Review(ctx, req)
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	onTurn := req.OnTurnStart
	req.OnTurnStart = func() {
		if !r.meter.take() {
			cancel()
			return
		}
		if onTurn != nil {
			onTurn()
		}
	}
	return r.inner.Review(ctx, req)
}

func (ev *Evaluation) meteredFactory(name string) (reviewer.Reviewer, error) {
	inner, err := ev.opts.Factory(name)
	if err != nil {
		return nil, err
	}
	return &meteredReviewer{inner: inner, perTurn: ev.opts.Config.Reviewers[name].Kind == "direct", meter: &ev.meter}, nil
}

// Run executes the plan one review at a time. When it stops early the report
// has Complete set to false; the finished reviews stay in it.
func (ev *Evaluation) Run(ctx context.Context) *Report {
	report := &Report{
		Schema: ReportSchema, Version: ev.opts.Version, CorpusSHA256: ev.opts.CorpusSHA256,
		Cases: ev.plan.Cases, Runs: ev.opts.Runs, MaxCalls: ev.opts.MaxCalls,
		Prompt: ev.plan.Prompt, ConfigSHA256: ev.plan.ConfigSHA256, PrivateGlobsSHA256: ev.plan.PrivateGlobsSHA256,
	}
	for _, name := range ev.opts.Reviewers {
		rc := ev.opts.Config.Reviewers[name] // zero for @routing
		rr := ReviewerReport{Name: name, Effort: rc.Effort, MaxTurns: rc.MaxTurns}
		for _, pc := range ev.cases {
			for run := 1; run <= ev.opts.Runs && report.StopReason == ""; run++ {
				before := ev.meter.used.Load()
				rec, err := ev.review(ctx, name, pc)
				switch {
				case ctx.Err() != nil:
					report.StopReason = "cancelled"
				case ev.meter.stopped.Load():
					report.StopReason = "call_limit"
				case err != nil:
					report.StopReason, report.LocalErr = "local_error", err
				default:
					rec.Run, rec.ModelCalls = run, ev.meter.used.Load()-before
					rr.Results = append(rr.Results, rec)
				}
			}
		}
		rr.summarize()
		report.Reviewers = append(report.Reviewers, rr)
	}
	report.Complete = report.StopReason == ""
	report.ModelCalls = ev.meter.used.Load()
	return report
}

func (ev *Evaluation) review(ctx context.Context, name string, pc preparedCase) (Result, error) {
	rec := Result{Case: pc.ID, Kind: pc.Kind}
	snap, err := ev.buildSnapshot(ctx, pc)
	if err != nil {
		return rec, err
	}
	defer func() { _ = snap.Cleanup() }()

	override, tier := name, ""
	if name == RoutingName {
		override = ""
		tier = string(routing.Classify(snap.ChangedPaths, snap.DiffBytes, ev.opts.Config.Policy).Tier)
	}
	addons := routing.SelectAddons(ev.opts.Profile, fakeRepository, snap.ChangedPaths)
	rec.Addons = prompt.AddonNames(addons)
	text, err := prompt.BuildReviewPrompt(prompt.ReviewPromptOptions{
		Profile: ev.opts.Profile, Addons: addons,
		Repository: fakeRepository, PullRequest: 1,
		Base: fakeBase, Head: fakeHead,
		PRAuthor: fakeAuthor, ReviewerIdentity: fakeIdentity,
		Title: pc.Title, Body: pc.Body, Tier: tier,
		InterdiffStatus:  string(snap.InterdiffStatus),
		ChangedPaths:     snap.ChangedPaths,
		HasRepositoryDir: snap.RepositoryDir != "",
	})
	if err != nil {
		return rec, err
	}

	// A reviewer can record the resolved name of the snapshot directory.
	resolved, err := filepath.EvalSymlinks(snap.Dir)
	if err != nil {
		return rec, err
	}

	start := time.Now()
	out, runErr := ev.router.Run(ctx, routing.RunRequest{
		SnapshotDir: snap.Dir, UserPrompt: text,
		ChangedPaths: snap.ChangedPaths, DiffBytes: snap.DiffBytes,
		OverrideReviewer: override,
	})
	rec.Seconds = float64(time.Since(start).Milliseconds()) / 1000
	rec.score(pc.Case, out, runErr)
	rec.recordReads(pc.Case, out, snap.Dir, resolved)
	if !pc.defectInHead {
		rec.DefectRead = nil // "not read" would blame the reviewer
	}
	if ev.opts.IncludeFindings && out != nil && out.Verdict != nil {
		rec.FindingText = out.Verdict.Findings
	}
	return rec, nil
}
