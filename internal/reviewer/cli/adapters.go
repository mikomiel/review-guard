// Package cli implements read-only subprocess reviewer adapters for pi, vibe,
// claude, codex, and custom command backends with allowlisted environments,
// process-group reaping, optional Linux bwrap sandboxing, and constant-memory
// NDJSON stream reduction.
package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/mikomiel/review-guard/internal/config"
	"github.com/mikomiel/review-guard/internal/contract"
	"github.com/mikomiel/review-guard/internal/reviewer"
	"github.com/mikomiel/review-guard/internal/verdict"
)

const (
	defaultSystemPrompt = "You are a read-only code reviewer. Inspect the snapshot using only read-only inspection tools and return only a JSON object matching the review verdict schema."
	// codex sends the schema in strict mode, and the OpenAI API then refuses a
	// schema in which a property is not required. An empty value means "none".
	verdictJSONSchema = `{"type":"object","additionalProperties":false,"required":["verdict","verdict_basis","earlier_findings","findings","files_not_reviewed","files_read"],"properties":{"verdict":{"type":"string","enum":["APPROVE","REQUEST_CHANGES","REVIEW_INCOMPLETE"]},"verdict_basis":{"type":"string"},"earlier_findings":{"type":"array","items":{"type":"object","additionalProperties":false,"required":["status","reference","summary"],"properties":{"status":{"type":"string","enum":["resolved","still_present","superseded","wrong"]},"reference":{"type":"string"},"summary":{"type":"string"}}}},"findings":{"type":"array","items":{"type":"object","additionalProperties":false,"required":["severity","path","line","summary","detail","suggestion"],"properties":{"severity":{"type":"string","enum":["BLOCKER","IMPORTANT","OPTIONAL","PRE_EXISTING","RUNTIME_ONLY_GAP"]},"path":{"type":"string"},"line":{"type":"integer","minimum":0},"summary":{"type":"string"},"detail":{"type":"string"},"suggestion":{"type":"string"}}}},"files_not_reviewed":{"type":"array","items":{"type":"string"}},"files_read":{"type":"array","items":{"type":"object","additionalProperties":false,"required":["path","start_line","end_line"],"properties":{"path":{"type":"string"},"start_line":{"type":"integer","minimum":0},"end_line":{"type":"integer","minimum":0}}}}}}`
)

// Options configures a CLI reviewer adapter.
type Options struct {
	// Sandbox overrides cfg.Sandbox when non-empty ("" | "none" | "bwrap").
	Sandbox string
	// BwrapPath overrides the default "bwrap" binary name.
	BwrapPath string
	// TempBaseDir overrides os.TempDir() for isolated per-run 0700 directories.
	TempBaseDir string
	// LookPath overrides exec.LookPath for testing.
	LookPath func(string) (string, error)
}

// Adapter executes a configured CLI reviewer subprocess inside a confined,
// read-only workflow.
type Adapter struct {
	cfg         config.ReviewerConfig
	binary      string
	sandbox     string
	bwrapPath   string
	tempBaseDir string
	lookPath    func(string) (string, error)
}

var _ reviewer.Reviewer = (*Adapter)(nil)

// New validates cfg and opts, resolves the configured binary, and verifies
// bwrap availability when sandboxing is enabled.
func New(cfg config.ReviewerConfig, opts Options) (*Adapter, error) {
	defaultBin := ""
	switch cfg.Kind {
	case "pi", "vibe", "claude", "codex":
		defaultBin = cfg.Kind
	case "command":
		if strings.TrimSpace(cfg.Binary) == "" {
			return nil, contract.NewRefusal(contract.RefusalConfigInvalid, "command reviewer requires binary")
		}
	default:
		return nil, contract.NewRefusal(contract.RefusalConfigInvalid, fmt.Sprintf("unsupported CLI reviewer kind %q", cfg.Kind))
	}

	sandbox := opts.Sandbox
	if sandbox == "" {
		sandbox = cfg.Sandbox
	}
	switch sandbox {
	case "", "none", "bwrap":
	default:
		return nil, contract.NewRefusal(contract.RefusalConfigInvalid, fmt.Sprintf("invalid sandbox mode %q", sandbox))
	}

	binary := cfg.Binary
	if binary == "" {
		binary = defaultBin
	}
	if strings.ContainsRune(binary, 0) || strings.ContainsRune(cfg.Model, 0) || strings.ContainsRune(cfg.Effort, 0) {
		return nil, contract.NewRefusal(contract.RefusalConfigInvalid, "CLI reviewer configuration contains NUL byte")
	}
	for i, arg := range cfg.Args {
		if strings.ContainsRune(arg, 0) {
			return nil, contract.NewRefusal(contract.RefusalConfigInvalid, fmt.Sprintf("CLI reviewer args[%d] contains NUL byte", i))
		}
	}

	lookPath := opts.LookPath
	if lookPath == nil {
		lookPath = exec.LookPath
	}
	resolved, err := lookPath(binary)
	if err != nil {
		return nil, contract.NewRefusal(contract.RefusalReviewerUnavailable, fmt.Sprintf("reviewer %q binary %q not found", cfg.Kind, binary))
	}

	bwrapPath := opts.BwrapPath
	if bwrapPath == "" {
		bwrapPath = defaultBwrapBinary
	}
	if sandbox == "bwrap" {
		if _, _, err := buildBwrapArgs(bwrapPath, os.TempDir(), os.TempDir(), resolved, nil, lookPath); err != nil {
			return nil, err
		}
	}

	return &Adapter{
		cfg:         cfg,
		binary:      resolved,
		sandbox:     sandbox,
		bwrapPath:   bwrapPath,
		tempBaseDir: opts.TempBaseDir,
		lookPath:    lookPath,
	}, nil
}

// Review launches the configured CLI backend with allowlisted env, isolated
// temporary files, optional bwrap sandboxing, process-group reaping, and
// bounded constant-memory stdout/stderr processing.
func (a *Adapter) Review(ctx context.Context, req reviewer.Request) (res reviewer.Result, err error) {
	started := false
	defer func() { res.NoModelCall = err != nil && !started }()
	if err := ctx.Err(); err != nil {
		return reviewer.Result{}, contract.WrapRefusal(contract.RefusalCancelled, "CLI review cancelled", err)
	}
	cleanSnap, err := cleanPathArg(req.SnapshotDir, "snapshot directory")
	if err != nil {
		return reviewer.Result{}, err
	}
	if strings.TrimSpace(req.UserPrompt) == "" {
		return reviewer.Result{}, contract.NewRefusal(contract.RefusalArgumentInvalid, "user prompt is required")
	}
	if req.MaxTurns < 0 || req.MaxTokens < 0 || req.Timeout < 0 {
		return reviewer.Result{}, contract.NewRefusal(contract.RefusalArgumentInvalid, "max_turns, max_tokens, and timeout must not be negative")
	}

	runCtx := ctx
	if req.Timeout > 0 {
		var cancel context.CancelFunc
		runCtx, cancel = context.WithTimeoutCause(ctx, req.Timeout, errStepTimeout)
		defer cancel()
	}

	runDir, err := os.MkdirTemp(a.tempBaseDir, "review-guard-cli-*")
	if err != nil {
		return reviewer.Result{}, contract.WrapRefusal(contract.RefusalReviewerNotStarted, "create isolated CLI temp dir", err)
	}
	defer func() { _ = os.RemoveAll(runDir) }()
	if err := os.Chmod(runDir, 0o700); err != nil {
		return reviewer.Result{}, contract.WrapRefusal(contract.RefusalReviewerNotStarted, "chmod isolated CLI temp dir", err)
	}

	sysPrompt := req.SystemPrompt
	if sysPrompt == "" {
		sysPrompt = defaultSystemPrompt
	}
	sysPath := filepath.Join(runDir, "system-prompt.md")
	userPath := filepath.Join(runDir, "user-prompt.md")
	if err := writePrivateFile(sysPath, []byte(sysPrompt)); err != nil {
		return reviewer.Result{}, contract.WrapRefusal(contract.RefusalReviewerNotStarted, "write system prompt file", err)
	}
	if err := writePrivateFile(userPath, []byte(req.UserPrompt)); err != nil {
		return reviewer.Result{}, contract.WrapRefusal(contract.RefusalReviewerNotStarted, "write user prompt file", err)
	}

	spec, err := a.buildProcessSpec(cleanSnap, runDir, sysPath, userPath, sysPrompt, req)
	if err != nil {
		return reviewer.Result{}, err
	}

	if a.sandbox == "bwrap" {
		wrappedBin, wrappedArgs, berr := buildBwrapArgs(a.bwrapPath, cleanSnap, runDir, spec.binary, spec.args, a.lookPath)
		if berr != nil {
			return reviewer.Result{}, berr
		}
		spec.binary = wrappedBin
		spec.args = wrappedArgs
	}

	start := time.Now()
	streamRes, err := runProcess(runCtx, spec)
	started = !streamRes.notStarted
	refused := reviewer.Result{ // it was paid for too
		Usage: streamRes.usage, Answered: streamRes.answered || streamRes.rejected, Rejected: streamRes.rejected,
	}
	if err != nil {
		return refused, err
	}

	parsed, verr := verdict.ParseAndValidate([]byte(streamRes.finalText))
	if verr != nil {
		if ref, ok := errors.AsType[*contract.RefusalError](verr); ok {
			return refused, contract.NewRefusal(ref.Code, redactText(ref.Detail, spec.secrets))
		}
		return refused, contract.NewRefusal(contract.RefusalVerdictInvalid, redactText(verr.Error(), spec.secrets))
	}

	v := *parsed
	var filesRead []contract.FileRead
	switch a.cfg.Kind {
	case "command":
		filesRead = slices.Clone(v.FilesRead)
	case "codex":
		// It reads files with shell commands, so there is no record of the reads.
		// An empty record would say that it read nothing.
		v.FilesRead = nil
	default:
		if len(streamRes.filesRead) > 0 {
			filesRead = slices.Clone(streamRes.filesRead)
			v.FilesRead = slices.Clone(streamRes.filesRead)
		} else {
			filesRead = []contract.FileRead{}
			v.FilesRead = []contract.FileRead{}
		}
	}

	model := streamRes.model
	if model == "" {
		model = a.cfg.Model
	}
	if verdictContainsConfiguredSecret(&v, model, streamRes.finalText, spec.secrets) {
		return refused, contract.NewRefusal(contract.RefusalReviewerError, "reviewer output contained a configured secret")
	}

	if scrubbedModel := redactGenericPatterns(model); scrubbedModel != model {
		if a.cfg.Model != "" && redactGenericPatterns(a.cfg.Model) == a.cfg.Model {
			model = a.cfg.Model
		} else {
			model = ""
		}
	}

	// An APPROVE counts only when read calls returned the whole change.
	diffRead := spec.proof != nil && spec.proof.unread == ""
	if v.Verdict == contract.VerdictApprove && !diffRead {
		detail := fmt.Sprintf("kind %q cannot prove that it read %s, so add a direct, claude, pi or vibe reviewer to get an APPROVE", a.cfg.Kind, candidateDiffFile)
		if spec.proofErr != nil {
			detail = redactText(fmt.Sprintf("check that the snapshot has a readable %s, because the read cannot be verified: %v", candidateDiffFile, spec.proofErr), spec.secrets)
		} else if spec.proof != nil {
			detail = fmt.Sprintf("run the review again and let the model read all of %s with the read tool before it answers APPROVE, because these lines were not read: %s", candidateDiffFile, spec.proof.unread)
		}
		return refused, contract.NewRefusal(contract.RefusalVerdictIncomplete, detail)
	}

	scrubVerdictPatterns(&v)
	if filesRead != nil {
		filesRead = slices.Clone(v.FilesRead)
	}
	reEncoded, merr := contract.MarshalDeterministicJSON(v)
	if merr != nil {
		return refused, contract.NewRefusal(contract.RefusalReviewerError, "failed to encode reviewer output")
	}
	rawOut := string(reEncoded)

	usage := streamRes.usage
	usage.LatencyMS = time.Since(start).Milliseconds()

	return reviewer.Result{
		Verdict:   v,
		RawOutput: rawOut,
		Model:     model,
		Usage:     usage,
		FilesRead: filesRead,
		Answered:  true,
		Rejected:  streamRes.rejected,
		DiffRead:  diffRead,
	}, nil
}

func verdictContainsConfiguredSecret(v *contract.Verdict, model, raw string, secrets []string) bool {
	if containsConfiguredSecret(model, secrets) || containsConfiguredSecret(raw, secrets) {
		return true
	}
	if v == nil {
		return false
	}
	if containsConfiguredSecret(v.VerdictBasis, secrets) {
		return true
	}
	for _, f := range v.Findings {
		if containsConfiguredSecret(f.Path, secrets) ||
			containsConfiguredSecret(f.Summary, secrets) ||
			containsConfiguredSecret(f.Detail, secrets) ||
			containsConfiguredSecret(f.Suggestion, secrets) {
			return true
		}
	}
	for _, ef := range v.EarlierFindings {
		if containsConfiguredSecret(ef.Reference, secrets) || containsConfiguredSecret(ef.Summary, secrets) {
			return true
		}
	}
	for _, p := range v.FilesNotReviewed {
		if containsConfiguredSecret(p, secrets) {
			return true
		}
	}
	for _, fr := range v.FilesRead {
		if containsConfiguredSecret(fr.Path, secrets) {
			return true
		}
	}
	return false
}

func containsConfiguredSecret(s string, secrets []string) bool {
	if s == "" || len(secrets) == 0 {
		return false
	}
	for _, sec := range secrets {
		if sec == "" {
			continue
		}
		if strings.Contains(s, sec) {
			return true
		}
		if esc := url.QueryEscape(sec); esc != sec && strings.Contains(s, esc) {
			return true
		}
		if esc := url.PathEscape(sec); esc != sec && strings.Contains(s, esc) {
			return true
		}
	}
	return false
}

func scrubVerdictPatterns(v *contract.Verdict) bool {
	changed := false
	scrub := func(s *string) {
		if next := redactGenericPatterns(*s); next != *s {
			*s = next
			changed = true
		}
	}
	scrub(&v.VerdictBasis)
	for i := range v.Findings {
		scrub(&v.Findings[i].Path)
		scrub(&v.Findings[i].Summary)
		scrub(&v.Findings[i].Detail)
		scrub(&v.Findings[i].Suggestion)
	}
	for i := range v.EarlierFindings {
		scrub(&v.EarlierFindings[i].Reference)
		scrub(&v.EarlierFindings[i].Summary)
	}
	for i := range v.FilesNotReviewed {
		scrub(&v.FilesNotReviewed[i])
	}
	for i := range v.FilesRead {
		scrub(&v.FilesRead[i].Path)
	}
	return changed
}

func (a *Adapter) buildProcessSpec(cleanSnap, runDir, sysPath, userPath, sysPrompt string, req reviewer.Request) (processSpec, error) {
	effort := req.Effort
	if effort == "" {
		effort = a.cfg.Effort
	}
	maxTurns := req.MaxTurns
	if maxTurns == 0 {
		maxTurns = a.cfg.MaxTurns
	}

	var args []string
	var stdin io.Reader
	extraEnv := map[string]string{"TMPDIR": runDir}
	proof, proofErr := newDiffProof(a.cfg.Kind, cleanSnap)
	streamFn := proof.reduceStream
	var finishFn func(*streamResult, error, []string) error

	switch a.cfg.Kind {
	case "pi":
		// Explorer-guard style read-only invocation: no MCP, extensions, skills,
		// or ambient context files; prompt arrives via stdin (no @/path argv).
		args = []string{
			"-p",
			"--mode", "json",
			"--tools", "read,grep,find,ls",
			"--no-mcp",
			"--no-extensions",
			"--no-skills",
			"--no-context-files",
			"--no-session", // no copy of the reviewed code in the home directory
			// pi reads the file when the value is a path. The text itself would show
			// in the process list and could be too long for one argument.
			"--system-prompt", sysPath,
		}
		if a.cfg.Model != "" {
			args = append(args, "--model", a.cfg.Model)
		}
		if effort != "" {
			args = append(args, "--thinking", effort)
		}
		args = append(args, a.cfg.Args...)
		stdin = strings.NewReader(req.UserPrompt)

	case "vibe":
		run, err := prepareVibe(cleanSnap, runDir, a.sandbox == "bwrap")
		if err != nil {
			return processSpec{}, contract.WrapRefusal(contract.RefusalReviewerNotStarted, "create isolated VIBE_HOME", err)
		}
		extraEnv["VIBE_HOME"] = run.home
		extraEnv["HOME"] = run.home
		args = []string{
			"--output", "streaming",
			"--output-dir", run.exportDir,
			"--system-prompt-file", sysPath,
			"--prompt-file", userPath,
			"--approval-policy", "ask",
			"--enabled-tools", vibeReadTool, // a second tool needs its own flag
		}
		if a.cfg.Model != "" {
			args = append(args, "--model", a.cfg.Model)
		}
		if effort != "" {
			args = append(args, "--thinking", effort)
		}
		if maxTurns > 0 {
			args = append(args, "--max-turns", strconv.Itoa(maxTurns))
		}
		args = append(args, a.cfg.Args...)
		run.proof = proof
		streamFn, finishFn = run.readStream, run.finish

	case "claude":
		args = []string{
			"-p",
			"--output-format", "stream-json",
			"--verbose", // claude refuses stream-json with -p without it
			"--no-session-persistence",
			"--json-schema", verdictJSONSchema,
			"--allowedTools", "Read,Grep,Glob,LS",
			"--disallowedTools", "Bash,Write,Edit,MultiEdit",
			// Without it, claude takes CLAUDE.md and the skills of the reviewed
			// repository as its own instructions when it reads a file near them.
			"--setting-sources", "user",
			"--system-prompt-file", sysPath,
		}
		if a.cfg.Model != "" {
			args = append(args, "--model", a.cfg.Model)
		}
		if maxTurns > 0 {
			args = append(args, "--max-turns", strconv.Itoa(maxTurns))
		}
		if effort != "" {
			args = append(args, "--effort", effort)
		}
		args = append(args, a.cfg.Args...)
		stdin = strings.NewReader(req.UserPrompt)

	case "codex":
		schemaPath := filepath.Join(runDir, "verdict-schema.json")
		if err := writePrivateFile(schemaPath, []byte(verdictJSONSchema)); err != nil {
			return processSpec{}, contract.WrapRefusal(contract.RefusalReviewerNotStarted, "write codex output schema", err)
		}
		args = []string{
			"exec",
			"--json",
			"-s", "read-only",
			// The snapshot has no .git. codex wants a repository so that its edits
			// can be undone, but this run cannot edit: the sandbox is read-only.
			"--skip-git-repo-check",
			"--ephemeral", // no session file, as for the other programs
			"--output-schema", schemaPath,
		}
		if a.cfg.Model != "" {
			args = append(args, "-m", a.cfg.Model)
		}
		args = append(args, a.cfg.Args...)
		args = append(args, "-")
		stdin = strings.NewReader(sysPrompt + "\n\n" + req.UserPrompt)

	case "command":
		extraEnv["REVIEW_GUARD_SNAPSHOT_DIR"] = cleanSnap
		extraEnv["REVIEW_GUARD_SYSTEM_PROMPT_FILE"] = sysPath
		extraEnv["REVIEW_GUARD_USER_PROMPT_FILE"] = userPath
		args = slices.Clone(a.cfg.Args)
		stdin = strings.NewReader(req.UserPrompt)
		streamFn = readRawVerdictStream
	}

	env, secrets := buildAllowlistedEnv(a.cfg.APIKeyEnv, extraEnv)
	return processSpec{
		binary:      a.binary,
		args:        args,
		dir:         cleanSnap,
		env:         env,
		stdin:       stdin,
		secrets:     secrets,
		onProgress:  req.OnProgress,
		onTurnStart: req.OnTurnStart,
		streamFn:    streamFn,
		finishFn:    finishFn,
		proof:       proof,
		proofErr:    proofErr,
	}, nil
}
