package engine

import (
	"errors"
	"io"
	"log/slog"
	"time"

	"github.com/mikomiel/review-guard/internal/contract"
)

type telemetry struct {
	logger *slog.Logger
	repo   string
	pr     int
}

func newTelemetry(w io.Writer, repo string, pr int) *telemetry {
	if w == nil {
		w = io.Discard
	}
	return &telemetry{
		logger: slog.New(slog.NewJSONHandler(w, &slog.HandlerOptions{Level: slog.LevelInfo})),
		repo:   repo,
		pr:     pr,
	}
}

func (t *telemetry) step(name, status string, duration time.Duration, code contract.RefusalCode) {
	t.stepAttrs(name, status, duration, code)
}

func (t *telemetry) stepAttrs(name, status string, duration time.Duration, code contract.RefusalCode, extra ...any) {
	attrs := []any{
		"event", "review_step",
		"step", name,
		"status", status,
		"duration_ms", duration.Milliseconds(),
		"repository", t.repo,
		"pull_request", t.pr,
	}
	if code != "" {
		attrs = append(attrs, "refusal_code", string(code))
	}
	attrs = append(attrs, extra...)
	t.logger.Info("review_step", attrs...)
}

func stepStatus(err error) (string, contract.RefusalCode) {
	if err == nil {
		return "ok", ""
	}
	if ref, ok := errors.AsType[*contract.RefusalError](err); ok {
		return "refusal", ref.Code
	}
	return "error", ""
}
