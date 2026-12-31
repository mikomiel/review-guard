package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/mikomiel/review-guard/internal/contract"
)

func TestInvalidPromptsFileStopsBeforeAnyCall(t *testing.T) {
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("REVIEW_GUARD_PROMPTS_TEST_KEY", string(pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(rsaKey)})))
	t.Setenv("REVIEW_GUARD_PROMPTS_TEST_SECRET", "synthetic-webhook-secret")

	var requests atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		requests.Add(1)
		w.WriteHeader(http.StatusNotFound)
	}))
	defer srv.Close()

	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.toml")
	cfg := fmt.Sprintf(`prompts_file = "prompts.toml"

[forge.github]
app_id = 123
installation_id = 456
identity = "my-reviewer[bot]"
private_key_env = "REVIEW_GUARD_PROMPTS_TEST_KEY"
api_base_url = %[1]q

[reviewers.primary]
kind = "direct"
api_family = "openai"
base_url = %[1]q
model = "m"
api_key_env = "REVIEW_GUARD_PROMPTS_TEST_LLM_KEY"

[routing]
default_reviewer = "primary"

[triggers]
webhook_secret_env = "REVIEW_GUARD_PROMPTS_TEST_SECRET"
repositories = ["example-org/example-repo"]
label = "review-guard"
allowed_requesters = ["maintainer"]
`, srv.URL)
	if err := os.WriteFile(cfgPath, []byte(cfg), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "prompts.toml"), []byte(`name = "incomplete"`), 0o600); err != nil {
		t.Fatal(err)
	}

	for _, args := range [][]string{
		{"review", "--repository", "example-org/example-repo", "--pull-request", "1"},
		{"poll", "--once"},
		{"serve", "--listen", "127.0.0.1:0"},
		{"mcp"},
		{"doctor", "--probe"},
		{"eval", "--corpus", "../../examples/eval-corpus.json"},
	} {
		t.Run(args[0], func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
			defer cancel()
			var stdout, stderr bytes.Buffer
			code := run(ctx, append(args, "--config", cfgPath), &stdout, &stderr)
			out := stdout.String() + stderr.String()
			if code != contract.ExitRefusal || !strings.Contains(out, "prompt profile") || requests.Load() != 0 {
				t.Fatalf("exit = %d, requests = %d, output: %s", code, requests.Load(), out)
			}
		})
	}
}
