package gitproof

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestBuildGitEnvStripsCallerGitVars(t *testing.T) {
	base := []string{
		"PATH=/usr/bin:/bin",
		"TMPDIR=/tmp",
		"LANG=C.UTF-8",
		"HOME=/should-not-pass",
		"GH_TOKEN=synthetic-secret-token",
		"GITHUB_TOKEN=synthetic-secret-token-2",
		"GIT_DIR=/evil/repo",
		"git_work_tree=/evil/tree",
		"GIT_OBJECT_DIRECTORY=/evil/objects",
		"GIT_REPLACE_REF_BASE=refs/evil/",
		"GIT_CONFIG_COUNT=1",
		"GIT_CONFIG_KEY_0=core.sshCommand",
		"GIT_CONFIG_VALUE_0=evil",
		"GIT_EXEC_PATH=/evil/bin",
		"GIT_SSL_CAINFO=/ca/cert.pem",
		"GIT_SSL_CAPATH=/ca/dir",
		"UNRELATED_SECRET=nope",
	}
	headers := []gitConfigEntry{
		{key: "http.https://git.example.test/.extraHeader", value: "Authorization: Bearer synthetic-token-001"},
	}
	got := buildGitEnv(base, "https", headers)

	wantPresent := []string{
		"PATH=/usr/bin:/bin",
		"TMPDIR=/tmp",
		"LANG=C.UTF-8",
		"GIT_SSL_CAINFO=/ca/cert.pem",
		"GIT_SSL_CAPATH=/ca/dir",
		"GIT_CONFIG_NOSYSTEM=1",
		"GIT_CONFIG_GLOBAL=" + os.DevNull,
		"GIT_NO_REPLACE_OBJECTS=1",
		"GIT_GRAFT_FILE=" + os.DevNull,
		"GIT_NO_LAZY_FETCH=1",
		"GIT_TERMINAL_PROMPT=0",
		"GIT_ATTR_NOSYSTEM=1",
		"GIT_ALLOW_PROTOCOL=https",
		"GIT_CONFIG_COUNT=1",
		"GIT_CONFIG_KEY_0=http.https://git.example.test/.extraHeader",
		"GIT_CONFIG_VALUE_0=Authorization: Bearer synthetic-token-001",
	}
	for _, want := range wantPresent {
		if !slices.Contains(got, want) {
			t.Errorf("buildGitEnv missing %q; got %v", want, got)
		}
	}

	forbiddenPrefixes := []string{
		"HOME=",
		"GH_TOKEN=",
		"GITHUB_TOKEN=",
		"GIT_DIR=",
		"git_work_tree=",
		"GIT_OBJECT_DIRECTORY=",
		"GIT_REPLACE_REF_BASE=",
		"GIT_EXEC_PATH=",
		"UNRELATED_SECRET=",
	}
	for _, entry := range got {
		for _, prefix := range forbiddenPrefixes {
			if strings.HasPrefix(entry, prefix) {
				t.Errorf("buildGitEnv leaked forbidden var %q", entry)
			}
		}
		if entry == "GIT_CONFIG_KEY_0=core.sshCommand" || entry == "GIT_CONFIG_VALUE_0=evil" {
			t.Errorf("buildGitEnv leaked caller GIT_CONFIG override %q", entry)
		}
	}
}

func TestBuildGitArgsSecurityFlags(t *testing.T) {
	got := buildGitArgs("repo.git", []string{"fetch", "--quiet"})
	want := []string{
		"-C", "repo.git",
		"-c", "core.hooksPath=" + os.DevNull,
		"-c", "fetch.fsckObjects=true",
		"-c", "http.followRedirects=false",
		"fetch", "--quiet",
	}
	if !slices.Equal(got, want) {
		t.Errorf("buildGitArgs = %v, want %v", got, want)
	}
}

func TestLimitedBufferOverflow(t *testing.T) {
	called := false
	b := &limitedBuffer{
		limit:   5,
		onLimit: func() { called = true },
	}
	if n, err := b.Write([]byte("abcde")); err != nil || n != 5 {
		t.Fatalf("exact limit write = (%d, %v), want (5, nil)", n, err)
	}
	if b.overflow || called {
		t.Fatalf("exact limit should not overflow: overflow=%v called=%v", b.overflow, called)
	}
	if n, err := b.Write([]byte("f")); err != nil || n != 1 {
		t.Fatalf("overflow write = (%d, %v), want (1, nil)", n, err)
	}
	if !b.overflow || !called {
		t.Fatalf("expected overflow callback: overflow=%v called=%v", b.overflow, called)
	}
	if got := b.buf.String(); got != "abcde" {
		t.Errorf("buffer content = %q, want %q", got, "abcde")
	}
}

func TestSanitizeTextRedactsSecretsAndANSI(t *testing.T) {
	headers := []HTTPHeader{
		{Name: "Authorization", Value: "Bearer synthetic-token-value-001"},
		{Name: "X-Custom", Value: "synthetic-custom-002"},
	}
	raw := "\x1b[31mfatal:\x1b[0m rejected Authorization: Bearer synthetic-token-value-001 and synthetic-token-value-001 and synthetic-custom-002\r\n"
	got := sanitizeText(raw, headerRedactions(headers))
	want := "fatal: rejected Authorization: [REDACTED] and [REDACTED] and [REDACTED]"
	if got != want {
		t.Errorf("sanitizeText = %q, want %q", got, want)
	}
}

func TestFetchBloblessBareValidation(t *testing.T) {
	baseSHA := strings.Repeat("a", 40)
	headSHA := strings.Repeat("b", 40)
	cases := []struct {
		name string
		opts FetchOptions
	}{
		{
			name: "empty url",
			opts: FetchOptions{RemoteURL: "", BaseRef: baseSHA, HeadRef: headSHA},
		},
		{
			name: "option injection url",
			opts: FetchOptions{RemoteURL: "-upload-pack=evil", BaseRef: baseSHA, HeadRef: headSHA},
		},
		{
			name: "ssh scheme refused",
			opts: FetchOptions{RemoteURL: "ssh://git@example.test/org/repo.git", BaseRef: baseSHA, HeadRef: headSHA},
		},
		{
			name: "git scheme refused",
			opts: FetchOptions{RemoteURL: "git://example.test/org/repo.git", BaseRef: baseSHA, HeadRef: headSHA},
		},
		{
			name: "ext scheme refused",
			opts: FetchOptions{RemoteURL: "ext::sh -c echo", BaseRef: baseSHA, HeadRef: headSHA},
		},
		{
			name: "non-loopback http refused",
			opts: FetchOptions{RemoteURL: "http://example.test/org/repo.git", BaseRef: baseSHA, HeadRef: headSHA},
		},
		{
			name: "userinfo refused",
			opts: FetchOptions{RemoteURL: "https://user:pass@example.test/org/repo.git", BaseRef: baseSHA, HeadRef: headSHA},
		},
		{
			name: "file scheme refused by default",
			opts: FetchOptions{RemoteURL: "file:///nonexistent/repo.git", BaseRef: baseSHA, HeadRef: headSHA},
		},
		{
			name: "file scheme with host refused",
			opts: FetchOptions{RemoteURL: "file://otherhost/repo.git", BaseRef: baseSHA, HeadRef: headSHA, AllowFileScheme: true},
		},
		{
			name: "file scheme with query refused",
			opts: FetchOptions{RemoteURL: "file:///nonexistent/repo.git?x=1", BaseRef: baseSHA, HeadRef: headSHA, AllowFileScheme: true},
		},
		{
			name: "file scheme with extra header refused",
			opts: FetchOptions{
				RemoteURL:       "file:///nonexistent/repo.git",
				BaseRef:         baseSHA,
				HeadRef:         headSHA,
				AllowFileScheme: true,
				ExtraHeaders:    []HTTPHeader{{Name: "Authorization", Value: "Bearer synthetic-001"}},
			},
		},
		{
			name: "url with control char refused",
			opts: FetchOptions{RemoteURL: "https://example.test/repo\n.git", BaseRef: baseSHA, HeadRef: headSHA},
		},
		{
			name: "header name with colon refused",
			opts: FetchOptions{
				RemoteURL:    "https://example.test/org/repo.git",
				BaseRef:      baseSHA,
				HeadRef:      headSHA,
				ExtraHeaders: []HTTPHeader{{Name: "Auth:Bad", Value: "synthetic-001"}},
			},
		},
		{
			name: "header value with crlf refused",
			opts: FetchOptions{
				RemoteURL:    "https://example.test/org/repo.git",
				BaseRef:      baseSHA,
				HeadRef:      headSHA,
				ExtraHeaders: []HTTPHeader{{Name: "Authorization", Value: "Bearer ok\r\nX-Injected: 1"}},
			},
		},
		{
			name: "header value with nul refused",
			opts: FetchOptions{
				RemoteURL:    "https://example.test/org/repo.git",
				BaseRef:      baseSHA,
				HeadRef:      headSHA,
				ExtraHeaders: []HTTPHeader{{Name: "Authorization", Value: "Bearer ok\x00bad"}},
			},
		},
		{
			name: "base ref option injection refused",
			opts: FetchOptions{RemoteURL: "https://example.test/org/repo.git", BaseRef: "--all", HeadRef: headSHA},
		},
		{
			name: "head ref refspec colon refused",
			opts: FetchOptions{RemoteURL: "https://example.test/org/repo.git", BaseRef: baseSHA, HeadRef: "main:refs/heads/evil"},
		},
		{
			name: "base ref dotdot refused",
			opts: FetchOptions{RemoteURL: "https://example.test/org/repo.git", BaseRef: "a..b", HeadRef: headSHA},
		},
		{
			name: "head ref lock suffix refused",
			opts: FetchOptions{RemoteURL: "https://example.test/org/repo.git", BaseRef: baseSHA, HeadRef: "refs/heads/main.lock"},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dir, cleanup, err := FetchBloblessBare(context.Background(), tc.opts)
			if err == nil {
				cleanup()
				t.Fatalf("expected error, got cloneDir=%q", dir)
			}
			if dir != "" || cleanup != nil {
				t.Fatalf("expected empty dir and nil cleanup on error, got dir=%q cleanup=%v", dir, cleanup != nil)
			}
			for _, h := range tc.opts.ExtraHeaders {
				if h.Value != "" && strings.Contains(err.Error(), h.Value) {
					t.Errorf("error leaked extra header value: %v", err)
				}
			}
		})
	}
}

func TestValidateRemoteURLAllowedSchemes(t *testing.T) {
	cases := []struct {
		name      string
		url       string
		allowFile bool
		wantProto string
		wantScope string
	}{
		{
			name:      "https standard",
			url:       "https://github.com/example-org/example-repo.git",
			wantProto: "https",
			wantScope: "https://github.com/",
		},
		{
			name:      "http ipv4 loopback with port",
			url:       "http://127.0.0.1:8080/example-org/example-repo.git",
			wantProto: "http",
			wantScope: "http://127.0.0.1:8080/",
		},
		{
			name:      "http localhost",
			url:       "http://localhost:9000/repo.git",
			wantProto: "http",
			wantScope: "http://localhost:9000/",
		},
		{
			name:      "http ipv6 loopback",
			url:       "http://[::1]:8443/repo.git",
			wantProto: "http",
			wantScope: "http://[::1]:8443/",
		},
		{
			name:      "file when explicitly allowed",
			url:       "file:///tmp/example-repo.git",
			allowFile: true,
			wantProto: "file",
			wantScope: "",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			proto, scope, err := validateRemoteURL(tc.url, tc.allowFile)
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if proto != tc.wantProto || scope != tc.wantScope {
				t.Errorf("got (%q, %q), want (%q, %q)", proto, scope, tc.wantProto, tc.wantScope)
			}
		})
	}
}

func TestFetchBloblessBareLocalFileAndCleanRefresh(t *testing.T) {
	src := newTestRepo(t)
	setup := buildCleanRefreshFixture(t, src)
	// Allow partial-clone filtering and SHA wants on the local test source repo.
	src.mustGit("config", "uploadpack.allowFilter", "true")
	src.mustGit("config", "uploadpack.allowAnySHA1InWant", "true")

	remoteURL := fileURL(src.dir)
	cloneDir, cleanup, err := FetchBloblessBare(context.Background(), FetchOptions{
		RemoteURL:       remoteURL,
		BaseRef:         setup.base,
		HeadRef:         setup.head,
		AllowFileScheme: true,
	})
	if err != nil {
		t.Fatalf("FetchBloblessBare failed: %v", err)
	}
	t.Cleanup(func() {
		if cloneDir != "" {
			cleanup()
		}
	})

	if runtime.GOOS != "windows" {
		info, err := os.Stat(cloneDir)
		if err != nil {
			t.Fatalf("stat cloneDir: %v", err)
		}
		if got := info.Mode().Perm(); got != 0o700 {
			t.Errorf("cloneDir mode = %04o, want 0700", got)
		}
	}

	gotBase := mustRunStrictGit(t, cloneDir, "rev-parse", "refs/refresh/base")
	if gotBase != setup.base {
		t.Errorf("refs/refresh/base = %q, want %q", gotBase, setup.base)
	}
	gotHead := mustRunStrictGit(t, cloneDir, "rev-parse", "refs/refresh/head")
	if gotHead != setup.head {
		t.Errorf("refs/refresh/head = %q, want %q", gotHead, setup.head)
	}
	isBare := mustRunStrictGit(t, cloneDir, "rev-parse", "--is-bare-repository")
	if isBare != "true" {
		t.Errorf("is-bare-repository = %q, want true", isBare)
	}
	packEntries, err := os.ReadDir(filepath.Join(cloneDir, "objects", "pack"))
	if err != nil {
		t.Fatalf("read pack dir: %v", err)
	}
	hasPromisor := false
	for _, entry := range packEntries {
		if strings.HasSuffix(entry.Name(), ".promisor") {
			hasPromisor = true
			break
		}
	}
	if !hasPromisor {
		t.Errorf("expected promisor pack marker from --filter=blob:none fetch; entries=%v", packEntries)
	}
	objects := mustRunStrictGit(t, cloneDir, "rev-list", "--objects", "--missing=print", "refs/refresh/base")
	if !strings.Contains(objects, "\n?") && !strings.HasPrefix(objects, "?") {
		t.Errorf("expected missing blob objects in blobless clone, got:\n%s", objects)
	}

	// Verify IsCleanRefresh succeeds on the blobless bare clone with GIT_NO_LAZY_FETCH=1.
	res := IsCleanRefresh(context.Background(), cloneDir, setup.reviewedBase, setup.reviewedHead, setup.base, setup.head)
	if !res.Approved {
		t.Errorf("IsCleanRefresh on blobless clone refused: %+v", res)
	}

	cleanup()
	dirToCheck := cloneDir
	cloneDir = ""
	if _, err := os.Stat(dirToCheck); !os.IsNotExist(err) {
		t.Errorf("expected cloneDir removed after cleanup, stat err = %v", err)
	}
}

func TestRunGitRespectsContextCancellation(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	res := runGit(ctx, gitCommandSpec{
		args:    []string{"version"},
		timeout: 5 * time.Second,
	})
	if res.err == nil {
		t.Fatal("expected error for canceled context")
	}
}

func TestBuildHeaderConfigNilAndScope(t *testing.T) {
	entries, err := buildHeaderConfig([]HTTPHeader{
		{Name: "Authorization", Value: "Bearer synthetic-001"},
	}, "https", "https://git.example.test/")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(entries) != 1 {
		t.Fatalf("len(entries) = %d, want 1", len(entries))
	}
	wantKey := "http.https://git.example.test/.extraHeader"
	if entries[0].key != wantKey {
		t.Errorf("key = %q, want %q", entries[0].key, wantKey)
	}
	if entries[0].value != "Authorization: Bearer synthetic-001" {
		t.Errorf("value = %q, want %q", entries[0].value, "Authorization: Bearer synthetic-001")
	}
}

func fileURL(path string) string {
	slashed := filepath.ToSlash(path)
	if !strings.HasPrefix(slashed, "/") {
		slashed = "/" + slashed
	}
	return "file://" + slashed
}
