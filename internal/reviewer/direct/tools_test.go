package direct

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"syscall"
	"testing"

	"github.com/mikomiel/review-guard/internal/contract"
)

func writeTestFile(t *testing.T, root, rel string, content []byte) {
	t.Helper()
	full := filepath.Join(root, filepath.FromSlash(rel))
	if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
		t.Fatalf("mkdir %s: %v", rel, err)
	}
	if err := os.WriteFile(full, content, 0o600); err != nil {
		t.Fatalf("write %s: %v", rel, err)
	}
}

func TestNewToolboxInvalidRoot(t *testing.T) {
	dir := t.TempDir()
	filePath := filepath.Join(dir, "plain.txt")
	if err := os.WriteFile(filePath, []byte("hello"), 0o600); err != nil {
		t.Fatalf("write file: %v", err)
	}

	cases := []struct {
		name string
		dir  string
	}{
		{name: "empty", dir: ""},
		{name: "whitespace", dir: "   "},
		{name: "missing", dir: filepath.Join(dir, "does-not-exist")},
		{name: "regular-file", dir: filePath},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			tb, err := NewToolbox(tc.dir)
			if err == nil {
				_ = tb.Close()
				t.Fatalf("NewToolbox(%q) succeeded, want error", tc.dir)
			}
		})
	}
}

func TestToolboxPathRejection(t *testing.T) {
	dir := t.TempDir()
	writeTestFile(t, dir, "src/main.go", []byte("package main\n"))

	tb, err := NewToolbox(dir)
	if err != nil {
		t.Fatalf("NewToolbox: %v", err)
	}
	defer func() { _ = tb.Close() }()

	badPaths := []struct {
		name string
		path string
	}{
		{name: "dotdot", path: ".."},
		{name: "parent-escape", path: "../outside.txt"},
		{name: "nested-dotdot", path: "src/../src/main.go"},
		{name: "deep-escape", path: "a/b/../../c"},
		{name: "unix-abs", path: "/etc/passwd"},
		{name: "double-slash-unc", path: "//server/share/file"},
		{name: "windows-drive-backslash", path: `C:\Windows\win.ini`},
		{name: "windows-drive-slash", path: "C:/Windows/win.ini"},
		{name: "windows-drive-rel", path: "d:secret.txt"},
		{name: "windows-unc", path: `\\server\share\file`},
		{name: "backslash-rel", path: `src\main.go`},
		{name: "nul-byte", path: "src/main\x00.go"},
		{name: "git-lower", path: ".git/config"},
		{name: "git-upper", path: ".GIT/HEAD"},
		{name: "git-trailing-dot", path: ".git./config"},
		{name: "git-trailing-space", path: ".git /config"},
		{name: "git-nested", path: "src/.GIT./HEAD"},
		{name: "git-bare", path: ".git"},
	}

	tools := []struct {
		name string
		args func(p string) string
	}{
		{name: "read", args: func(p string) string { return fmt.Sprintf(`{"path":%q}`, p) }},
		{name: "grep", args: func(p string) string { return fmt.Sprintf(`{"pattern":"pkg","path":%q}`, p) }},
		{name: "find", args: func(p string) string { return fmt.Sprintf(`{"path":%q}`, p) }},
		{name: "ls", args: func(p string) string { return fmt.Sprintf(`{"path":%q}`, p) }},
	}

	ctx := context.Background()
	for _, tool := range tools {
		for _, bp := range badPaths {
			t.Run(tool.name+"/"+bp.name, func(t *testing.T) {
				if _, err := tb.Execute(ctx, tool.name, []byte(tool.args(bp.path))); err == nil {
					t.Fatalf("%s(%q) succeeded, want rejection", tool.name, bp.path)
				}
			})
		}
	}

	t.Run("read-dot-and-trailing-slash", func(t *testing.T) {
		for _, p := range []string{".", "", "src/"} {
			if _, err := tb.Execute(ctx, "read", []byte(fmt.Sprintf(`{"path":%q}`, p))); err == nil {
				t.Fatalf("read(%q) succeeded, want error", p)
			}
		}
	})

	t.Run("unknown-tool-and-unknown-arg", func(t *testing.T) {
		if _, err := tb.Execute(ctx, "exec", []byte(`{}`)); err == nil {
			t.Fatalf("unknown tool succeeded, want error")
		}
		if _, err := tb.Execute(ctx, "read", []byte(`{"path":"src/main.go","extra":true}`)); err == nil {
			t.Fatalf("unknown arg in read succeeded, want error")
		}
		if _, err := tb.Execute(ctx, "grep", []byte(`{"pattern":"x","extra":1}`)); err == nil {
			t.Fatalf("unknown arg in grep succeeded, want error")
		}
		if _, err := tb.Execute(ctx, "find", []byte(`{"extra":1}`)); err == nil {
			t.Fatalf("unknown arg in find succeeded, want error")
		}
		if _, err := tb.Execute(ctx, "ls", []byte(`{"extra":1}`)); err == nil {
			t.Fatalf("unknown arg in ls succeeded, want error")
		}
	})

	if got := tb.FilesRead(); len(got) != 0 {
		t.Fatalf("FilesRead after rejected calls = %+v, want empty", got)
	}
}

func skipWindowsSymlinkPrivilegeErr(t *testing.T, err error) {
	t.Helper()
	if runtime.GOOS == "windows" {
		// ERROR_PRIVILEGE_NOT_HELD (1314)
		if errors.Is(err, syscall.Errno(1314)) || strings.Contains(strings.ToLower(err.Error()), "required privilege is not held") {
			t.Skipf("windows symlink privilege unavailable: %v", err)
		}
	}
}

func TestToolboxSymlinkRejection(t *testing.T) {
	outside := t.TempDir()
	outsideFile := filepath.Join(outside, "secret.txt")
	if err := os.WriteFile(outsideFile, []byte("secret-outside-token\n"), 0o600); err != nil {
		t.Fatalf("write outside file: %v", err)
	}
	outsideDir := filepath.Join(outside, "extdir")
	if err := os.MkdirAll(outsideDir, 0o755); err != nil {
		t.Fatalf("mkdir outside dir: %v", err)
	}
	if err := os.WriteFile(filepath.Join(outsideDir, "item.txt"), []byte("outside-dir-content\n"), 0o600); err != nil {
		t.Fatalf("write outside dir file: %v", err)
	}

	snap := t.TempDir()
	writeTestFile(t, snap, "inside.txt", []byte("inside-content\n"))
	writeTestFile(t, snap, "sub/child.txt", []byte("child-content\n"))

	t.Run("symlink-file-outside", func(t *testing.T) {
		linkPath := filepath.Join(snap, "link_outside.txt")
		if err := os.Symlink(outsideFile, linkPath); err != nil {
			skipWindowsSymlinkPrivilegeErr(t, err)
			t.Fatalf("symlink outside file: %v", err)
		}
		tb, err := NewToolbox(snap)
		if err != nil {
			t.Fatalf("NewToolbox: %v", err)
		}
		defer func() { _ = tb.Close() }()

		ctx := context.Background()
		if _, err := tb.Execute(ctx, "read", []byte(`{"path":"link_outside.txt"}`)); err == nil {
			t.Fatalf("read on symlink file succeeded, want error")
		}
		if _, err := tb.Execute(ctx, "grep", []byte(`{"pattern":"secret","path":"link_outside.txt"}`)); err == nil {
			t.Fatalf("grep on explicit symlink file succeeded, want error")
		}
		out, err := tb.Execute(ctx, "grep", []byte(`{"pattern":"secret-outside-token"}`))
		if err != nil {
			t.Fatalf("grep walk failed: %v", err)
		}
		if out != "no matches\n" {
			t.Fatalf("grep walk output = %q, want %q", out, "no matches\n")
		}
		found, err := tb.Execute(ctx, "find", []byte(`{"pattern":"link_outside"}`))
		if err != nil {
			t.Fatalf("find failed: %v", err)
		}
		if found != "no entries\n" {
			t.Fatalf("find output = %q, want %q", found, "no entries\n")
		}
	})

	t.Run("symlink-file-inside", func(t *testing.T) {
		linkPath := filepath.Join(snap, "link_inside.txt")
		if err := os.Symlink(filepath.Join(snap, "inside.txt"), linkPath); err != nil {
			skipWindowsSymlinkPrivilegeErr(t, err)
			t.Fatalf("symlink inside file: %v", err)
		}
		tb, err := NewToolbox(snap)
		if err != nil {
			t.Fatalf("NewToolbox: %v", err)
		}
		defer func() { _ = tb.Close() }()

		ctx := context.Background()
		if _, err := tb.Execute(ctx, "read", []byte(`{"path":"link_inside.txt"}`)); err == nil {
			t.Fatalf("read on in-tree symlink succeeded, want error")
		}
		if _, err := tb.Execute(ctx, "grep", []byte(`{"pattern":"inside","path":"link_inside.txt"}`)); err == nil {
			t.Fatalf("grep on explicit in-tree symlink succeeded, want error")
		}
	})

	t.Run("symlink-dir", func(t *testing.T) {
		extLink := filepath.Join(snap, "extlink")
		if err := os.Symlink(outsideDir, extLink); err != nil {
			skipWindowsSymlinkPrivilegeErr(t, err)
			t.Fatalf("symlink outside dir: %v", err)
		}
		intLink := filepath.Join(snap, "intlink")
		if err := os.Symlink(filepath.Join(snap, "sub"), intLink); err != nil {
			skipWindowsSymlinkPrivilegeErr(t, err)
			t.Fatalf("symlink inside dir: %v", err)
		}
		tb, err := NewToolbox(snap)
		if err != nil {
			t.Fatalf("NewToolbox: %v", err)
		}
		defer func() { _ = tb.Close() }()

		ctx := context.Background()
		for _, p := range []string{"extlink", "intlink"} {
			if _, err := tb.Execute(ctx, "ls", []byte(fmt.Sprintf(`{"path":%q}`, p))); err == nil {
				t.Fatalf("ls(%q) succeeded, want error", p)
			}
			if _, err := tb.Execute(ctx, "find", []byte(fmt.Sprintf(`{"path":%q}`, p))); err == nil {
				t.Fatalf("find(%q) succeeded, want error", p)
			}
			if _, err := tb.Execute(ctx, "grep", []byte(fmt.Sprintf(`{"pattern":"content","path":%q}`, p))); err == nil {
				t.Fatalf("grep(%q) succeeded, want error", p)
			}
		}
		if _, err := tb.Execute(ctx, "read", []byte(`{"path":"extlink/item.txt"}`)); err == nil {
			t.Fatalf("read through outside symlink dir succeeded, want error")
		}
		if _, err := tb.Execute(ctx, "read", []byte(`{"path":"intlink/child.txt"}`)); err == nil {
			t.Fatalf("read through inside symlink dir succeeded, want error")
		}
		found, err := tb.Execute(ctx, "find", []byte(`{}`))
		if err != nil {
			t.Fatalf("find('.') failed: %v", err)
		}
		if strings.Contains(found, "extlink") || strings.Contains(found, "intlink") {
			t.Fatalf("find('.') leaked symlink dir: %q", found)
		}
	})
}

func TestToolboxGitHiddenInFindAndLS(t *testing.T) {
	dir := t.TempDir()
	writeTestFile(t, dir, ".git/config", []byte("hidden\n"))
	writeTestFile(t, dir, ".GIT/HEAD", []byte("hidden\n"))
	writeTestFile(t, dir, ".git./info", []byte("hidden\n"))
	writeTestFile(t, dir, ".git /data", []byte("hidden\n"))
	writeTestFile(t, dir, "sub/.git/index", []byte("hidden\n"))
	writeTestFile(t, dir, "main.go", []byte("package main\n"))
	writeTestFile(t, dir, "sub/helper.go", []byte("package sub\n"))

	tb, err := NewToolbox(dir)
	if err != nil {
		t.Fatalf("NewToolbox: %v", err)
	}
	defer func() { _ = tb.Close() }()

	ctx := context.Background()
	lsOut, err := tb.Execute(ctx, "ls", []byte(`{}`))
	if err != nil {
		t.Fatalf("ls: %v", err)
	}
	for _, hidden := range []string{".git", ".GIT", ".git.", ".git "} {
		if strings.Contains(lsOut, hidden) {
			t.Fatalf("ls output leaked %q: %q", hidden, lsOut)
		}
	}
	if !strings.Contains(lsOut, "main.go") || !strings.Contains(lsOut, "sub") {
		t.Fatalf("ls output missing expected entries: %q", lsOut)
	}

	findOut, err := tb.Execute(ctx, "find", []byte(`{}`))
	if err != nil {
		t.Fatalf("find: %v", err)
	}
	if strings.Contains(strings.ToLower(findOut), ".git") {
		t.Fatalf("find output leaked .git variant: %q", findOut)
	}
	if !strings.Contains(findOut, "main.go") || !strings.Contains(findOut, "sub/helper.go") {
		t.Fatalf("find output missing expected files: %q", findOut)
	}

	grepOut, err := tb.Execute(ctx, "grep", []byte(`{"pattern":"hidden"}`))
	if err != nil {
		t.Fatalf("grep: %v", err)
	}
	if grepOut != "no matches\n" {
		t.Fatalf("grep leaked .git content: %q", grepOut)
	}
}

func TestToolboxBinaryRejection(t *testing.T) {
	dir := t.TempDir()
	writeTestFile(t, dir, "bin0.dat", []byte("\x00needle"))
	probeEdge := append(bytes.Repeat([]byte("a"), 8000), 0x00)
	probeEdge = append(probeEdge, []byte("needle")...)
	writeTestFile(t, dir, "bin8000.dat", probeEdge)
	writeTestFile(t, dir, "text.txt", []byte("needle line\n"))

	tb, err := NewToolbox(dir)
	if err != nil {
		t.Fatalf("NewToolbox: %v", err)
	}
	defer func() { _ = tb.Close() }()

	ctx := context.Background()
	for _, p := range []string{"bin0.dat", "bin8000.dat"} {
		if _, err := tb.Execute(ctx, "read", []byte(fmt.Sprintf(`{"path":%q}`, p))); err == nil {
			t.Fatalf("read(%q) succeeded on binary file, want error", p)
		}
	}

	out, err := tb.Execute(ctx, "grep", []byte(`{"pattern":"needle"}`))
	if err != nil {
		t.Fatalf("grep: %v", err)
	}
	if want := "text.txt:1: needle line\n"; out != want {
		t.Fatalf("grep output = %q, want %q", out, want)
	}
}

func TestToolboxReadRangesCapsAndBlankLines(t *testing.T) {
	dir := t.TempDir()
	writeTestFile(t, dir, "blanks.txt", []byte("a\n\nb\n"))
	writeTestFile(t, dir, "nonl.txt", []byte("first\nsecond"))
	writeTestFile(t, dir, "empty.txt", []byte{})

	var many strings.Builder
	for i := 1; i <= 600; i++ {
		fmt.Fprintf(&many, "line-%03d\n", i)
	}
	writeTestFile(t, dir, "many.txt", []byte(many.String()))

	longLine := strings.Repeat("x", maxReadLineBytes+500) + "\n"
	writeTestFile(t, dir, "longline.txt", []byte(longLine))

	var big strings.Builder
	for i := 1; i <= 400; i++ {
		fmt.Fprintf(&big, "%s\n", strings.Repeat("b", 120))
	}
	writeTestFile(t, dir, "big.txt", []byte(big.String()))

	tb, err := NewToolbox(dir)
	if err != nil {
		t.Fatalf("NewToolbox: %v", err)
	}
	defer func() { _ = tb.Close() }()

	ctx := context.Background()

	gotBlanks, err := tb.Execute(ctx, "read", []byte(`{"path":"blanks.txt"}`))
	if err != nil {
		t.Fatalf("read blanks: %v", err)
	}
	if want := "1: a\n2: \n3: b\n"; gotBlanks != want {
		t.Fatalf("read blanks = %q, want %q", gotBlanks, want)
	}

	gotNoNL, err := tb.Execute(ctx, "read", []byte(`{"path":"nonl.txt"}`))
	if err != nil {
		t.Fatalf("read nonl: %v", err)
	}
	if want := "1: first\n2: second\n"; gotNoNL != want {
		t.Fatalf("read nonl = %q, want %q", gotNoNL, want)
	}

	gotEmpty, err := tb.Execute(ctx, "read", []byte(`{"path":"empty.txt"}`))
	if err != nil {
		t.Fatalf("read empty: %v", err)
	}
	if gotEmpty != "" {
		t.Fatalf("read empty = %q, want empty", gotEmpty)
	}

	gotDefault, err := tb.Execute(ctx, "read", []byte(`{"path":"many.txt"}`))
	if err != nil {
		t.Fatalf("read many default: %v", err)
	}
	if lines := strings.Count(gotDefault, "\n"); lines != defaultReadLines {
		t.Fatalf("default read line count = %d, want %d", lines, defaultReadLines)
	}

	gotClamped, err := tb.Execute(ctx, "read", []byte(`{"path":"many.txt","start_line":1,"end_line":600}`))
	if err != nil {
		t.Fatalf("read many clamped: %v", err)
	}
	if lines := strings.Count(gotClamped, "\n"); lines != maxReadLines {
		t.Fatalf("clamped read line count = %d, want %d", lines, maxReadLines)
	}

	gotLong, err := tb.Execute(ctx, "read", []byte(`{"path":"longline.txt"}`))
	if err != nil {
		t.Fatalf("read longline: %v", err)
	}
	if len(gotLong) > maxToolOutputBytes {
		t.Fatalf("read longline len = %d > %d", len(gotLong), maxToolOutputBytes)
	}
	if !strings.Contains(gotLong, "[line truncated]") {
		t.Fatalf("expected [line truncated] marker, got len=%d", len(gotLong))
	}
	if !strings.HasSuffix(gotLong, readTruncMarker) {
		t.Fatalf("expected [output truncated] marker suffix on oversized single line")
	}

	gotBig, err := tb.Execute(ctx, "read", []byte(`{"path":"big.txt","start_line":1,"end_line":400}`))
	if err != nil {
		t.Fatalf("read big: %v", err)
	}
	if len(gotBig) > maxToolOutputBytes {
		t.Fatalf("read big len = %d > %d", len(gotBig), maxToolOutputBytes)
	}
	if !strings.HasSuffix(gotBig, readTruncMarker) {
		t.Fatalf("read big missing truncation marker suffix")
	}

	if _, err := tb.Execute(ctx, "read", []byte(`{"path":"many.txt","start_line":5,"end_line":3}`)); err == nil {
		t.Fatalf("read with end_line < start_line succeeded, want error")
	}
	if _, err := tb.Execute(ctx, "read", []byte(`{"path":"many.txt","start_line":-1}`)); err == nil {
		t.Fatalf("read with negative start_line succeeded, want error")
	}
}

func TestToolboxGrepCaps(t *testing.T) {
	dir := t.TempDir()
	writeTestFile(t, dir, "small.go", []byte("matchme one\nmatchme two\n"))
	writeTestFile(t, dir, "other.txt", []byte("matchme ignored-by-glob\n"))
	longMatch := "matchme " + strings.Repeat("é", 220) + "\n"
	writeTestFile(t, dir, "wide.txt", []byte(longMatch))
	writeTestFile(t, dir, "oversize.txt", bytes.Repeat([]byte("matchme \n"), (maxGrepFileBytes/9)+10))

	tb, err := NewToolbox(dir)
	if err != nil {
		t.Fatalf("NewToolbox: %v", err)
	}
	defer func() { _ = tb.Close() }()

	ctx := context.Background()

	// Pattern length cap: 512 ok, 513 rejected.
	okPat := strings.Repeat("a", maxGrepPatternBytes)
	if out, err := tb.Execute(ctx, "grep", []byte(fmt.Sprintf(`{"pattern":%q}`, okPat))); err != nil || out != "no matches\n" {
		t.Fatalf("512-byte pattern failed: out=%q err=%v", out, err)
	}
	tooLongPat := strings.Repeat("a", maxGrepPatternBytes+1)
	if _, err := tb.Execute(ctx, "grep", []byte(fmt.Sprintf(`{"pattern":%q}`, tooLongPat))); err == nil {
		t.Fatalf("513-byte pattern succeeded, want error")
	}
	if _, err := tb.Execute(ctx, "grep", []byte(`{"pattern":"["}`)); err == nil {
		t.Fatalf("invalid regex succeeded, want error")
	}
	if _, err := tb.Execute(ctx, "grep", []byte(`{"pattern":"matchme","max_results":101}`)); err == nil {
		t.Fatalf("max_results=101 succeeded, want error")
	}

	globOut, err := tb.Execute(ctx, "grep", []byte(`{"pattern":"matchme","glob":"*.go"}`))
	if err != nil {
		t.Fatalf("grep glob: %v", err)
	}
	if want := "small.go:1: matchme one\nsmall.go:2: matchme two\n"; globOut != want {
		t.Fatalf("grep glob = %q, want %q", globOut, want)
	}

	wideOut, err := tb.Execute(ctx, "grep", []byte(`{"pattern":"matchme","path":"wide.txt"}`))
	if err != nil {
		t.Fatalf("grep wide: %v", err)
	}
	const prefix = "wide.txt:1: "
	if !strings.HasPrefix(wideOut, prefix) {
		t.Fatalf("grep wide unexpected prefix: %q", wideOut)
	}
	snippet := strings.TrimSuffix(strings.TrimPrefix(wideOut, prefix), "\n")
	if len(snippet) > maxGrepSnippetBytes {
		t.Fatalf("grep snippet len = %d > %d", len(snippet), maxGrepSnippetBytes)
	}

	overOut, err := tb.Execute(ctx, "grep", []byte(`{"pattern":"matchme","path":"oversize.txt"}`))
	if err != nil {
		t.Fatalf("grep oversize: %v", err)
	}
	if overOut != "no matches\n" {
		t.Fatalf("grep oversize = %q, want %q", overOut, "no matches\n")
	}

	limitOut, err := tb.Execute(ctx, "grep", []byte(`{"pattern":"matchme","max_results":1}`))
	if err != nil {
		t.Fatalf("grep max_results=1: %v", err)
	}
	if !strings.HasSuffix(limitOut, resultsTruncMarker) {
		t.Fatalf("grep max_results=1 missing truncation marker: %q", limitOut)
	}
}

func TestToolboxGrepMatchPast64KiB(t *testing.T) {
	dir := t.TempDir()
	longMatch := strings.Repeat("a", 70000) + "needle70k\n"
	writeTestFile(t, dir, "longmatch.txt", []byte(longMatch))

	tb, err := NewToolbox(dir)
	if err != nil {
		t.Fatalf("NewToolbox: %v", err)
	}
	defer func() { _ = tb.Close() }()

	out, err := tb.Execute(context.Background(), "grep", []byte(`{"pattern":"needle70k","path":"longmatch.txt"}`))
	if err != nil {
		t.Fatalf("grep longmatch: %v", err)
	}
	const prefix = "longmatch.txt:1: "
	if !strings.HasPrefix(out, prefix) {
		t.Fatalf("grep longmatch = %q, want prefix %q", out, prefix)
	}
	snippet := strings.TrimSuffix(strings.TrimPrefix(out, prefix), "\n")
	if len(snippet) > maxGrepSnippetBytes {
		t.Fatalf("grep longmatch snippet len = %d > %d", len(snippet), maxGrepSnippetBytes)
	}
}

func TestToolboxFindAndLSCaps(t *testing.T) {
	dir := t.TempDir()
	for i := range 5 {
		writeTestFile(t, dir, fmt.Sprintf("f%d.go", i), []byte("package p\n"))
	}
	writeTestFile(t, dir, "README.md", []byte("doc\n"))

	tb, err := NewToolbox(dir)
	if err != nil {
		t.Fatalf("NewToolbox: %v", err)
	}
	defer func() { _ = tb.Close() }()

	ctx := context.Background()

	if _, err := tb.Execute(ctx, "find", []byte(`{"max_results":201}`)); err == nil {
		t.Fatalf("find max_results=201 succeeded, want error")
	}
	if _, err := tb.Execute(ctx, "ls", []byte(`{"max_entries":201}`)); err == nil {
		t.Fatalf("ls max_entries=201 succeeded, want error")
	}

	findSub, err := tb.Execute(ctx, "find", []byte(`{"pattern":"readme"}`))
	if err != nil {
		t.Fatalf("find substring: %v", err)
	}
	if findSub != "README.md\n" {
		t.Fatalf("find substring = %q, want %q", findSub, "README.md\n")
	}

	findTrunc, err := tb.Execute(ctx, "find", []byte(`{"pattern":"*.go","max_results":2}`))
	if err != nil {
		t.Fatalf("find trunc: %v", err)
	}
	if !strings.HasSuffix(findTrunc, resultsTruncMarker) {
		t.Fatalf("find trunc missing marker: %q", findTrunc)
	}

	lsTrunc, err := tb.Execute(ctx, "ls", []byte(`{"max_entries":2}`))
	if err != nil {
		t.Fatalf("ls trunc: %v", err)
	}
	if !strings.HasSuffix(lsTrunc, entriesTruncMarker) {
		t.Fatalf("ls trunc missing marker: %q", lsTrunc)
	}
	if got := tb.FilesRead(); len(got) != 0 {
		t.Fatalf("find/ls should not record FilesRead, got %+v", got)
	}
}

func TestToolboxFilesReadTracking(t *testing.T) {
	dir := t.TempDir()
	var buf strings.Builder
	for i := 1; i <= 20; i++ {
		fmt.Fprintf(&buf, "line %d\n", i)
	}
	writeTestFile(t, dir, "a.go", []byte(buf.String()))
	writeTestFile(t, dir, "b.go", []byte("one\ntwo\ntarget\nfour\n"))
	writeTestFile(t, dir, "empty.txt", []byte{})

	tb, err := NewToolbox(dir)
	if err != nil {
		t.Fatalf("NewToolbox: %v", err)
	}
	defer func() { _ = tb.Close() }()

	if fr := tb.FilesRead(); fr == nil || len(fr) != 0 {
		t.Fatalf("empty FilesRead = %#v, want non-nil empty slice", fr)
	}

	ctx := context.Background()
	calls := []struct {
		tool string
		args string
	}{
		{"read", `{"path":"a.go","start_line":5,"end_line":10}`},
		{"read", `{"path":"a.go","start_line":1,"end_line":4}`},
		{"read", `{"path":"a.go","start_line":8,"end_line":12}`},
		{"read", `{"path":"a.go","start_line":18,"end_line":20}`},
		{"grep", `{"pattern":"target","path":"b.go"}`},
		{"read", `{"path":"empty.txt"}`},
		{"read", `{"path":"missing.txt"}`},
	}
	for _, c := range calls {
		_, _ = tb.Execute(ctx, c.tool, []byte(c.args))
	}

	want := []contract.FileRead{
		{Path: "a.go", StartLine: 1, EndLine: 12},
		{Path: "a.go", StartLine: 18, EndLine: 20},
		{Path: "b.go", StartLine: 3, EndLine: 3},
		{Path: "empty.txt", StartLine: 0, EndLine: 0},
	}
	got := tb.FilesRead()
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("FilesRead() = %+v, want %+v", got, want)
	}
}
