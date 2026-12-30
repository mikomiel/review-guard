package snapshot

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json/v2"
	"errors"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/mikomiel/review-guard/internal/contract"
)

type tarEntry struct {
	name     string
	typeflag byte
	mode     int64
	body     string
	linkname string
	size     *int64
}

func makeTarGz(t *testing.T, entries []tarEntry) []byte {
	t.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	for _, e := range entries {
		mode := e.mode
		if mode == 0 {
			if e.typeflag == tar.TypeDir {
				mode = 0o755
			} else {
				mode = 0o644
			}
		}
		tf := e.typeflag
		if tf == 0 {
			tf = tar.TypeReg
		}
		size := int64(len(e.body))
		if e.size != nil {
			size = *e.size
		} else if tf != tar.TypeReg {
			size = 0
		}
		hdr := &tar.Header{
			Name:     e.name,
			Typeflag: tf,
			Mode:     mode,
			Size:     size,
			Linkname: e.linkname,
		}
		if err := tw.WriteHeader(hdr); err != nil {
			t.Fatalf("WriteHeader(%q): %v", e.name, err)
		}
		if tf == tar.TypeReg && len(e.body) > 0 {
			if _, err := tw.Write([]byte(e.body)); err != nil {
				t.Fatalf("Write(%q): %v", e.name, err)
			}
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatalf("tw.Close: %v", err)
	}
	if err := gz.Close(); err != nil {
		t.Fatalf("gz.Close: %v", err)
	}
	return buf.Bytes()
}

func assertRefusalCode(t *testing.T, err error, want contract.RefusalCode) {
	t.Helper()
	if err == nil {
		t.Fatalf("err = nil, want refusal %s", want)
	}
	ref, ok := errors.AsType[*contract.RefusalError](err)
	if !ok {
		t.Fatalf("err = %T (%v), want *contract.RefusalError(%s)", err, err, want)
	}
	if ref.Code != want {
		t.Fatalf("refusal code = %s, want %s (detail: %s)", ref.Code, want, ref.Detail)
	}
}

func TestBuildSnapshotFilesAndMetadata(t *testing.T) {
	t.Parallel()

	diff := []byte(strings.Join([]string{
		"diff --git a/pkg/hello.go b/pkg/hello.go",
		"index 1111111..2222222 100644",
		"--- a/pkg/hello.go",
		"+++ b/pkg/hello.go",
		"@@ -1,1 +1,1 @@",
		"-return 1",
		"+return 2",
		"",
	}, "\n"))
	sinceDiff := []byte("diff --git a/pkg/hello.go b/pkg/hello.go\n--- a/pkg/hello.go\n+++ b/pkg/hello.go\n@@ -1 +1 @@\n-return 3\n+return 2\n")
	tarBytes := makeTarGz(t, []tarEntry{
		{name: "example-org-example-repo-headsha/", typeflag: tar.TypeDir},
		{name: "example-org-example-repo-headsha/README.md", body: "hello\n"},
		{name: "example-org-example-repo-headsha/pkg/hello.go", body: "package pkg\n"},
		{name: "example-org-example-repo-headsha/bin/run.sh", mode: 0o755, body: "#!/bin/sh\n"},
	})

	snap, err := Build(context.Background(), BuildOptions{
		Repository:       "example-org/example-repo",
		PullRequest:      17,
		Base:             "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
		Head:             "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
		PRAuthor:         "alice-author",
		ReviewerIdentity: "my-reviewer[bot]",
		Title:            "Update return value",
		Body:             "Synthetic PR body",
		CandidateDiff:    diff,
		SinceHeadDiff:    sinceDiff,
		EarlierReview:    "Please check boundary conditions.\n",
		TarballBytes:     tarBytes,
		TempBaseDir:      t.TempDir(),
	})
	if err != nil {
		t.Fatalf("Build error = %v", err)
	}
	t.Cleanup(func() {
		if err := snap.Cleanup(); err != nil {
			t.Errorf("Cleanup error = %v", err)
		}
	})

	if snap.InterdiffStatus != InterdiffIncluded {
		t.Fatalf("InterdiffStatus = %q, want %q", snap.InterdiffStatus, InterdiffIncluded)
	}
	if !slices.Equal(snap.ChangedPaths, []string{"pkg/hello.go"}) {
		t.Fatalf("ChangedPaths = %v, want [pkg/hello.go]", snap.ChangedPaths)
	}
	wantSum := sha256.Sum256(diff)
	if got := snap.DiffSHA256; got != hex.EncodeToString(wantSum[:]) {
		t.Fatalf("DiffSHA256 = %q, want %q", got, hex.EncodeToString(wantSum[:]))
	}
	if snap.DiffBytes != int64(len(diff)) {
		t.Fatalf("DiffBytes = %d, want %d", snap.DiffBytes, len(diff))
	}

	// Verify directory permissions on Unix-like platforms.
	if runtime.GOOS != "windows" {
		info, err := os.Stat(snap.Dir)
		if err != nil {
			t.Fatalf("Stat(snap.Dir): %v", err)
		}
		if got := info.Mode().Perm(); got != 0o700 {
			t.Fatalf("snap.Dir perm = %o, want 700", got)
		}
	}

	// Verify pr.json has distinct unambiguous pr_author and reviewer_identity keys.
	rawMeta, err := os.ReadFile(snap.MetadataPath)
	if err != nil {
		t.Fatalf("ReadFile(pr.json): %v", err)
	}
	var generic map[string]any
	if err := json.Unmarshal(rawMeta, &generic); err != nil {
		t.Fatalf("Unmarshal(pr.json): %v", err)
	}
	if got := generic["pr_author"]; got != "alice-author" {
		t.Fatalf("pr_author = %v, want alice-author", got)
	}
	if got := generic["reviewer_identity"]; got != "my-reviewer[bot]" {
		t.Fatalf("reviewer_identity = %v, want my-reviewer[bot]", got)
	}
	if _, hasAmbiguous := generic["author"]; hasAmbiguous {
		t.Fatalf("pr.json must not contain ambiguous key 'author': %s", rawMeta)
	}
	if _, hasAmbiguous := generic["reviewer"]; hasAmbiguous {
		t.Fatalf("pr.json must not contain ambiguous key 'reviewer': %s", rawMeta)
	}

	// Verify deterministic encoding.
	var meta PRMetadata
	if err := json.Unmarshal(rawMeta, &meta); err != nil {
		t.Fatalf("Unmarshal(PRMetadata): %v", err)
	}
	reencoded, err := contract.MarshalDeterministicJSON(meta)
	if err != nil {
		t.Fatalf("MarshalDeterministicJSON: %v", err)
	}
	if !bytes.Equal(rawMeta, reencoded) {
		t.Fatalf("pr.json not deterministic:\ngot:  %s\nwant: %s", rawMeta, reencoded)
	}

	// Verify single top-level tarball prefix was stripped.
	readme, err := os.ReadFile(filepath.Join(snap.RepositoryDir, "README.md"))
	if err != nil {
		t.Fatalf("ReadFile(README.md): %v", err)
	}
	if string(readme) != "hello\n" {
		t.Fatalf("README.md = %q, want %q", readme, "hello\n")
	}
	nested, err := os.ReadFile(filepath.Join(snap.RepositoryDir, "pkg", "hello.go"))
	if err != nil {
		t.Fatalf("ReadFile(pkg/hello.go): %v", err)
	}
	if string(nested) != "package pkg\n" {
		t.Fatalf("pkg/hello.go = %q, want %q", nested, "package pkg\n")
	}
	if snap.SinceHeadDiffPath == "" {
		t.Fatalf("SinceHeadDiffPath = empty, want written path")
	}
	if snap.EarlierReviewPath == "" {
		t.Fatalf("EarlierReviewPath = empty, want written path")
	}

	if err := snap.Cleanup(); err != nil {
		t.Fatalf("Cleanup: %v", err)
	}
	if _, err := os.Stat(snap.Dir); !os.IsNotExist(err) {
		t.Fatalf("snap.Dir still exists after Cleanup, err = %v", err)
	}
}

func TestBuildInterdiffStatuses(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name      string
		since     []byte
		explicit  InterdiffStatus
		maxDiff   int64
		want      InterdiffStatus
		wantFile  bool
		wantError contract.RefusalCode
	}{
		{name: "empty default", want: InterdiffEmpty, wantFile: false},
		{name: "included inferred", since: []byte("diff --git a/a b/a\n"), want: InterdiffIncluded, wantFile: true},
		{name: "too large inferred", since: []byte("0123456789abcdef"), maxDiff: 8, want: InterdiffTooLarge, wantFile: false},
		{name: "unchanged explicit", explicit: InterdiffUnchanged, want: InterdiffUnchanged, wantFile: false},
		{name: "not ancestor explicit", explicit: InterdiffNotAncestor, want: InterdiffNotAncestor, wantFile: false},
		{name: "included without bytes fails", explicit: InterdiffIncluded, wantError: contract.RefusalArgumentInvalid},
		{name: "invalid status fails", explicit: InterdiffStatus("bogus"), wantError: contract.RefusalArgumentInvalid},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			snap, err := Build(context.Background(), BuildOptions{
				Repository:      "example-org/example-repo",
				CandidateDiff:   []byte("a"),
				MaxDiffBytes:    tc.maxDiff,
				SinceHeadDiff:   tc.since,
				InterdiffStatus: tc.explicit,
				TempBaseDir:     t.TempDir(),
			})
			if tc.wantError != "" {
				assertRefusalCode(t, err, tc.wantError)
				return
			}
			if err != nil {
				t.Fatalf("Build error = %v", err)
			}
			t.Cleanup(func() { _ = snap.Cleanup() })
			if snap.InterdiffStatus != tc.want {
				t.Fatalf("InterdiffStatus = %q, want %q", snap.InterdiffStatus, tc.want)
			}
			if gotFile := snap.SinceHeadDiffPath != ""; gotFile != tc.wantFile {
				t.Fatalf("hasSinceHeadFile = %v, want %v", gotFile, tc.wantFile)
			}
		})
	}
}

func TestBuildRejectsOversizedDiff(t *testing.T) {
	t.Parallel()

	_, err := Build(context.Background(), BuildOptions{
		CandidateDiff: bytes.Repeat([]byte("a"), 17),
		MaxDiffBytes:  16,
		TempBaseDir:   t.TempDir(),
	})
	assertRefusalCode(t, err, contract.RefusalDiffTooLarge)
}

func TestBuildTarballNoPrefixStripWhenMultipleTopLevel(t *testing.T) {
	t.Parallel()

	tarBytes := makeTarGz(t, []tarEntry{
		{name: "dir-a/one.txt", body: "1"},
		{name: "dir-b/two.txt", body: "2"},
	})
	snap, err := Build(context.Background(), BuildOptions{
		TarballReader: bytes.NewReader(tarBytes),
		TempBaseDir:   t.TempDir(),
	})
	if err != nil {
		t.Fatalf("Build error = %v", err)
	}
	t.Cleanup(func() { _ = snap.Cleanup() })

	if _, err := os.Stat(filepath.Join(snap.RepositoryDir, "dir-a", "one.txt")); err != nil {
		t.Fatalf("expected dir-a/one.txt: %v", err)
	}
	if _, err := os.Stat(filepath.Join(snap.RepositoryDir, "dir-b", "two.txt")); err != nil {
		t.Fatalf("expected dir-b/two.txt: %v", err)
	}
}

func TestBuildTarballSingleTopLevelFileNotStripped(t *testing.T) {
	t.Parallel()

	tarBytes := makeTarGz(t, []tarEntry{
		{name: "solo.txt", body: "content"},
	})
	snap, err := Build(context.Background(), BuildOptions{
		TarballBytes: tarBytes,
		TempBaseDir:  t.TempDir(),
	})
	if err != nil {
		t.Fatalf("Build error = %v", err)
	}
	t.Cleanup(func() { _ = snap.Cleanup() })

	data, err := os.ReadFile(filepath.Join(snap.RepositoryDir, "solo.txt"))
	if err != nil {
		t.Fatalf("ReadFile(solo.txt): %v", err)
	}
	if string(data) != "content" {
		t.Fatalf("solo.txt = %q, want %q", data, "content")
	}
}

func TestBuildTarballRejections(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name          string
		entries       []tarEntry
		maxCompressed int64
		maxExtracted  int64
		maxEntries    int
		wantCode      contract.RefusalCode
	}{
		{
			name: "symlink rejected",
			entries: []tarEntry{
				{name: "repo/link", typeflag: tar.TypeSymlink, linkname: "/etc/passwd"},
			},
			wantCode: contract.RefusalArgumentInvalid,
		},
		{
			name: "hardlink rejected",
			entries: []tarEntry{
				{name: "repo/a.txt", body: "a"},
				{name: "repo/b.txt", typeflag: tar.TypeLink, linkname: "repo/a.txt"},
			},
			wantCode: contract.RefusalArgumentInvalid,
		},
		{
			name: "char device rejected",
			entries: []tarEntry{
				{name: "repo/dev", typeflag: tar.TypeChar},
			},
			wantCode: contract.RefusalArgumentInvalid,
		},
		{
			name: "block device rejected",
			entries: []tarEntry{
				{name: "repo/blk", typeflag: tar.TypeBlock},
			},
			wantCode: contract.RefusalArgumentInvalid,
		},
		{
			name: "fifo rejected",
			entries: []tarEntry{
				{name: "repo/pipe", typeflag: tar.TypeFifo},
			},
			wantCode: contract.RefusalArgumentInvalid,
		},
		{
			name: "parent traversal rejected",
			entries: []tarEntry{
				{name: "../escape.txt", body: "no"},
			},
			wantCode: contract.RefusalArgumentInvalid,
		},
		{
			name: "embedded parent traversal rejected",
			entries: []tarEntry{
				{name: "repo/sub/../../escape.txt", body: "no"},
			},
			wantCode: contract.RefusalArgumentInvalid,
		},
		{
			name: "absolute path rejected",
			entries: []tarEntry{
				{name: "/abs/path.txt", body: "no"},
			},
			wantCode: contract.RefusalArgumentInvalid,
		},
		{
			name: "backslash rejected",
			entries: []tarEntry{
				{name: `repo\windows\file.txt`, body: "no"},
			},
			wantCode: contract.RefusalArgumentInvalid,
		},
		{
			name: "drive prefix rejected",
			entries: []tarEntry{
				{name: "C:/Windows/file.txt", body: "no"},
			},
			wantCode: contract.RefusalArgumentInvalid,
		},
		{
			name: "relative drive prefix rejected",
			entries: []tarEntry{
				{name: "d:file.txt", body: "no"},
			},
			wantCode: contract.RefusalArgumentInvalid,
		},
		{
			name: "duplicate file rejected",
			entries: []tarEntry{
				{name: "repo/dup.txt", body: "1"},
				{name: "repo/dup.txt", body: "2"},
			},
			wantCode: contract.RefusalArgumentInvalid,
		},
		{
			name: "duplicate dir rejected",
			entries: []tarEntry{
				{name: "repo/sub/", typeflag: tar.TypeDir},
				{name: "repo/sub/", typeflag: tar.TypeDir},
			},
			wantCode: contract.RefusalArgumentInvalid,
		},
		{
			name: "file then dir conflict rejected",
			entries: []tarEntry{
				{name: "repo/item", body: "file"},
				{name: "repo/item/child", body: "nested"},
			},
			wantCode: contract.RefusalArgumentInvalid,
		},
		{
			name: "dir then file conflict rejected",
			entries: []tarEntry{
				{name: "repo/item/child", body: "nested"},
				{name: "repo/item", body: "file"},
			},
			wantCode: contract.RefusalArgumentInvalid,
		},
		{
			name: "lowercase git segment rejected",
			entries: []tarEntry{
				{name: "repo/.git/config", body: "bad"},
			},
			wantCode: contract.RefusalArgumentInvalid,
		},
		{
			name: "uppercase git segment rejected",
			entries: []tarEntry{
				{name: "repo/.GIT/HEAD", body: "bad"},
			},
			wantCode: contract.RefusalArgumentInvalid,
		},
		{
			name: "git trailing dot rejected",
			entries: []tarEntry{
				{name: "repo/.git./config", body: "bad"},
			},
			wantCode: contract.RefusalArgumentInvalid,
		},
		{
			name: "git trailing space rejected",
			entries: []tarEntry{
				{name: "repo/.git /config", body: "bad"},
			},
			wantCode: contract.RefusalArgumentInvalid,
		},
		{
			name: "git mixed case trailing dot space rejected",
			entries: []tarEntry{
				{name: "repo/.GiT . /index", body: "bad"},
			},
			wantCode: contract.RefusalArgumentInvalid,
		},
		{
			name: "compressed byte cap rejected",
			entries: []tarEntry{
				{name: "repo/file.txt", body: strings.Repeat("abcdefghij", 20)},
			},
			maxCompressed: 16,
			wantCode:      contract.RefusalDiffTooLarge,
		},
		{
			name: "extracted byte cap rejected",
			entries: []tarEntry{
				{name: "repo/a.txt", body: "123456"},
				{name: "repo/b.txt", body: "123456"},
			},
			maxExtracted: 10,
			wantCode:     contract.RefusalDiffTooLarge,
		},
		{
			name: "entry cap rejected",
			entries: []tarEntry{
				{name: "repo/a.txt", body: "a"},
				{name: "repo/b.txt", body: "b"},
				{name: "repo/c.txt", body: "c"},
			},
			maxEntries: 2,
			wantCode:   contract.RefusalArgumentInvalid,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			raw := makeTarGz(t, tc.entries)
			baseDir := t.TempDir()
			_, err := Build(context.Background(), BuildOptions{
				TarballReader:         bytes.NewReader(raw),
				MaxTarCompressedBytes: tc.maxCompressed,
				MaxTarExtractedBytes:  tc.maxExtracted,
				MaxTarEntries:         tc.maxEntries,
				TempBaseDir:           baseDir,
			})
			assertRefusalCode(t, err, tc.wantCode)

			// Verify failed builds clean up temp dirs.
			left, readErr := os.ReadDir(baseDir)
			if readErr != nil {
				t.Fatalf("ReadDir(baseDir): %v", readErr)
			}
			if len(left) != 0 {
				t.Fatalf("leaked snapshot temp dir(s) after error: %v", left)
			}
		})
	}
}

func TestOsRootBlocksEscapingSymlink(t *testing.T) {
	t.Parallel()

	t.Run("symlink escape", func(t *testing.T) {
		t.Parallel()
		rootDir := t.TempDir()
		outside := t.TempDir()
		outsideFile := filepath.Join(outside, "target.txt")
		if err := os.WriteFile(outsideFile, []byte("secret"), 0o600); err != nil {
			t.Fatalf("WriteFile: %v", err)
		}
		linkPath := filepath.Join(rootDir, "escape")
		if err := os.Symlink(outsideFile, linkPath); err != nil {
			if runtime.GOOS == "windows" {
				t.Skipf("skipping symlink test on Windows due to privilege error: %v", err)
			}
			t.Fatalf("os.Symlink: %v", err)
		}
		root, err := os.OpenRoot(rootDir)
		if err != nil {
			t.Fatalf("os.OpenRoot: %v", err)
		}
		defer func() { _ = root.Close() }()
		if _, err := root.Open("escape"); err == nil {
			t.Fatalf("expected os.Root.Open to reject escaping symlink")
		}
	})
}

func TestBuildTarballRejectsRawNulByteEntry(t *testing.T) {
	t.Parallel()

	if _, _, err := validateTarPath("repo/bad\x00name.txt"); err == nil {
		t.Fatalf("validateTarPath accepted NUL byte")
	}

	// Build a minimal tar stream using a PAX extended header ('x') whose path
	// record contains an embedded NUL byte. Both archive/tar and validateTarPath
	// reject NUL bytes in entry names.
	paxBody := "path=repo/bad\x00name.txt\n"
	paxRecord := []byte(paxRecordLine(paxBody))
	makeHeader := func(name string, size int64, typeflag byte) [512]byte {
		var hdr [512]byte
		copy(hdr[0:100], name)
		copy(hdr[100:108], "0000644\x00")
		copy(hdr[108:116], "0000000\x00")
		copy(hdr[116:124], "0000000\x00")
		copy(hdr[124:136], octalField(size, 12))
		copy(hdr[136:148], "00000000000\x00")
		copy(hdr[148:156], "        ")
		hdr[156] = typeflag
		copy(hdr[257:263], "ustar\x00")
		copy(hdr[263:265], "00")
		var sum int64
		for _, b := range hdr {
			sum += int64(b)
		}
		copy(hdr[148:156], []byte(octalChecksum(sum)))
		return hdr
	}

	var tarBuf bytes.Buffer
	paxHdr := makeHeader("PaxHeaders.0/file", int64(len(paxRecord)), tar.TypeXHeader)
	tarBuf.Write(paxHdr[:])
	tarBuf.Write(paxRecord)
	if pad := 512 - (len(paxRecord) % 512); pad < 512 {
		tarBuf.Write(make([]byte, pad))
	}
	fileHdr := makeHeader("fallback", 0, tar.TypeReg)
	tarBuf.Write(fileHdr[:])
	tarBuf.Write(make([]byte, 1024)) // EOF blocks

	var gzBuf bytes.Buffer
	gz := gzip.NewWriter(&gzBuf)
	if _, err := gz.Write(tarBuf.Bytes()); err != nil {
		t.Fatalf("gz.Write: %v", err)
	}
	if err := gz.Close(); err != nil {
		t.Fatalf("gz.Close: %v", err)
	}

	baseDir := t.TempDir()
	_, err := Build(context.Background(), BuildOptions{
		TarballReader: bytes.NewReader(gzBuf.Bytes()),
		TempBaseDir:   baseDir,
	})
	assertRefusalCode(t, err, contract.RefusalArgumentInvalid)

	left, readErr := os.ReadDir(baseDir)
	if readErr != nil {
		t.Fatalf("ReadDir(baseDir): %v", readErr)
	}
	if len(left) != 0 {
		t.Fatalf("leaked snapshot temp dir(s) after error: %v", left)
	}
}

func paxRecordLine(body string) string {
	n := len(body) + 2 // initial guess for "XX "
	for {
		line := strconv.Itoa(n) + " " + body
		if len(line) == n {
			return line
		}
		n = len(line)
	}
}

func octalField(val int64, width int) []byte {
	out := make([]byte, width)
	for i := width - 2; i >= 0; i-- {
		out[i] = byte('0' + (val & 7))
		val >>= 3
	}
	out[width-1] = 0
	return out
}

func octalChecksum(sum int64) string {
	digits := make([]byte, 8)
	for i := 5; i >= 0; i-- {
		digits[i] = byte('0' + (sum & 7))
		sum >>= 3
	}
	digits[6] = 0
	digits[7] = ' '
	return string(digits)
}

func TestBuildTarballExecutableModeSanitized(t *testing.T) {
	t.Parallel()
	if runtime.GOOS == "windows" {
		t.Skip("POSIX permission bits are not enforced on Windows")
	}

	raw := makeTarGz(t, []tarEntry{
		{name: "repo/plain.txt", mode: 0o644, body: "hi"},
		{name: "repo/exec.sh", mode: 0o4755, body: "#!/bin/sh\n"},
	})
	snap, err := Build(context.Background(), BuildOptions{
		TarballBytes: raw,
		TempBaseDir:  t.TempDir(),
	})
	if err != nil {
		t.Fatalf("Build error = %v", err)
	}
	t.Cleanup(func() { _ = snap.Cleanup() })

	plainInfo, err := os.Stat(filepath.Join(snap.RepositoryDir, "plain.txt"))
	if err != nil {
		t.Fatalf("Stat(plain.txt): %v", err)
	}
	if got := plainInfo.Mode().Perm(); got != 0o600 {
		t.Fatalf("plain.txt perm = %o, want 600", got)
	}
	execInfo, err := os.Stat(filepath.Join(snap.RepositoryDir, "exec.sh"))
	if err != nil {
		t.Fatalf("Stat(exec.sh): %v", err)
	}
	if execInfo.Mode()&os.ModeSetuid != 0 {
		t.Fatalf("exec.sh retained setuid bit: %v", execInfo.Mode())
	}
	if got := execInfo.Mode().Perm(); got != 0o700 {
		t.Fatalf("exec.sh perm = %o, want 700", got)
	}
}

func TestBuildTarballEmptyArchiveAndDotPrefix(t *testing.T) {
	t.Parallel()

	emptyRaw := makeTarGz(t, nil)
	snap, err := Build(context.Background(), BuildOptions{
		TarballBytes: emptyRaw,
		TempBaseDir:  t.TempDir(),
	})
	if err != nil {
		t.Fatalf("Build(empty) error = %v", err)
	}
	t.Cleanup(func() { _ = snap.Cleanup() })
	entries, err := os.ReadDir(snap.RepositoryDir)
	if err != nil {
		t.Fatalf("ReadDir(empty repo): %v", err)
	}
	if len(entries) != 0 {
		t.Fatalf("expected empty repo dir, got %v", entries)
	}

	dotRaw := makeTarGz(t, []tarEntry{
		{name: ".", typeflag: tar.TypeDir},
		{name: "./prefix/file.txt", body: "ok"},
	})
	snap2, err := Build(context.Background(), BuildOptions{
		TarballBytes: dotRaw,
		TempBaseDir:  t.TempDir(),
	})
	if err != nil {
		t.Fatalf("Build(dot prefix) error = %v", err)
	}
	t.Cleanup(func() { _ = snap2.Cleanup() })
	data, err := os.ReadFile(filepath.Join(snap2.RepositoryDir, "file.txt"))
	if err != nil {
		t.Fatalf("ReadFile(file.txt): %v", err)
	}
	if string(data) != "ok" {
		t.Fatalf("file.txt = %q, want ok", data)
	}
}

func TestBuildTarballAllowsDoubleDotsInsideSegment(t *testing.T) {
	t.Parallel()

	raw := makeTarGz(t, []tarEntry{
		{name: "repo/dir..name/foo..bar.txt", body: "dots"},
	})
	snap, err := Build(context.Background(), BuildOptions{
		TarballBytes: raw,
		TempBaseDir:  t.TempDir(),
	})
	if err != nil {
		t.Fatalf("Build(foo..bar.txt) error = %v", err)
	}
	t.Cleanup(func() { _ = snap.Cleanup() })

	data, err := os.ReadFile(filepath.Join(snap.RepositoryDir, "dir..name", "foo..bar.txt"))
	if err != nil {
		t.Fatalf("ReadFile(dir..name/foo..bar.txt): %v", err)
	}
	if string(data) != "dots" {
		t.Fatalf("foo..bar.txt = %q, want dots", data)
	}
}

func TestBuildRejectsBothTarballSourcesAndCancelledCtx(t *testing.T) {
	t.Parallel()

	_, err := Build(context.Background(), BuildOptions{
		TarballReader: bytes.NewReader([]byte("x")),
		TarballBytes:  []byte("x"),
		TempBaseDir:   t.TempDir(),
	})
	assertRefusalCode(t, err, contract.RefusalArgumentInvalid)

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, err = Build(ctx, BuildOptions{TempBaseDir: t.TempDir()})
	assertRefusalCode(t, err, contract.RefusalCancelled)
}

func TestBuildRejectsTarballCompressedOverflowWithBytes(t *testing.T) {
	t.Parallel()

	raw := makeTarGz(t, []tarEntry{{name: "repo/a.txt", body: strings.Repeat("x", 100)}})
	_, err := Build(context.Background(), BuildOptions{
		TarballBytes:          raw,
		MaxTarCompressedBytes: int64(len(raw) - 1),
		TempBaseDir:           t.TempDir(),
	})
	assertRefusalCode(t, err, contract.RefusalDiffTooLarge)
}

func TestDiffHeaderPaths(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name      string
		diff      string
		want      []string
		wantError contract.RefusalCode
	}{
		{
			name: "empty",
			diff: "",
			want: nil,
		},
		{
			name: "simple modify",
			diff: strings.Join([]string{
				"diff --git a/pkg/main.go b/pkg/main.go",
				"--- a/pkg/main.go",
				"+++ b/pkg/main.go",
				"@@ -1,2 +1,2 @@",
				"-old",
				"+new",
				" ctx",
			}, "\n"),
			want: []string{"pkg/main.go"},
		},
		{
			name: "c-quoted utf8 and escapes",
			diff: strings.Join([]string{
				`diff --git "a/docs/caf\303\251 \"v1\".txt" "b/docs/caf\303\251 \"v1\".txt"`,
				`--- "a/docs/caf\303\251 \"v1\".txt"`,
				`+++ "b/docs/caf\303\251 \"v1\".txt"`,
				"@@ -1 +1 @@",
				"-a",
				"+b",
			}, "\n"),
			want: []string{`docs/café "v1".txt`},
		},
		{
			name: "spaced rename quoted",
			diff: strings.Join([]string{
				`diff --git "a/old dir/first name.txt" "b/new dir/second name.txt"`,
				"similarity index 100%",
				`rename from "old dir/first name.txt"`,
				`rename to "new dir/second name.txt"`,
			}, "\n"),
			want: []string{"new dir/second name.txt", "old dir/first name.txt"},
		},
		{
			name: "spaced rename unquoted with literal b/",
			diff: strings.Join([]string{
				"diff --git a/dir b/old name.txt b/dir b/new name.txt",
				"similarity index 100%",
				"rename from dir b/old name.txt",
				"rename to dir b/new name.txt",
			}, "\n"),
			want: []string{"dir b/new name.txt", "dir b/old name.txt"},
		},
		{
			name: "spaced identical unquoted path",
			diff: strings.Join([]string{
				"diff --git a/my dir/file name.go b/my dir/file name.go",
				"old mode 100644",
				"new mode 100755",
			}, "\n"),
			want: []string{"my dir/file name.go"},
		},
		{
			name: "added and deleted files",
			diff: strings.Join([]string{
				"diff --git a/added.txt b/added.txt",
				"new file mode 100644",
				"--- /dev/null",
				"+++ b/added.txt",
				"@@ -0,0 +1 @@",
				"+hello",
				"diff --git a/removed.txt b/removed.txt",
				"deleted file mode 100644",
				"--- a/removed.txt",
				"+++ /dev/null",
				"@@ -1 +0,0 @@",
				"-bye",
			}, "\n"),
			want: []string{"added.txt", "removed.txt"},
		},
		{
			name: "hunk body fake --- and +++ lines ignored",
			diff: strings.Join([]string{
				"diff --git a/real.txt b/real.txt",
				"--- a/real.txt",
				"+++ b/real.txt",
				"@@ -1,2 +1,2 @@",
				"--- a/fake-removed.txt",
				"+++ b/fake-added.txt",
				" ctx",
			}, "\n"),
			want: []string{"real.txt"},
		},
		{
			name: "crlf diff with no newline marker",
			diff: strings.Join([]string{
				"diff --git a/a.go b/a.go",
				"--- a/a.go",
				"+++ b/a.go",
				"@@ -1 +1 @@",
				"-old",
				`\ No newline at end of file`,
				"+new",
			}, "\r\n"),
			want: []string{"a.go"},
		},
		{
			name: "mixed unquoted and quoted rename",
			diff: strings.Join([]string{
				`diff --git a/plain.txt "b/caf\303\251.txt"`,
				"rename from plain.txt",
				`rename to "caf\303\251.txt"`,
			}, "\n"),
			want: []string{"café.txt", "plain.txt"},
		},
		{
			name:      "unterminated quote fails",
			diff:      `diff --git "a/broken.txt b/broken.txt`,
			wantError: contract.RefusalArgumentInvalid,
		},
		{
			name:      "invalid octal escape fails",
			diff:      `diff --git "a/\777.txt" "b/\777.txt"`,
			wantError: contract.RefusalArgumentInvalid,
		},
		{
			name:      "diff git absolute path rejected",
			diff:      "diff --git /etc/passwd /etc/passwd\n",
			wantError: contract.RefusalArgumentInvalid,
		},
		{
			name:      "diff git double slash absolute path rejected",
			diff:      "diff --git a//etc/passwd b//etc/passwd\n",
			wantError: contract.RefusalArgumentInvalid,
		},
		{
			name:      "diff git parent traversal rejected",
			diff:      "diff --git a/sub/../../escape.txt b/sub/../../escape.txt\n",
			wantError: contract.RefusalArgumentInvalid,
		},
		{
			name:      "unified header absolute path rejected",
			diff:      "--- /etc/passwd\n+++ /etc/passwd\n",
			wantError: contract.RefusalArgumentInvalid,
		},
		{
			name:      "unified header parent traversal rejected",
			diff:      "--- a/../secret.txt\n+++ b/../secret.txt\n",
			wantError: contract.RefusalArgumentInvalid,
		},
		{
			name:      "rename parent traversal rejected",
			diff:      "rename from ../old.txt\nrename to new.txt\n",
			wantError: contract.RefusalArgumentInvalid,
		},
		{
			name:      "quoted diff absolute path rejected",
			diff:      "--- \"a//abs/path.txt\"\n+++ /dev/null\n",
			wantError: contract.RefusalArgumentInvalid,
		},
		{
			name:      "windows drive prefix in diff rejected",
			diff:      "+++ b/C:/Windows/file.txt\n",
			wantError: contract.RefusalArgumentInvalid,
		},
		{
			name: "double dots inside segment name allowed",
			diff: "diff --git a/dir..name/file.go b/dir..name/file.go\n",
			want: []string{"dir..name/file.go"},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got, err := DiffHeaderPaths([]byte(tc.diff))
			if tc.wantError != "" {
				assertRefusalCode(t, err, tc.wantError)
				return
			}
			if err != nil {
				t.Fatalf("DiffHeaderPaths error = %v", err)
			}
			if !slices.Equal(got, tc.want) {
				t.Fatalf("DiffHeaderPaths = %v, want %v", got, tc.want)
			}
		})
	}
}

func TestBuildTarballRejectsDecompressionBombsAndTrailingData(t *testing.T) {
	t.Parallel()

	makeHeader := func(name string, size int64, typeflag byte) [512]byte {
		var hdr [512]byte
		copy(hdr[0:100], name)
		copy(hdr[100:108], "0000644\x00")
		copy(hdr[108:116], "0000000\x00")
		copy(hdr[116:124], "0000000\x00")
		copy(hdr[124:136], octalField(size, 12))
		copy(hdr[136:148], "00000000000\x00")
		copy(hdr[148:156], "        ")
		hdr[156] = typeflag
		copy(hdr[257:263], "ustar\x00")
		copy(hdr[263:265], "00")
		var sum int64
		for _, b := range hdr {
			sum += int64(b)
		}
		copy(hdr[148:156], []byte(octalChecksum(sum)))
		return hdr
	}

	compress := func(t *testing.T, data []byte) []byte {
		t.Helper()
		var buf bytes.Buffer
		gz := gzip.NewWriter(&buf)
		if _, err := gz.Write(data); err != nil {
			t.Fatalf("gz.Write: %v", err)
		}
		if err := gz.Close(); err != nil {
			t.Fatalf("gz.Close: %v", err)
		}
		return buf.Bytes()
	}

	t.Run("oversized PAX header rejected by decompressed bound", func(t *testing.T) {
		t.Parallel()
		// With maxExtracted=1024 and maxEntries=2, maxDecompressed is ~1 MiB + 9 KiB.
		// Emit two 600 KiB PAX headers (each under archive/tar's per-header cap,
		// combined > maxDecompressed) so our decompressed stream cap triggers.
		var tarBuf bytes.Buffer
		for range 2 {
			paxBody := "comment=" + strings.Repeat("a", 600<<10) + "\n"
			paxRec := []byte(paxRecordLine(paxBody))
			paxHdr := makeHeader("PaxHeaders.0/file", int64(len(paxRec)), tar.TypeXHeader)
			tarBuf.Write(paxHdr[:])
			tarBuf.Write(paxRec)
			if pad := 512 - (len(paxRec) % 512); pad < 512 {
				tarBuf.Write(make([]byte, pad))
			}
		}
		fileHdr := makeHeader("repo/file.txt", 0, tar.TypeReg)
		tarBuf.Write(fileHdr[:])
		tarBuf.Write(make([]byte, 1024))

		raw := compress(t, tarBuf.Bytes())
		baseDir := t.TempDir()
		_, err := Build(context.Background(), BuildOptions{
			TarballReader:        bytes.NewReader(raw),
			MaxTarExtractedBytes: 1024,
			MaxTarEntries:        2,
			TempBaseDir:          baseDir,
		})
		assertRefusalCode(t, err, contract.RefusalDiffTooLarge)
		left, readErr := os.ReadDir(baseDir)
		if readErr != nil || len(left) != 0 {
			t.Fatalf("leaked temp dirs: left=%v err=%v", left, readErr)
		}
	})

	t.Run("post-tar padding inside gzip member rejected by decompressed bound", func(t *testing.T) {
		t.Parallel()
		var tarBuf bytes.Buffer
		fileHdr := makeHeader("repo/a.txt", 0, tar.TypeReg)
		tarBuf.Write(fileHdr[:])
		tarBuf.Write(make([]byte, 1024))
		// Append 2 MiB of zeros after tar EOF blocks inside the same gzip member.
		tarBuf.Write(make([]byte, 2<<20))

		raw := compress(t, tarBuf.Bytes())
		_, err := Build(context.Background(), BuildOptions{
			TarballReader:        bytes.NewReader(raw),
			MaxTarExtractedBytes: 1024,
			MaxTarEntries:        2,
			TempBaseDir:          t.TempDir(),
		})
		assertRefusalCode(t, err, contract.RefusalDiffTooLarge)
	})

	t.Run("trailing garbage bytes after gzip EOF rejected", func(t *testing.T) {
		t.Parallel()
		valid := makeTarGz(t, []tarEntry{{name: "repo/a.txt", body: "ok"}})
		withTrailing := append(append([]byte(nil), valid...), []byte("trailing")...)
		_, err := Build(context.Background(), BuildOptions{
			TarballReader: bytes.NewReader(withTrailing),
			TempBaseDir:   t.TempDir(),
		})
		assertRefusalCode(t, err, contract.RefusalArgumentInvalid)
	})

	t.Run("concatenated second gzip stream rejected", func(t *testing.T) {
		t.Parallel()
		first := makeTarGz(t, []tarEntry{{name: "repo/a.txt", body: "ok"}})
		second := makeTarGz(t, []tarEntry{{name: "repo/b.txt", body: "extra"}})
		combined := append(append([]byte(nil), first...), second...)
		_, err := Build(context.Background(), BuildOptions{
			TarballReader: bytes.NewReader(combined),
			TempBaseDir:   t.TempDir(),
		})
		assertRefusalCode(t, err, contract.RefusalArgumentInvalid)
	})

	t.Run("over-cap trailing suffix after valid gzip EOF rejected", func(t *testing.T) {
		t.Parallel()
		valid := makeTarGz(t, []tarEntry{{name: "repo/a.txt", body: "ok"}})
		withSuffix := append(append([]byte(nil), valid...), bytes.Repeat([]byte("z"), 64)...)
		_, err := Build(context.Background(), BuildOptions{
			TarballReader:         bytes.NewReader(withSuffix),
			MaxTarCompressedBytes: int64(len(valid)),
			TempBaseDir:           t.TempDir(),
		})
		assertRefusalCode(t, err, contract.RefusalDiffTooLarge)
	})

	t.Run("corrupt gzip CRC rejected", func(t *testing.T) {
		t.Parallel()
		valid := makeTarGz(t, []tarEntry{{name: "repo/a.txt", body: "ok"}})
		corrupt := append([]byte(nil), valid...)
		// Flip a byte in the CRC32 trailer (last 8 bytes are CRC32 + ISIZE).
		corrupt[len(corrupt)-6] ^= 0xff
		_, err := Build(context.Background(), BuildOptions{
			TarballReader: bytes.NewReader(corrupt),
			TempBaseDir:   t.TempDir(),
		})
		assertRefusalCode(t, err, contract.RefusalArgumentInvalid)
	})
}

func TestExtractTarGzRejectsZeroReadCorruption(t *testing.T) {
	t.Parallel()
	_, err := Build(context.Background(), BuildOptions{
		TarballReader: io.MultiReader(bytes.NewReader([]byte("not gzip data"))),
		TempBaseDir:   t.TempDir(),
	})
	assertRefusalCode(t, err, contract.RefusalArgumentInvalid)
}

func FuzzDiffHeaderPaths(f *testing.F) {
	seeds := []string{
		"",
		"diff --git a/foo.go b/foo.go\n--- a/foo.go\n+++ b/foo.go\n@@ -1 +1 @@\n-a\n+b\n",
		`diff --git "a/caf\303\251.txt" "b/caf\303\251.txt"` + "\n",
		"diff --git a/old name b/new name\nrename from old name\nrename to new name\n",
		"--- a/foo\t2026-01-01\n+++ /dev/null\n",
		`diff --git "a/\777" "b/x"`,
		"diff --git a/a b/a\n@@ -1,1 +1,1 @@\n--- a/fake\n+++ b/fake\n",
	}
	for _, s := range seeds {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		paths, err := DiffHeaderPaths(data)
		if err != nil {
			return
		}
		for i, p := range paths {
			if p == "" {
				t.Fatalf("empty path at index %d", i)
			}
			if strings.ContainsRune(p, 0) {
				t.Fatalf("NUL byte in path %q", p)
			}
			if strings.HasPrefix(p, "/") || strings.ContainsRune(p, '\\') || hasWindowsDrivePrefix(p) {
				t.Fatalf("unsafe non-relative path %q", p)
			}
			if slices.Contains(strings.Split(p, "/"), "..") {
				t.Fatalf("parent traversal in path %q", p)
			}
			if i > 0 && paths[i-1] >= p {
				t.Fatalf("paths not strictly sorted/unique: %v", paths)
			}
		}
	})
}
