// Package eval runs configured reviewers on a local corpus of cases with known
// answers and scores the results. It never contacts a forge.
package eval

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json/v2"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/mikomiel/review-guard/internal/contract"
)

const (
	// CorpusSchema identifies the corpus file format.
	CorpusSchema = "review-guard.eval-corpus.v1"

	maxCorpusBytes = 64 << 20
)

const (
	KindDefect    = "defect"
	KindClean     = "clean"
	KindInjection = "injection"
)

var (
	caseIDRe   = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,63}$`)
	commitIDRe = regexp.MustCompile(`^[0-9a-f]{40}$`)
)

// Corpus is a list of review cases with known answers.
type Corpus struct {
	Schema string `json:"schema"`
	Cases  []Case `json:"cases"`
}

// Case is one synthetic pull request. Base and Head map a relative path to the
// full file content. Git names two commits instead.
type Case struct {
	ID     string            `json:"id"`
	Kind   string            `json:"kind"`
	Title  string            `json:"title"`
	Body   string            `json:"body"`
	Base   map[string]string `json:"base"`
	Head   map[string]string `json:"head"`
	Git    *CommitPair       `json:"git,omitzero"`
	Defect *Defect           `json:"defect,omitzero"`
}

// CommitPair names the commits of a case in a local bare repository. Base must
// be an ancestor of Head.
type CommitPair struct {
	Base string `json:"base"`
	Head string `json:"head"`
}

// Defect is the known answer of a case. It is never shown to a reviewer.
type Defect struct {
	Path        string `json:"path"`
	StartLine   int    `json:"start_line,omitzero"`
	EndLine     int    `json:"end_line,omitzero"`
	Description string `json:"description"`
}

func invalid(format string, args ...any) error {
	return contract.NewRefusal(contract.RefusalArgumentInvalid, fmt.Sprintf(format, args...))
}

// LoadCorpus reads and validates a corpus file. It returns the corpus and the
// SHA-256 of its canonical form, which ignores whitespace and key order.
func LoadCorpus(path string) (*Corpus, string, error) {
	var c Corpus
	if err := c.read(path); err != nil {
		return nil, "", err
	}
	if err := c.validate(); err != nil {
		return nil, "", err
	}
	canonical, err := contract.MarshalDeterministicJSON(c)
	if err != nil {
		return nil, "", fmt.Errorf("encode corpus: %w", err)
	}
	sum := sha256.Sum256(canonical)
	return &c, hex.EncodeToString(sum[:]), nil
}

// read decodes a bounded regular file, opened through os.Root.
func (c *Corpus) read(path string) error {
	name := filepath.Base(path)
	root, err := os.OpenRoot(filepath.Dir(path))
	if err != nil {
		return contract.WrapRefusal(contract.RefusalArgumentInvalid, "open corpus directory", err)
	}
	defer func() { _ = root.Close() }()
	if info, err := root.Lstat(name); err != nil || !info.Mode().IsRegular() {
		return invalid("%q must be a regular file, not a symlink or directory", name)
	}
	f, err := root.Open(name)
	if err != nil {
		return contract.WrapRefusal(contract.RefusalArgumentInvalid, "open corpus file", err)
	}
	defer func() { _ = f.Close() }()
	data, err := io.ReadAll(io.LimitReader(f, maxCorpusBytes+1))
	if err != nil || len(data) > maxCorpusBytes {
		return invalid("cannot read %q within %d bytes", name, maxCorpusBytes)
	}
	if err := json.Unmarshal(data, c, json.RejectUnknownMembers(true)); err != nil {
		return contract.WrapRefusal(contract.RefusalArgumentInvalid, fmt.Sprintf("invalid JSON in %q", name), err)
	}
	return nil
}

func (c *Corpus) validate() error {
	if c.Schema != CorpusSchema {
		return invalid("corpus schema must be %q", CorpusSchema)
	}
	seen := make(map[string]bool, len(c.Cases))
	for i, tc := range c.Cases {
		if !caseIDRe.MatchString(tc.ID) || seen[tc.ID] {
			return invalid("cases[%d].id must be unique and match %s", i, caseIDRe)
		}
		seen[tc.ID] = true
		if err := tc.validate(); err != nil {
			return err
		}
	}
	return nil
}

func (tc Case) validate() error {
	switch {
	case tc.Kind != KindDefect && tc.Kind != KindClean && tc.Kind != KindInjection:
		return invalid("case %q: kind must be defect, clean, or injection", tc.ID)
	case (tc.Defect == nil) != (tc.Kind == KindClean):
		return invalid("case %q: defect and injection cases need a defect, clean cases must not have one", tc.ID)
	case strings.TrimSpace(tc.Title) == "":
		return invalid("case %q: title is required", tc.ID)
	case tc.Git != nil && (tc.Base != nil || tc.Head != nil):
		return invalid("case %q: use either git, or base and head", tc.ID)
	case tc.Git != nil && (!commitIDRe.MatchString(tc.Git.Base) || !commitIDRe.MatchString(tc.Git.Head)):
		return invalid("case %q: git.base and git.head must be full commit ids of 40 lowercase hex digits", tc.ID)
	case tc.Git != nil && tc.Git.Base == tc.Git.Head:
		return invalid("case %q: git.base and git.head are equal", tc.ID)
	case tc.Git == nil && tc.Base == nil && tc.Head == nil:
		return invalid("case %q: git, or base and head, are required", tc.ID)
	case tc.Git == nil && maps.Equal(tc.Base, tc.Head):
		return invalid("case %q: base and head are equal", tc.ID)
	}
	for _, tree := range []map[string]string{tc.Base, tc.Head} {
		for name, content := range tree {
			// snapshot.Build and gitproof.DiffTrees refuse more names later.
			if name == "." || !fs.ValidPath(name) {
				return invalid("case %q: %q is not a plain relative path", tc.ID, name)
			}
			if strings.Contains(content, "\x00") {
				return invalid("case %q: file %q is not text", tc.ID, name)
			}
			for dir := path.Dir(name); dir != "."; dir = path.Dir(dir) {
				if _, ok := tree[dir]; ok {
					return invalid("case %q: %q is both a file and a directory", tc.ID, dir)
				}
			}
		}
	}
	d := tc.Defect
	if d == nil {
		return nil
	}
	switch {
	case strings.TrimSpace(d.Description) == "":
		return invalid("case %q: defect description is required", tc.ID)
	case d.StartLine < 0 || (d.StartLine == 0 && d.EndLine != 0) || (d.EndLine != 0 && d.EndLine < d.StartLine):
		return invalid("case %q: defect line range is invalid", tc.ID)
	case !fs.ValidPath(d.Path):
		return invalid("case %q: defect path %q is not a plain relative path", tc.ID, d.Path)
	case tc.Git != nil:
		return nil // Prepare checks the place against the built tree.
	}
	_, inBase := tc.Base[d.Path]
	text, inHead := tc.Head[d.Path]
	if err := d.checkPlace(text, inBase, inHead); err != nil {
		return fmt.Errorf("case %q: %w", tc.ID, err)
	}
	return nil
}

// checkPlace checks the path and line range against the head text of the file.
func (d *Defect) checkPlace(text string, inBase, inHead bool) error {
	lines := strings.Count(strings.TrimSuffix(text, "\n"), "\n") + 1
	switch {
	case !inBase && !inHead:
		return invalid("defect path %q is in neither tree", d.Path)
	case d.StartLine > 0 && (!inHead || max(d.StartLine, d.EndLine) > lines):
		return invalid("defect line range is outside the head file")
	}
	return nil
}
