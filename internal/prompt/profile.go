package prompt

import (
	"crypto/sha256"
	_ "embed"
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"unicode/utf8"

	"github.com/mikomiel/review-guard/internal/config"
	"github.com/mikomiel/review-guard/internal/contract"
)

// Profile holds the changeable texts of the review prompt. The security notice,
// fences, output format and consistency rules are deliberately not part of it.
type Profile struct {
	Name   string
	Role   string
	Rubric string
	Phases Phases

	// Addons are extra texts for some changes, in the order of the file. At most
	// MaxAddons of them go into one prompt. See routing.SelectAddons.
	Addons    []Addon
	MaxAddons int
}

// Addon is a text that applies when every condition that it holds matches. A
// condition matches when one of its globs does.
type Addon struct {
	Name         string   `toml:"name"`
	Paths        []string `toml:"paths"`        // globs for changed paths
	Repositories []string `toml:"repositories"` // globs for owner/name
	Text         string   `toml:"text"`
}

// Phases holds the texts that differ between review phases. The role and the
// rubric are shared, so no phase judges by other rules.
type Phases struct {
	PreReview ReviewPhase
	Review    ReviewPhase
	ReReview  ReviewPhase
}

// ReviewPhase holds the texts of one review phase.
type ReviewPhase struct {
	Procedure string `toml:"procedure"`
}

// profileFile is the file form of Profile. A nil phase was left out, which is
// different from a phase with an empty text.
type profileFile struct {
	Name   string `toml:"name"`
	Role   string `toml:"role"`
	Rubric string `toml:"rubric"`
	Phases struct {
		PreReview *ReviewPhase `toml:"pre_review"`
		Review    ReviewPhase  `toml:"review"`
		ReReview  *ReviewPhase `toml:"re_review"`
	} `toml:"phases"`
	Addons    []Addon `toml:"addons"`
	MaxAddons *int    `toml:"max_addons"`
}

//go:embed default.toml
var defaultProfileTOML []byte

// DefaultProfile returns the built-in profile.
var DefaultProfile = sync.OnceValues(func() (Profile, error) {
	return parseProfile(defaultProfileTOML)
})

const (
	maxProfileBytes  = 64 << 10
	defaultMaxAddons = 3
	limitMaxAddons   = 10
)

// The name goes into results and reports.
var profileName = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,63}$`)

// LoadProfile reads a complete profile from path. An empty path selects the
// built-in profile. Nothing is merged with the built-in texts.
func LoadProfile(path string) (Profile, error) {
	if path == "" {
		return DefaultProfile()
	}
	data, err := config.ReadOperatorFile(path, maxProfileBytes)
	if err != nil {
		return Profile{}, contract.WrapRefusal(contract.RefusalConfigInvalid, "read prompt profile", err)
	}
	return parseProfile(data)
}

// Resolve returns p, or the built-in profile when p has no name.
func (p Profile) Resolve() (Profile, error) {
	if p.Name == "" {
		return DefaultProfile()
	}
	return p, nil
}

// Digest identifies the name and texts, independent of the file layout.
func (p Profile) Digest() string {
	h := sha256.New()
	texts := []string{
		p.Name, p.Role, p.Rubric,
		p.Phases.PreReview.Procedure, p.Phases.Review.Procedure, p.Phases.ReReview.Procedure,
	}
	if len(p.Addons) > 0 {
		texts = append(texts, strconv.Itoa(p.MaxAddons))
	}
	for _, a := range p.Addons {
		texts = append(texts, a.Name, a.Text, strconv.Itoa(len(a.Paths)))
		texts = append(texts, a.Paths...)
		texts = append(texts, strconv.Itoa(len(a.Repositories)))
		texts = append(texts, a.Repositories...)
	}
	for _, text := range texts {
		// The length prefix keeps the boundaries between texts unambiguous.
		_, _ = fmt.Fprintf(h, "%d:%s", len(text), text)
	}
	return fmt.Sprintf("sha256:%x", h.Sum(nil))
}

// Info is the trace of p and the used addons for results and reports.
func (p Profile) Info(addons ...Addon) *contract.PromptInfo {
	return &contract.PromptInfo{Profile: p.Name, Digest: p.Digest(), Addons: AddonNames(addons)}
}

// AddonNames returns the names of addons in order, or nil.
func AddonNames(addons []Addon) (names []string) {
	for _, a := range addons {
		names = append(names, a.Name)
	}
	return names
}

func parseProfile(data []byte) (Profile, error) {
	var f profileFile
	if err := config.DecodeStrict(data, &f, "prompt profile"); err != nil {
		return Profile{}, contract.WrapRefusal(contract.RefusalConfigInvalid, "parse prompt profile", err)
	}
	p := Profile{Name: f.Name, Role: f.Role, Rubric: f.Rubric, Phases: Phases{
		PreReview: f.Phases.Review, Review: f.Phases.Review, ReReview: f.Phases.Review,
	}, Addons: f.Addons, MaxAddons: defaultMaxAddons}
	if f.MaxAddons != nil {
		p.MaxAddons = *f.MaxAddons
	}
	if f.Phases.PreReview != nil {
		p.Phases.PreReview = *f.Phases.PreReview
	}
	if f.Phases.ReReview != nil {
		p.Phases.ReReview = *f.Phases.ReReview
	}

	type entry struct {
		key  string
		text *string
	}
	entries := []entry{
		{"name", &p.Name},
		{"role", &p.Role},
		{"rubric", &p.Rubric},
		{"phases.review.procedure", &p.Phases.Review.Procedure},
		{"phases.pre_review.procedure", &p.Phases.PreReview.Procedure},
		{"phases.re_review.procedure", &p.Phases.ReReview.Procedure},
	}
	for i := range p.Addons {
		entries = append(entries, entry{fmt.Sprintf("addons[%d].text", i), &p.Addons[i].Text})
	}
	for _, f := range entries {
		if err := checkProfileText(*f.text); err != nil {
			return Profile{}, contract.NewRefusal(
				contract.RefusalConfigInvalid,
				fmt.Sprintf("prompt profile %s %v", f.key, err),
			)
		}
		// The same file with Windows line endings is the same prompt.
		*f.text = strings.TrimSuffix(strings.ReplaceAll(*f.text, "\r\n", "\n"), "\n")
	}
	if !profileName.MatchString(p.Name) {
		return Profile{}, contract.NewRefusal(contract.RefusalConfigInvalid, "prompt profile name must match "+profileName.String())
	}
	if err := checkAddons(p); err != nil {
		return Profile{}, contract.NewRefusal(contract.RefusalConfigInvalid, "prompt profile "+err.Error())
	}
	return p, nil
}

func checkAddons(p Profile) error {
	if p.MaxAddons < 1 || p.MaxAddons > limitMaxAddons {
		return fmt.Errorf("max_addons must be from 1 to %d", limitMaxAddons)
	}
	seen := map[string]bool{}
	for i, a := range p.Addons {
		switch {
		case !profileName.MatchString(a.Name):
			return fmt.Errorf("addons[%d].name must match %s", i, profileName)
		case seen[a.Name]:
			return fmt.Errorf("addons[%d].name %q is used twice", i, a.Name)
		case len(a.Paths)+len(a.Repositories) == 0:
			return fmt.Errorf("addon %q needs paths or repositories; a text for every review belongs into the procedure", a.Name)
		case slices.ContainsFunc(slices.Concat(a.Paths, a.Repositories), func(glob string) bool {
			return glob == "" || strings.TrimSpace(glob) != glob
		}):
			return fmt.Errorf("addon %q has a glob that is empty or has surrounding whitespace", a.Name)
		}
		seen[a.Name] = true
	}
	return nil
}

func checkProfileText(text string) error {
	upper := strings.ToUpper(text)
	switch {
	case strings.TrimSpace(text) == "":
		return fmt.Errorf("is empty")
	case !utf8.ValidString(text) || strings.ContainsRune(text, 0):
		return fmt.Errorf("is not valid UTF-8 text")
	// A profile must not be able to open or close an untrusted-data fence.
	case strings.Contains(upper, "<<<BEGIN_UNTRUSTED_") || strings.Contains(upper, "<<<END_UNTRUSTED_"):
		return fmt.Errorf("contains a fence marker")
	}
	return nil
}
