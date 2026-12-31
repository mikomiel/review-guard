package prompt

import (
	"bytes"
	_ "embed"
	"fmt"
	"strings"
	"sync"
	"unicode/utf8"

	"github.com/pelletier/go-toml/v2"

	"github.com/mikomiel/review-guard/internal/contract"
)

// Profile holds the changeable texts of the review prompt. The security notice,
// fences, output format and consistency rules are deliberately not part of it.
type Profile struct {
	Name   string `toml:"name"`
	Role   string `toml:"role"`
	Rubric string `toml:"rubric"`
	Phases Phases `toml:"phases"`
}

// Phases holds the texts that differ between review phases.
type Phases struct {
	Review ReviewPhase `toml:"review"`
}

// ReviewPhase holds the texts of the review phase.
type ReviewPhase struct {
	Procedure string `toml:"procedure"`
}

//go:embed default.toml
var defaultProfileTOML []byte

// DefaultProfile returns the built-in profile.
var DefaultProfile = sync.OnceValues(func() (Profile, error) {
	return parseProfile(defaultProfileTOML)
})

func parseProfile(data []byte) (Profile, error) {
	var p Profile
	dec := toml.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&p); err != nil {
		return Profile{}, contract.WrapRefusal(contract.RefusalConfigInvalid, "parse prompt profile", err)
	}

	for _, f := range []struct {
		key  string
		text *string
	}{
		{"name", &p.Name},
		{"role", &p.Role},
		{"rubric", &p.Rubric},
		{"phases.review.procedure", &p.Phases.Review.Procedure},
	} {
		if err := checkProfileText(*f.text); err != nil {
			return Profile{}, contract.NewRefusal(
				contract.RefusalConfigInvalid,
				fmt.Sprintf("prompt profile %s %v", f.key, err),
			)
		}
		*f.text = strings.TrimSuffix(*f.text, "\n")
	}
	return p, nil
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
