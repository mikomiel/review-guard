// Package skills embeds repository-shipped agent skill guides.
package skills

import _ "embed"

// ReviewGuardSkill holds the Markdown text of skills/review-guard/SKILL.md.
//
//go:embed review-guard/SKILL.md
var ReviewGuardSkill string
