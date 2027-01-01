// Package skills embeds repository-shipped agent skill guides.
package skills

import _ "embed"

// VetheadSkill holds the Markdown text of skills/vethead/SKILL.md.
//
//go:embed vethead/SKILL.md
var VetheadSkill string
