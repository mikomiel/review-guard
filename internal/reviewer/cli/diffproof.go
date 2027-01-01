package cli

import (
	"encoding/json/v2"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/mikomiel/review-guard/internal/contract"
	"github.com/mikomiel/review-guard/internal/reviewer"
)

const candidateDiffFile = "candidate.diff"

// diffProof checks that the read tool of a CLI returned every line of
// candidate.diff before the model started the message with its answer. It
// compares the returned text with the file, so a stream that it does not
// understand gives no proof. A nil diffProof never gives a proof.
type diffProof struct {
	kind  string
	dir   string
	info  os.FileInfo
	lines []string
	valid bool // the file is valid UTF-8

	reads   []contract.FileRead    // lines that read calls returned
	pending map[string]pendingCall // calls without a result, by call id
	started map[string]string      // claude: unread lines at the start of a message, by its id
	answers map[string]string      // claude: the same for an answer, by its text
	atStart string                 // pi: unread lines at the start of the message
	unread  string                 // unread lines at the start of the message with the answer
}

type pendingCall struct {
	path   string // pi
	start  int    // pi
	answer string // claude: of a StructuredOutput call
	unread string // claude: at the start of the message with that call
}

// newDiffProof returns nil for a kind that cannot prove a read. codex prints
// the full output of a command also when the model got a cut text, and the
// program of a command reviewer is unknown.
func newDiffProof(kind, snapshot string) (*diffProof, error) {
	if !reviewer.CanApprove(kind) {
		return nil, nil
	}
	path := filepath.Join(snapshot, candidateDiffFile)
	info, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("%s is not a regular file", candidateDiffFile)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	p := &diffProof{
		kind: kind, dir: snapshot, info: info, valid: utf8.Valid(data),
		pending: make(map[string]pendingCall), answers: make(map[string]string),
	}
	p.lines = p.split(string(data))
	if last := len(p.lines) - 1; p.lines[last] == "" {
		p.lines = p.lines[:last]
	}
	p.unread = p.unreadNow() // all lines: nothing was read yet
	p.atStart = p.unread
	p.started = map[string]string{"": p.unread} // a message without an id has no proof
	return p, nil
}

func (p *diffProof) unreadNow() string { return reviewer.UnreadLines(p.reads, len(p.lines)) }

// split gives the lines of a text as the program counts them.
func (p *diffProof) split(text string) []string {
	if p.kind == "vibe" {
		text = strings.NewReplacer("\r\n", "\n", "\r", "\n").Replace(text)
	}
	return strings.Split(text, "\n")
}

// shows tells if got is the whole line as the program decodes its bytes.
func (p *diffProof) shows(got, line string) bool {
	var text strings.Builder
	for rest := line; rest != ""; {
		r, n := utf8.DecodeRuneInString(rest)
		// Invalid bytes: vibe gives one U+FFFD for each, claude and pi one for a cut character.
		for p.kind != "vibe" && n < len(rest) && !utf8.FullRuneInString(rest[:n+1]) {
			n++
		}
		text.WriteRune(r)
		rest = rest[n:]
	}
	want := text.String()
	switch {
	case p.kind == "claude":
		return got == want || got+"\r" == want // claude removes one CR before the line end
	case p.kind == "vibe" && !p.valid:
		// vibe reads a file that is mostly not UTF-8 as cp1252. Then a cut line can
		// look like a whole line in UTF-8, so it must not fit both.
		n := shownCP1252(got, line)
		return n == len(line) || n < 0 && got == want
	}
	return got == want
}

// cp1252High has the characters of the bytes 0x80 to 0x9F. Five of these bytes
// have no character, and a decoder gives the control character or U+FFFD.
var cp1252High = []rune("€\u0081‚ƒ„…†‡ˆ‰Š‹Œ\u008dŽ\u008f\u0090‘’“”•–—˜™š›œ\u009džŸ")

// shownCP1252 gives the number of bytes that got shows from the start of the
// line in cp1252, or -1 if the texts differ.
func shownCP1252(got, line string) int {
	runes := []rune(got)
	if len(runes) > len(line) {
		return -1
	}
	for i, r := range runes {
		want := rune(line[i])
		if want >= 0x80 && want <= 0x9f {
			want = cp1252High[want-0x80]
		}
		if r != want && (r != utf8.RuneError || want < 0x80 || want > 0x9f) {
			return -1
		}
	}
	return len(runes)
}

// credit notes the lines from start on that text really holds.
func (p *diffProof) credit(path string, start int, text string) {
	if !filepath.IsAbs(path) {
		path = filepath.Join(p.dir, path)
	}
	if info, err := os.Stat(path); err != nil || !os.SameFile(info, p.info) {
		return
	}
	start = max(1, start) // 0 is the first line too
	got := p.split(text)
	if p.kind == "vibe" && got[len(got)-1] == "" { // the end of the last line, not a new line
		got = got[:len(got)-1]
	}
	n := 0
	for n < len(got) && start+n <= len(p.lines) && p.shows(got[n], p.lines[start+n-1]) {
		n++
	}
	// The last blank line before the notice of a cut read is not a line of the file.
	if n > 0 && n < len(got) && got[n-1] == "" && !slices.Contains(got[n:], "") {
		n--
	}
	if n > 0 {
		p.reads = append(p.reads, contract.FileRead{StartLine: start, EndLine: start + n - 1})
	}
}

// observe reads one event of claude or pi.
func (p *diffProof) observe(ev map[string]any) {
	switch {
	case p == nil:
	case p.kind == "claude":
		p.observeClaude(ev)
	case p.kind == "pi":
		p.observePi(ev)
	}
}

func (p *diffProof) observeClaude(ev map[string]any) {
	if ev["parent_tool_use_id"] != nil { // a subagent: the reviewer itself did not see the text
		return
	}
	msg := firstMap(ev, "message")
	blocks, _ := msg["content"].([]any)
	switch ev["type"] {
	case "system":
		if strings.HasSuffix(firstString(ev, "subtype"), "compact_boundary") {
			p.reads = nil
		}
	case "assistant":
		// One message comes as one event for each content block, and the result
		// of its first tool call can come between them.
		id := firstString(msg, "id")
		unread, seen := p.started[id]
		if !seen {
			unread = p.unreadNow()
			p.started[id] = unread
		}
		if text := extractContentText(msg["content"]); text != "" {
			p.answers[answerKey(text)] = unread
		}
		for _, elem := range blocks {
			block, _ := elem.(map[string]any)
			if block["type"] != "tool_use" {
				continue
			}
			switch block["name"] {
			case "StructuredOutput":
				p.pending[firstString(block, "id")] = pendingCall{answer: answerKey(block["input"]), unread: unread}
			case "Read":
				p.pending[firstString(block, "id")] = pendingCall{}
			}
		}
	case "user":
		if len(blocks) != 1 {
			return
		}
		block, _ := blocks[0].(map[string]any)
		id := firstString(block, "tool_use_id")
		call, known := p.pending[id]
		delete(p.pending, id)
		if !known || id == "" || eventHasError(block) {
			return
		}
		if call.answer != "" { // claude accepted it
			p.answers[call.answer] = call.unread
			return
		}
		res := firstMap(ev, "tool_use_result")
		file := firstMap(res, "file")
		// A read past the end is no error, but it has no lines.
		if res["type"] != "text" || readInt64(file, "numLines").val < 1 {
			return
		}
		if start, ok := wholeNumber(file["startLine"]); ok && file["startLine"] != nil {
			p.credit(firstString(file, "filePath"), start, firstString(file, "content"))
		}
	case "result":
		// A run can have more than one result, and all of them can come at its
		// end. So the text tells which answer a result holds.
		if text := firstString(ev, "result"); strings.TrimSpace(text) != "" {
			p.unread = p.started[""]
			if unread, known := p.answers[answerKey(text)]; known {
				p.unread = unread
			}
		}
	}
}

// answerKey gives the same text for an answer in a call and in a result.
func answerKey(answer any) string {
	if text, ok := answer.(string); ok {
		answer = nil
		if json.Unmarshal([]byte(text), &answer) != nil {
			return text
		}
	}
	key, _ := json.Marshal(answer, json.Deterministic(true))
	return string(key)
}

func (p *diffProof) observePi(ev map[string]any) {
	id := firstString(ev, "toolCallId")
	msg := firstMap(ev, "message")
	assistant := msg["role"] == "assistant"
	switch ev["type"] {
	case "compaction_start", "compaction_end":
		p.reads = nil
	case "message_start":
		if assistant {
			p.atStart = p.unreadNow()
		}
	case "message_end":
		if assistant && hasAnswerText(msg["content"], "") {
			p.unread = p.atStart
		}
	case "tool_execution_start":
		args := firstMap(ev, "args")
		start, startOK := wholeNumber(args["offset"])
		limit, limitOK := wholeNumber(args["limit"])
		// pi shows a read of no lines in the same way as a read of one blank line.
		if ev["toolName"] == "read" && startOK && limitOK && limit > 0 {
			p.pending[id] = pendingCall{path: firstString(args, "path"), start: start}
		}
	case "tool_execution_end":
		call := p.pending[id]
		delete(p.pending, id)
		content, _ := firstMap(ev, "result")["content"].([]any)
		if isErr, ok := ev["isError"].(bool); ok && !isErr && id != "" && len(content) == 1 {
			p.credit(call.path, call.start, extractContentText(content))
		}
	}
}

// wholeNumber reads a line number or a limit. pi also accepts a decimal string
// or no number at all.
func wholeNumber(v any) (int, bool) {
	switch v := v.(type) {
	case nil:
		return 1, true
	case string:
		n, err := strconv.Atoi(v)
		return n, err == nil
	case float64:
		return int(v), v == math.Trunc(v) && math.Abs(v) <= math.MaxInt32
	}
	return 0, false
}

func (p *diffProof) observeVibe(ev vibeEvent) {
	if p == nil {
		return
	}
	id, _ := ev.ToolCallID.(string)
	switch {
	case ev.Type == "checkpoint":
		p.reads = nil
	case ev.Type == "message" && ev.Role == "assistant":
		// The entry comes before the tool calls of the same message.
		if ev.Outcome.Type != "discarded" && strings.TrimSpace(extractContentText(ev.Content)) != "" {
			p.unread = p.unreadNow()
		}
	// The model does not see the result of a read that its script made.
	case ev.Type == "effect" && ev.Detail.Kind == "file_read" && ev.State.Status == "completed" &&
		id != "" && !strings.HasPrefix(id, "typescript:"):
		if res, ok := parseVibeRead(ev.State.Output); ok {
			p.credit(res.Path, res.Start, res.Content)
		}
	}
}
