package cli

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/mikomiel/review-guard/internal/config"
	"github.com/mikomiel/review-guard/internal/contract"
	"github.com/mikomiel/review-guard/internal/reviewer"
)

const (
	// The diff that the recorded streams in testdata show.
	recordedDiff = "diff --git a/a.txt b/a.txt\n--- a/a.txt\n+++ b/a.txt\n@@ -1,2 +1,2 @@\n-old\n+new\n context\n"
	// How its lines look in the JSON of an event.
	recordedText = `diff --git a/a.txt b/a.txt\n--- a/a.txt\n+++ b/a.txt\n@@ -1,2 +1,2 @@\n-old\n+new\n context\n`
	recordedTail = `\n-old\n+new\n context\n`
)

// snapshotWithDiff gives a snapshot with this candidate.diff and a second file
// with the same text.
func snapshotWithDiff(t *testing.T, diff string) string {
	t.Helper()
	snap := t.TempDir()
	for _, name := range []string{candidateDiffFile, "copy.diff"} {
		if err := os.WriteFile(filepath.Join(snap, name), []byte(diff), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return snap
}

// recordedStream gives the lines of testdata/<kind>.ndjson with the path of snap.
func recordedStream(t *testing.T, kind, snap string) []string {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("testdata", kind+".ndjson"))
	if err != nil {
		t.Fatal(err)
	}
	path := strings.Trim(quoted(filepath.Join(snap, candidateDiffFile)), `"`)
	return strings.Split(strings.TrimSpace(strings.ReplaceAll(string(data), "/snapshot/"+candidateDiffFile, path)), "\n")
}

// edit changes the lines of a recorded stream. It fails when the recorded text
// is not there, so that no case passes without its change.
type edit func(t *testing.T, lines []string) []string

func replace(old, text string) edit {
	return func(t *testing.T, lines []string) []string {
		t.Helper()
		all := strings.Join(lines, "\n")
		if !strings.Contains(all, old) {
			t.Fatalf("the stream has no %s", old)
		}
		return strings.Split(strings.ReplaceAll(all, old, text), "\n")
	}
}

func find(t *testing.T, lines []string, part string) int {
	t.Helper()
	i := slices.IndexFunc(lines, func(line string) bool { return strings.Contains(line, part) })
	if i < 0 {
		t.Fatalf("the stream has no line with %s", part)
	}
	return i
}

// insert adds a line before the first line that contains part.
func insert(line, part string) edit {
	return func(t *testing.T, lines []string) []string {
		t.Helper()
		return slices.Insert(lines, find(t, lines, part), line)
	}
}

// move puts the first line that contains from before the first one that contains to.
func move(from, to string) edit {
	return func(t *testing.T, lines []string) []string {
		t.Helper()
		i := find(t, lines, from)
		line := lines[i]
		lines = slices.Delete(lines, i, i+1)
		return slices.Insert(lines, find(t, lines, to), line)
	}
}

// Each case starts from a stream that proves the read of the whole diff. want
// is the list of the lines without a proof.
func TestDiffProofFromRecordedStreams(t *testing.T) {
	const (
		claudeResult = `"tool_use_result":{"type":"text"`
		claudeAnswer = `"name":"StructuredOutput"`
		claudeFile   = `"numLines":8,"startLine":1`
		claudeSay    = `{"type":"assistant","message":{"id":"msg_2","role":"assistant","content":[{"type":"text","text":"Done."}]},"parent_tool_use_id":null}`
		claudeTaken  = `"content":"Structured output provided successfully"`
		claudeRefuse = `"is_error":true,"content":"Output does not match required schema"`
		claudeCall   = `{"type":"assistant","message":{"id":"msg_3","role":"assistant","content":[{"type":"tool_use","id":"toolu_3_0","name":"StructuredOutput","input":{}}]},"parent_tool_use_id":null}`
		claudeNo     = `{"type":"user","message":{"role":"user","content":[{"type":"tool_result",` + claudeRefuse + `,"tool_use_id":"toolu_3_0"}]},"parent_tool_use_id":null}`
		claudeEmpty  = `{"type":"result","subtype":"success","is_error":false,"result":" "}`
		piResult     = `"type":"tool_execution_end"`
		piArgs       = `"toolName":"read","args":{"path":"candidate.diff"`
		piAnswer     = `{"type":"message_start","message":{"role":"assistant","content":[{"type":"text","text":"{`
		piAnswerEnd  = `{"type":"message_end","message":{"role":"assistant","content":[{"type":"text","text":"{`
		piRest       = piArgs + `,"offset":4`
		piNotice     = `\n\n[4 more lines in file. Use offset=4 to continue.]"`
		piRemark     = `,"message":{"role":"assistant","content":[{"type":"text","text":"More."},{"type":"toolCall","id":"call_9","name":"ls","arguments":{}}]}}`
		vibeEffect   = `"type":"effect"`
		vibeAnswer   = `"text":"{`
		vibeLines    = `"numLines":7,"startLine":1`
	)
	rest := "\n@@ -1,2 +1,2 @@\n-old\n+new\n context\n"
	claudeText := func(id string) string { // an answer as text
		return `{"type":"assistant","message":{"id":"` + id + `","role":"assistant","content":[{"type":"text","text":` + quoted(completeVerdict) + `}]},"parent_tool_use_id":null}`
	}
	// In this diff an accented word is in line 6 and an invalid byte in line 7.
	odd := strings.NewReplacer("+new", "+n\u00e9\u00e9\u00e9", " context", " con\xfftext").Replace(recordedDiff)
	for _, tc := range []struct {
		name  string
		kind  string
		diff  string // recordedDiff when empty
		edits []edit
		want  string
	}{
		{name: "whole diff", kind: "claude"},
		{name: "cut read without an error", kind: "claude", want: "5-7",
			edits: []edit{replace(recordedTail+`","numLines":8`, `","truncatedByTokenCap":true,"numLines":4`)}},
		{name: "start line 0 is line 1", kind: "claude", edits: []edit{replace(claudeFile, `"numLines":8,"startLine":0`)}},
		{name: "text from another start line", kind: "claude", want: "1-7", edits: []edit{replace(claudeFile, `"numLines":8,"startLine":2`)}},
		{name: "no start line", kind: "claude", want: "1-7", edits: []edit{replace(claudeFile, `"numLines":8`)}},
		{name: "start line is no number", kind: "claude", want: "1-7", edits: []edit{replace(claudeFile, `"numLines":8,"startLine":[1]`)}},
		{name: "huge start line", kind: "claude", want: "1-7", edits: []edit{replace(claudeFile, `"numLines":8,"startLine":1e300`)}},
		{name: "past the end", kind: "claude", diff: "\n", want: "1",
			edits: []edit{replace(`"content":"`+recordedText+`","numLines":8`, `"content":"","numLines":0`)}},
		{name: "changed text", kind: "claude", want: "6-7", edits: []edit{replace(`\n+new\n context\n","numLines"`, `\n+nev\n context\n","numLines"`)}},
		{name: "cut line", kind: "claude", want: "7", edits: []edit{replace(`\n context\n","numLines"`, `\n con","numLines"`)}},
		{name: "other file with the same text", kind: "claude", want: "1-7", edits: []edit{replace(`candidate.diff","content"`, `copy.diff","content"`)}},
		{name: "missing file", kind: "claude", want: "1-7", edits: []edit{replace(`candidate.diff","content"`, `gone.diff","content"`)}},
		{name: "relative path", kind: "claude", edits: []edit{replace(`"filePath":"`, `"filePath":"candidate.diff","was":"`)}},
		{name: "other tool", kind: "claude", want: "1-7", edits: []edit{replace(`"name":"Read"`, `"name":"mcp__x__Read"`)}},
		{name: "result of an unknown call", kind: "claude", want: "1-7", edits: []edit{replace(`"tool_use_id":"toolu_0_0"`, `"tool_use_id":"toolu_9"`)}},
		{name: "calls without an id", kind: "claude", want: "1-7", edits: []edit{replace(`"toolu_0_0"`, `""`)}},
		{name: "failed read", kind: "claude", want: "1-7", edits: []edit{replace(`"type":"tool_result","content":"1`, `"type":"tool_result","is_error":true,"content":"1`)}},
		{name: "unchanged file", kind: "claude", want: "1-7", edits: []edit{replace(claudeResult, `"tool_use_result":{"type":"file_unchanged"`)}},
		{name: "new result format", kind: "claude", want: "1-7", edits: []edit{replace(claudeResult, `"tool_use_result":["x"],"was":{"type":"text"`)}},
		{name: "two results in one event", kind: "claude", want: "1-7", edits: []edit{replace(`\n8\t"}]`, `\n8\t"},{}]`)}},
		{name: "read of a subagent", kind: "claude", want: "1-7", edits: []edit{
			insert(`{"type":"assistant","message":{"id":"msg_s","role":"assistant","content":[{"type":"tool_use","id":"toolu_0_0","name":"Read","input":{}}]},"parent_tool_use_id":"toolu_a"}`, `"name":"Read"`),
			replace(`"name":"Read","input":{"file_path"`, `"name":"Agent","input":{"prompt"`),
		}},
		{name: "result for a subagent", kind: "claude", want: "1-7", edits: []edit{func(t *testing.T, lines []string) []string {
			i := find(t, lines, claudeResult)
			lines[i] = strings.Replace(lines[i], `"parent_tool_use_id":null`, `"parent_tool_use_id":"toolu_a"`, 1)
			return lines
		}}},
		{name: "answer in the message of the read", kind: "claude", want: "1-7", edits: []edit{replace(`"id":"msg_1"`, `"id":"msg_0"`)}},
		{name: "answer before the result", kind: "claude", want: "1-7", edits: []edit{move(claudeAnswer, claudeResult)}},
		{name: "text after such an answer", kind: "claude", want: "1-7", edits: []edit{move(claudeAnswer, claudeResult), insert(claudeSay, `"type":"result"`)}},
		{name: "answer without a message id", kind: "claude", want: "1-7", edits: []edit{replace(`"id":"msg_1",`, ``)}},
		{name: "answer as text", kind: "claude", edits: []edit{replace(claudeTaken, claudeRefuse), insert(claudeText("msg_2"), `"type":"result"`)}},
		{name: "answer as text in the message of the read", kind: "claude", want: "1-7", edits: []edit{replace(claudeTaken, claudeRefuse), insert(claudeText("msg_0"), `"type":"result"`)}},
		{name: "refused answer after the read of an older answer", kind: "claude", want: "1-7", edits: []edit{
			move(claudeAnswer, `"name":"Read"`), move(claudeTaken, `"name":"Read"`),
			insert(claudeCall, `"type":"result"`), insert(claudeNo, `"type":"result"`), replace("\n"+`{"duration_api_ms"`, "\n"+claudeEmpty+"\n"+`{"duration_api_ms"`),
		}},
		{name: "remark after the read of an older answer", kind: "claude", want: "1-7", edits: []edit{
			insert(claudeText("msg_a"), `"name":"Read"`), replace(claudeTaken, claudeRefuse), insert(claudeSay, `"type":"result"`),
		}},
		{name: "refused answer and compaction before the answer", kind: "claude", want: "1-7", edits: []edit{
			replace(claudeTaken, claudeRefuse), insert(`{"type":"system","subtype":"compact_boundary"}`, `"type":"result"`), insert(claudeText("msg_2"), `"type":"result"`),
		}},
		{name: "result of an unknown answer", kind: "claude", want: "1-7", edits: []edit{replace(`"result":"{\"verdict\":\"APPROVE\"`, `"result":"{\"verdict\":\"OTHER\"`)}},
		{name: "unknown result after the answer", kind: "claude", want: "1-7", edits: []edit{func(_ *testing.T, lines []string) []string {
			return append(lines, strings.Replace(claudeEmpty, `" "`, `"Done."`, 1))
		}}},
		{name: "empty result after the answer", kind: "claude", edits: []edit{func(_ *testing.T, lines []string) []string { return append(lines, claudeEmpty) }}},
		{name: "compaction before the answer", kind: "claude", want: "1-7", edits: []edit{insert(`{"type":"system","subtype":"compact_boundary"}`, claudeAnswer)}},
		{name: "other system event", kind: "claude", edits: []edit{insert(`{"type":"system","subtype":"status"}`, claudeAnswer)}},
		{name: "CRLF", kind: "claude", diff: strings.ReplaceAll(recordedDiff, "\n", "\r\n")},
		{name: "cut line before CR CR LF", kind: "claude", want: "6-7", diff: strings.Replace(recordedDiff, "+new", "+new\r\r", 1)},
		{name: "CR CR LF", kind: "claude", diff: strings.Replace(recordedDiff, "+new", "+new\r\r", 1), edits: []edit{replace(`\n+new\n context\n","numLines"`, `\n+new\r\n context\n","numLines"`)}},
		{name: "no newline at the end", kind: "claude", diff: strings.TrimSuffix(recordedDiff, "\n")},
		{name: "line that is not in the text", kind: "claude", diff: recordedDiff + "+more\n", want: "8"},
		{name: "invalid UTF-8", kind: "claude", diff: strings.Replace(recordedDiff, "+new", "+n\xe2\x82w", 1), edits: []edit{replace(`\n+new\n context\n","numLines"`, `\n+n`+"\uFFFD"+`w\n context\n","numLines"`)}},
		{name: "invalid characters side by side", kind: "claude", diff: strings.Replace(recordedDiff, "+new", "+n\xe2\x82\xe2\x82\xff", 1), edits: []edit{replace(`\n+new\n context\n","numLines"`, `\n+n`+"\uFFFD\uFFFD\uFFFD"+`\n context\n","numLines"`)}},
		{name: "cut line with an invalid byte elsewhere", kind: "claude", want: "6-7", diff: odd, edits: []edit{replace(`\n+new\n context\n","numLines"`, `\n+n`+"\u00e9\u00e9"+`","numLines"`)}},
		{name: "cut line of invalid bytes", kind: "claude", want: "6-7", diff: strings.Replace(recordedDiff, "+new", "+n\xe9\xe9\xe9", 1), edits: []edit{replace(`\n+new\n context\n","numLines"`, `\n+n`+"\uFFFD\uFFFD"+`","numLines"`)}},
		{name: "replaced character in valid UTF-8", kind: "claude", want: "6-7", diff: strings.Replace(recordedDiff, "+new", "+n\u00e9w", 1),
			edits: []edit{replace(`\n+new\n context\n","numLines"`, `\n+n`+"\uFFFD"+`w\n context\n","numLines"`)}},

		{name: "whole diff", kind: "pi"},
		{name: "CRLF", kind: "pi", diff: strings.Replace(recordedDiff, "+new", "+new\r", 1), edits: []edit{replace(`\n+new\n context\n"`, `\n+new\r\n context\n"`)}},
		{name: "cut line before CRLF", kind: "pi", want: "6-7", diff: strings.Replace(recordedDiff, "+new", "+new\r", 1)},
		{name: "cut read", kind: "pi", want: "4-7", edits: []edit{replace(`\n@@ -1,2 +1,2 @@`+recordedTail+`"`, piNotice)}},
		{name: "cut read before a blank line", kind: "pi", diff: strings.Replace(recordedDiff, rest, "\n"+rest, 1), want: "4-8", edits: []edit{replace(`\n@@ -1,2 +1,2 @@`+recordedTail+`"`, piNotice)}},
		{name: "cut read after a blank line", kind: "pi", diff: strings.Replace(recordedDiff, rest, "\n"+rest, 1), want: "5-8", edits: []edit{replace(`\n@@ -1,2 +1,2 @@`+recordedTail+`"`, `\n`+piNotice)}},
		{name: "limit", kind: "pi", edits: []edit{replace(piArgs, piArgs+`,"limit":"8"`)}},
		{name: "limit 0 on a blank line", kind: "pi", diff: strings.Replace(recordedDiff, rest, "\n\n"+rest, 1), want: "1-9", edits: []edit{replace(piArgs, piRest+`,"limit":0`), replace(`"text":"`+recordedText+`"`, `"text":"`+piNotice)}},
		{name: "offset", kind: "pi", want: "1-3", edits: []edit{replace(piArgs, piRest), replace(`"text":"diff --git a/a.txt b/a.txt\n--- a/a.txt\n+++ b/a.txt\n`, `"text":"`)}},
		{name: "offset as a string", kind: "pi", want: "1-3", edits: []edit{replace(piArgs, piArgs+`,"offset":"4"`), replace(`"text":"diff --git a/a.txt b/a.txt\n--- a/a.txt\n+++ b/a.txt\n`, `"text":"`)}},
		{name: "offset 0", kind: "pi", edits: []edit{replace(piArgs, piArgs+`,"offset":0`)}},
		{name: "offset null", kind: "pi", edits: []edit{replace(piArgs, piArgs+`,"offset":null`)}},
		{name: "offset is no number", kind: "pi", want: "1-7", edits: []edit{replace(piArgs, piArgs+`,"offset":"x"`)}},
		{name: "offset is not whole", kind: "pi", want: "1-7", edits: []edit{replace(piArgs, piArgs+`,"offset":1.5`)}},
		{name: "failed read", kind: "pi", want: "1-7", edits: []edit{replace(`"isError":false`, `"isError":true`)}},
		{name: "no error field", kind: "pi", want: "1-7", edits: []edit{replace(`"isError":false,`, ``)}},
		{name: "other tool", kind: "pi", want: "1-7", edits: []edit{replace(`"toolName":"read","args"`, `"toolName":"grep","args"`)}},
		{name: "other file with the same text", kind: "pi", want: "1-7", edits: []edit{replace(piArgs, `"toolName":"read","args":{"path":"copy.diff"`)}},
		{name: "calls without an id", kind: "pi", want: "1-7", edits: []edit{replace(`"toolCallId":"call_0_0"`, `"toolCallId":""`)}},
		{name: "result of an unknown call", kind: "pi", want: "1-7", edits: []edit{replace(`"type":"tool_execution_end","toolCallId":"call_0_0"`, `"type":"tool_execution_end","toolCallId":"call_9"`)}},
		{name: "two blocks", kind: "pi", want: "1-7", edits: []edit{replace(`"result":{"content":[`, `"result":{"content":[{"type":"image"},`)}},
		{name: "new result format", kind: "pi", want: "1-7", edits: []edit{replace(`"result":{"content"`, `"result":{"parts"`)}},
		{name: "answer started before the result", kind: "pi", want: "1-7", edits: []edit{move(piAnswer, piResult)}},
		{name: "answer without a start", kind: "pi", want: "1-7", edits: []edit{func(t *testing.T, lines []string) []string {
			i := find(t, lines, piAnswer)
			return slices.Delete(lines, i, i+1)
		}}},
		{name: "compaction starts", kind: "pi", want: "1-7", edits: []edit{insert(`{"type":"compaction_start","reason":"threshold"}`, piAnswer)}},
		{name: "compaction ends", kind: "pi", want: "1-7", edits: []edit{insert(`{"type":"compaction_end","reason":"threshold"}`, piAnswer)}},
		{name: "compaction after the answer", kind: "pi", edits: []edit{insert(`{"type":"compaction_start","reason":"threshold"}`, `"type":"agent_end"`)}},
		{name: "remark after the read of an older answer", kind: "pi", want: "1-7", edits: []edit{
			move(piAnswer, piResult), move(piAnswerEnd, piResult), insert(`{"type":"message_start"`+piRemark, `"type":"agent_settled"`), insert(`{"type":"message_end"`+piRemark, `"type":"agent_settled"`),
		}},
		{name: "late result after the answer", kind: "pi", want: "1-7", edits: []edit{move(piAnswer, piResult), move(piAnswerEnd, piResult)}},

		{name: "whole diff", kind: "vibe"},
		{name: "cut read", kind: "vibe", want: "5-7", edits: []edit{replace(recordedTail+`",`, `\n",`)}},
		{name: "cut read before a blank line", kind: "vibe", diff: strings.Replace(recordedDiff, rest, "\n"+rest, 1), want: "4-8", edits: []edit{replace(`@@ -1,2 +1,2 @@`+recordedTail+`"`, `"`)}},
		{name: "line count is not used", kind: "vibe", want: "5-7", edits: []edit{replace(recordedTail+`","numLines":7`, `\n","numLines":700`)}},
		{name: "later start line", kind: "vibe", want: "1-3", edits: []edit{replace(`"content":"diff --git a/a.txt b/a.txt\n--- a/a.txt\n+++ b/a.txt\n`, `"content":"`), replace(vibeLines, `"numLines":4,"startLine":4`)}},
		{name: "read of a script", kind: "vibe", want: "1-7", edits: []edit{replace(`"toolCallId":"call00abcd"`, `"toolCallId":"typescript:3:call00abcd:0:tool:0"`)}},
		{name: "no call id", kind: "vibe", want: "1-7", edits: []edit{replace(`,"toolCallId":"call00abcd"`, ``)}},
		{name: "new call id format", kind: "vibe", want: "1-7", edits: []edit{replace(`"toolCallId":"call00abcd"`, `"toolCallId":{"id":"call00abcd"}`)}},
		{name: "failed read", kind: "vibe", want: "1-7", edits: []edit{replace(`"state":{"status":"completed"`, `"state":{"status":"failed"`)}},
		{name: "other tool", kind: "vibe", want: "1-7", edits: []edit{replace(`"kind":"file_read"`, `"kind":"tool"`)}},
		{name: "other file with the same text", kind: "vibe", want: "1-7", edits: []edit{replace(`candidate.diff","content"`, `copy.diff","content"`)}},
		{name: "new result format", kind: "vibe", want: "1-7", edits: []edit{replace(`"output":{"filePath"`, `"output":["x"],"was":{"filePath"`)}},
		{name: "answer before the result", kind: "vibe", want: "1-7", edits: []edit{move(vibeAnswer, vibeEffect)}},
		{name: "discarded answer", kind: "vibe", want: "1-7", edits: []edit{func(_ *testing.T, lines []string) []string {
			last := len(lines) - 1
			lines[last] = strings.Replace(lines[last], `"committed"`, `"discarded"`, 1)
			return lines
		}}},
		{name: "compaction", kind: "vibe", want: "1-7", edits: []edit{insert(`{"type":"checkpoint","kind":"compaction","id":"checkpoint-compaction-1"}`, vibeAnswer)}},
		{name: "lone CR ends a line", kind: "vibe", diff: strings.Replace(recordedDiff, "+new\n", "+n\rw\r\n", 1), edits: []edit{replace(`\n+new\n`, `\n+n\rw\r\n`)}},
		{name: "start line after a lone CR", kind: "vibe", want: "1-6", diff: strings.Replace(recordedDiff, "+new", "+n\rw", 1),
			edits: []edit{replace(`"content":"`+recordedText+`","numLines":7,"startLine":1`, `"content":"w\n context\n","numLines":2,"startLine":7`)}},
		{name: "invalid UTF-8 read as cp1252", kind: "vibe", diff: strings.Replace(recordedDiff, "+new", "+n\xe9\xe2\x80\xa8w", 1), edits: []edit{replace(`\n+new\n`, `\n+n`+"\u00e9\u00e2\u20ac\u00a8"+`w\n`)}},
		{name: "other accented text read as cp1252", kind: "vibe", want: "6-7", diff: strings.Replace(recordedDiff, "+new", "+n\xe9w", 1), edits: []edit{replace(`\n+new\n`, `\n+n`+"\u20ac"+`w\n`)}},
		{name: "byte without a character in cp1252", kind: "vibe", diff: strings.Replace(recordedDiff, "+new", "+n\x81\x81\x80", 1), edits: []edit{replace(`\n+new\n`, `\n+n`+"\u0081\uFFFD\u20ac"+`\n`)}},
		{name: "other character for such a byte", kind: "vibe", want: "6-7", diff: strings.Replace(recordedDiff, "+new", "+n\x81w", 1), edits: []edit{replace(`\n+new\n`, `\n+n`+"\u00e9"+`w\n`)}},
		{name: "unknown character read as cp1252", kind: "vibe", want: "6-7", diff: strings.Replace(recordedDiff, "+new", "+n\xe9\xe9\xc3\xa9", 1), edits: []edit{replace(`\n+new\n`, `\n+n`+"\u00e9\uFFFD\u00c3\u00a9"+`\n`)}},
		{name: "other text read as cp1252", kind: "vibe", want: "6-7", diff: strings.Replace(recordedDiff, "+new", "+n\xe9w", 1), edits: []edit{replace(`\n+new\n`, `\n+n`+"\u00e9"+`v\n`)}},
		{name: "invalid UTF-8", kind: "vibe", diff: strings.Replace(recordedDiff, "+new", "+\u00e9\xe2\x82w", 1), edits: []edit{replace(`\n+new\n`, `\n+`+"\u00e9\uFFFD\uFFFD"+`w\n`)}},
		{name: "cut line with an invalid byte elsewhere", kind: "vibe", want: "6-7", diff: odd, edits: []edit{replace(`\n+new\n context\n"`, `\n+n`+"\u00e9\u00e9"+`"`)}},
		// C3 83 is one character in UTF-8, and its first byte is the same character in cp1252.
		{name: "cut line that looks whole in UTF-8", kind: "vibe", want: "6-7", diff: strings.Replace(recordedDiff, "+new\n context", "+n\xc3\x83\n \xe9\xe9\xe9", 1), edits: []edit{replace(`\n+new\n context\n"`, `\n+n`+"\u00c3"+`"`)}},
		{name: "the same line in a valid file", kind: "vibe", diff: strings.Replace(recordedDiff, "+new", "+n\u00c3", 1), edits: []edit{replace(`\n+new\n`, `\n+n`+"\u00c3"+`\n`)}},
		// The cut text has as many characters as the whole line in UTF-8.
		{name: "cut line read as cp1252", kind: "vibe", want: "6-7", diff: odd, edits: []edit{replace(`\n+new\n context\n"`, `\n+n`+"\u00c3\u00a9\u00c3"+`"`)}},
	} {
		t.Run(tc.kind+"/"+tc.name, func(t *testing.T) {
			if tc.diff == "" {
				tc.diff = recordedDiff
			}
			snap := snapshotWithDiff(t, tc.diff)
			lines := recordedStream(t, tc.kind, snap)
			for _, change := range tc.edits {
				lines = change(t, lines)
			}
			p, err := newDiffProof(tc.kind, snap)
			if err != nil {
				t.Fatal(err)
			}
			read := p.reduceStream
			if tc.kind == "vibe" {
				read = vibeRun{snapshot: snap, proof: p}.readStream
			}
			if _, err := read(context.Background(), strings.NewReader(strings.Join(lines, "\n")), maxStdoutBytes, nil, nil); err != nil {
				t.Fatal(err)
			}
			if p.unread != tc.want {
				t.Fatalf("unread lines = %q, want %q", p.unread, tc.want)
			}
		})
	}
}

func TestDiffProofNeedsARegularDiffAndAKnownKind(t *testing.T) {
	snap := snapshotWithDiff(t, recordedDiff)
	for _, kind := range []string{"codex", "command", "a-new-kind"} {
		if p, err := newDiffProof(kind, snap); p != nil || err != nil {
			t.Errorf("%s: proof = %v, err = %v", kind, p, err)
		}
	}
	if p, err := newDiffProof("pi", t.TempDir()); p != nil || err == nil {
		t.Errorf("missing diff: proof = %v, err = %v", p, err)
	}
	linked := t.TempDir()
	if err := os.Symlink(filepath.Join(snap, candidateDiffFile), filepath.Join(linked, candidateDiffFile)); err == nil {
		if p, err := newDiffProof("pi", linked); p != nil || err == nil {
			t.Errorf("symlink: proof = %v, err = %v", p, err)
		}
	}
	if p, err := newDiffProof("pi", snapshotWithDiff(t, "")); err != nil || p.unread != "" {
		t.Errorf("empty diff: proof = %+v, err = %v", p, err)
	}
}

func TestApproveNeedsProofOfTheRead(t *testing.T) {
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	const (
		approve   = `\"verdict\":\"APPROVE\"`
		changes   = `\"verdict\":\"REQUEST_CHANGES\"`
		blocker   = `\"findings\":[{\"severity\":\"BLOCKER\",\"summary\":\"s\"}]`
		toResult  = `"result":"{` + approve
		noFinding = `\"findings\":[]`
		rejection = `{"type":"assistant","message":{"id":"msg_r","role":"assistant","content":[{"type":"text","text":"{` + changes + `,` + blocker + `}"}]},"parent_tool_use_id":null}`
	)
	paid := map[string]contract.Usage{ // also for a refused run
		"claude": {InputTokens: 200, OutputTokens: 40, ToolCalls: 1},
		"codex":  {InputTokens: 130, OutputTokens: 40, CacheReadTokens: 60, CacheWriteTokens: 10, ToolCalls: 1},
		"pi":     {InputTokens: 130, OutputTokens: 40, CacheReadTokens: 60, CacheWriteTokens: 10, ToolCalls: 1},
		"vibe":   {InputTokens: 40, OutputTokens: 9, CacheReadTokens: 60, ToolCalls: 1},
	}
	unread := replace(`"startLine":1`, `"startLine":2`)
	plain := func(s string) string { return strings.ReplaceAll(s, `\"`, `"`) } // as in the StructuredOutput call
	reject := []edit{
		replace(toResult, `"result":"{`+changes), replace(noFinding, blocker),
		replace(plain(approve), plain(changes)), replace(plain(noFinding), plain(blocker)),
	}
	for _, tc := range []struct {
		name     string
		kind     string
		edits    []edit
		detail   string // of the refusal; empty when the verdict counts
		want     contract.VerdictDecision
		diffRead bool
		rejected bool
		noDiff   bool // the snapshot has no candidate.diff
	}{
		{name: "claude read", kind: "claude", want: contract.VerdictApprove, diffRead: true},
		{name: "claude unread", kind: "claude", edits: []edit{unread}, detail: "not read: 1-7"},
		{name: "claude unread after a rejection", kind: "claude", edits: []edit{unread, insert(rejection, `"id":"msg_0"`)}, detail: "not read: 1-7", rejected: true},
		{name: "claude rejection, read", kind: "claude", edits: reject, want: contract.VerdictRequestChanges, diffRead: true, rejected: true},
		{name: "claude rejection, unread", kind: "claude", edits: append([]edit{unread}, reject...), want: contract.VerdictRequestChanges, rejected: true},
		{name: "pi read", kind: "pi", want: contract.VerdictApprove, diffRead: true},
		{name: "pi unread", kind: "pi", edits: []edit{replace(`"isError":false`, `"isError":true`)}, detail: "not read: 1-7"},
		{name: "pi without a diff", kind: "pi", noDiff: true, detail: "check that the snapshot has"},
		{name: "vibe read", kind: "vibe", want: contract.VerdictApprove, diffRead: true},
		{name: "vibe unread", kind: "vibe", edits: []edit{unread}, detail: "not read: 1-7"},
		{name: "codex", kind: "codex", detail: `kind "codex" cannot prove`},
		{name: "command", kind: "command", detail: `kind "command" cannot prove`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			snap := snapshotWithDiff(t, recordedDiff)
			lines := []string{completeVerdict}
			if tc.kind != "command" {
				lines = recordedStream(t, tc.kind, snap)
			}
			for _, change := range tc.edits {
				lines = change(t, lines)
			}
			if tc.noDiff {
				if err := os.Remove(filepath.Join(snap, candidateDiffFile)); err != nil {
					t.Fatal(err)
				}
			}
			args := helperArgs("replay", strings.Join(lines, "\n"), "ok")
			if tc.kind == "vibe" {
				args = helperArgs("vibe", strings.Join(lines, "\n"), vibeOK, "0")
			}
			a, err := New(config.ReviewerConfig{Kind: tc.kind, Binary: exe, Args: args}, Options{TempBaseDir: t.TempDir()})
			if err != nil {
				t.Fatal(err)
			}
			res, err := a.Review(context.Background(), reviewer.Request{SnapshotDir: snap, UserPrompt: "review"})
			if tc.detail != "" {
				if ref := assertRefusal(t, err, contract.RefusalVerdictIncomplete); !strings.Contains(ref.Detail, tc.detail) {
					t.Fatalf("detail = %q, want %q in it", ref.Detail, tc.detail)
				}
			} else if err != nil {
				t.Fatal(err)
			}
			if res.Verdict.Verdict != tc.want || res.DiffRead != tc.diffRead || !res.Answered || res.Rejected != tc.rejected || res.NoModelCall {
				t.Fatalf("result = %+v", res)
			}
			res.Usage.LatencyMS = 0
			if res.Usage != paid[tc.kind] {
				t.Fatalf("usage = %+v, want %+v", res.Usage, paid[tc.kind])
			}
		})
	}
}
