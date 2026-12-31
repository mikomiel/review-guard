package cli

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"strings"

	"github.com/mikomiel/review-guard/internal/contract"
)

const maxNDJSONLineBytes int64 = 4 << 20

type streamResult struct {
	finalText       string
	model           string
	usage           contract.Usage
	filesRead       []contract.FileRead
	sawUsageField   bool
	sawPositiveUse  bool
	sawProgressEvnt bool
}

func readRawVerdictStream(ctx context.Context, r io.Reader, limit int64, onProgress, _ func()) (streamResult, error) {
	if err := ctx.Err(); err != nil {
		return streamResult{}, contract.WrapRefusal(contract.RefusalCancelled, "CLI reviewer cancelled", err)
	}
	data, err := io.ReadAll(io.LimitReader(r, limit+1))
	if err != nil {
		return streamResult{}, contract.WrapRefusal(contract.RefusalReviewerError, "read CLI reviewer stdout", err)
	}
	if int64(len(data)) > limit {
		return streamResult{}, contract.NewRefusal(contract.RefusalReviewerOutputOverflow, fmt.Sprintf("CLI reviewer output exceeded %d bytes", limit))
	}
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 {
		return streamResult{}, contract.NewRefusal(contract.RefusalReviewerNotStarted, "CLI reviewer produced empty output")
	}
	if onProgress != nil {
		onProgress()
	}
	return streamResult{finalText: string(trimmed), sawProgressEvnt: true}, nil
}

// reduceNDJSONStream processes NDJSON events line-by-line in constant memory,
// bounding both single-line length and total stdout bytes, extracting tool
// files_read entries, accumulating usage, signaling OnProgress only on real
// tool/message events, and capturing the latest final verdict text.
func reduceNDJSONStream(ctx context.Context, r io.Reader, limit int64, requireUsage bool, onProgress, onTurnStart func()) (streamResult, error) {
	br := bufio.NewReaderSize(r, 32<<10)
	var out streamResult
	var totalBytes int64
	seenFiles := make(map[contract.FileRead]struct{})
	seenCalls := make(map[string]struct{})

	for {
		if err := ctx.Err(); err != nil {
			return streamResult{}, contract.WrapRefusal(contract.RefusalCancelled, "CLI reviewer cancelled", err)
		}
		line, eof, lineOverflow, err := readBoundedLine(br, maxNDJSONLineBytes)
		if err != nil {
			return streamResult{}, contract.WrapRefusal(contract.RefusalReviewerError, "read CLI reviewer stream", err)
		}
		if lineOverflow {
			return streamResult{}, contract.NewRefusal(contract.RefusalReviewerOutputOverflow, fmt.Sprintf("CLI reviewer NDJSON line exceeded %d bytes", maxNDJSONLineBytes))
		}
		totalBytes += int64(len(line))
		if totalBytes > limit {
			return streamResult{}, contract.NewRefusal(contract.RefusalReviewerOutputOverflow, fmt.Sprintf("CLI reviewer stream exceeded %d bytes", limit))
		}

		trimmed := bytes.TrimSpace(line)
		if len(trimmed) > 0 {
			if err := applyNDJSONLine(trimmed, &out, seenFiles, seenCalls, onProgress, onTurnStart); err != nil {
				return streamResult{}, err
			}
		}
		if eof {
			break
		}
	}

	totalTokens := out.usage.InputTokens + out.usage.OutputTokens + out.usage.CacheReadTokens + out.usage.CacheWriteTokens
	if totalBytes == 0 {
		return streamResult{}, contract.NewRefusal(contract.RefusalReviewerNotStarted, "CLI reviewer produced no output")
	}
	if out.sawUsageField && totalTokens == 0 {
		return streamResult{}, contract.NewRefusal(contract.RefusalReviewerNotStarted, "CLI reviewer reported zero token usage")
	}
	if requireUsage && !out.sawPositiveUse {
		return streamResult{}, contract.NewRefusal(contract.RefusalReviewerNotStarted, "CLI reviewer did not report positive token usage")
	}
	if strings.TrimSpace(out.finalText) == "" {
		return streamResult{}, contract.NewRefusal(contract.RefusalReviewerNotStarted, "CLI reviewer exited without producing a verdict message")
	}
	return out, nil
}

func readBoundedLine(br *bufio.Reader, maxLen int64) (line []byte, eof bool, overflow bool, err error) {
	var buf []byte
	for {
		chunk, sliceErr := br.ReadSlice('\n')
		if int64(len(buf))+int64(len(chunk)) > maxLen {
			return nil, false, true, nil
		}
		buf = append(buf, chunk...)
		if sliceErr == nil {
			return buf, false, false, nil
		}
		if errors.Is(sliceErr, bufio.ErrBufferFull) {
			continue
		}
		if errors.Is(sliceErr, io.EOF) {
			return buf, true, false, nil
		}
		return nil, false, false, sliceErr
	}
}

func applyNDJSONLine(line []byte, out *streamResult, seenFiles map[contract.FileRead]struct{}, seenCalls map[string]struct{}, onProgress, onTurnStart func()) error {
	var ev map[string]any
	if err := json.Unmarshal(line, &ev); err != nil {
		return contract.NewRefusal(contract.RefusalReviewerMalformed, "CLI reviewer emitted invalid NDJSON event")
	}
	if _, hasVerdict := ev["verdict"]; hasVerdict && ev["type"] == nil {
		out.finalText = string(line)
		out.sawProgressEvnt = true
		if onProgress != nil {
			onProgress()
		}
		return nil
	}

	evType, _ := ev["type"].(string)
	lowerType := strings.ToLower(evType)

	// Opening boilerplate events do not count as forward progress.
	switch lowerType {
	case "turn.started":
		if onTurnStart != nil {
			onTurnStart()
		}
		return nil
	case "system", "init", "session", "session_start", "thread.started":
		extractModel(ev, out)
		return nil
	}

	extractModel(ev, out)
	extractUsage(ev, out)
	extractFilesRead(lowerType, ev, out, seenFiles, seenCalls)

	if isProgressEvent(lowerType, ev) {
		out.sawProgressEvnt = true
		if onProgress != nil {
			onProgress()
		}
	}

	if text := extractFinalText(lowerType, ev); strings.TrimSpace(text) != "" {
		out.finalText = text
	}
	return nil
}

func isProgressEvent(lowerType string, ev map[string]any) bool {
	switch lowerType {
	case "assistant", "message", "message_end", "message_update",
		"tool_execution_start", "tool_execution_end", "tool_call", "tool_result", "tool_use",
		"item.started", "item.completed", "turn.completed",
		"content_block_start", "content_block_delta", "result", "final", "done":
		return true
	case "user":
		return ev["message"] != nil || ev["tool_use_result"] != nil
	}
	for _, key := range []string{"tool", "tool_name", "tool_calls", "tool_use", "result", "delta"} {
		if ev[key] != nil {
			return true
		}
	}
	return false
}

func extractModel(ev map[string]any, out *streamResult) {
	if m, ok := ev["model"].(string); ok && m != "" {
		out.model = m
	}
	if msg, ok := ev["message"].(map[string]any); ok {
		if m, ok := msg["model"].(string); ok && m != "" {
			out.model = m
		}
	}
}

func extractUsage(ev map[string]any, out *streamResult) {
	if u, ok := ev["usage"].(map[string]any); ok {
		addUsageMap(u, out)
	}
	if msg, ok := ev["message"].(map[string]any); ok {
		if u, ok := msg["usage"].(map[string]any); ok {
			addUsageMap(u, out)
		}
	}
	if stats, ok := ev["stats"].(map[string]any); ok {
		addUsageMap(stats, out)
	}
}

func addUsageMap(u map[string]any, out *streamResult) {
	in := readInt64(u, "input_tokens", "prompt_tokens")
	outTok := readInt64(u, "output_tokens", "completion_tokens")
	cacheRead := readInt64(u, "cache_read_input_tokens", "cache_read_tokens", "cached_input_tokens")
	cacheWrite := readInt64(u, "cache_creation_input_tokens", "cache_write_tokens")

	if in.present || outTok.present || cacheRead.present || cacheWrite.present {
		out.sawUsageField = true
	}
	out.usage.InputTokens += in.val
	out.usage.OutputTokens += outTok.val
	out.usage.CacheReadTokens += cacheRead.val
	out.usage.CacheWriteTokens += cacheWrite.val
	if in.val+outTok.val+cacheRead.val+cacheWrite.val > 0 {
		out.sawPositiveUse = true
	}
}

type intField struct {
	val     int64
	present bool
}

func readInt64(m map[string]any, keys ...string) intField {
	for _, k := range keys {
		raw, ok := m[k]
		if !ok {
			continue
		}
		if f, ok := raw.(float64); ok {
			return intField{val: int64(f), present: true}
		}
	}
	return intField{}
}

func extractFilesRead(lowerType string, ev map[string]any, out *streamResult, seen map[contract.FileRead]struct{}, seenCalls map[string]struct{}) {
	// Top-level tool event (pi, vibe, generic).
	if name := firstString(ev, "toolName", "tool_name", "tool"); isInspectionTool(name) {
		id := firstString(ev, "toolCallId", "tool_call_id", "call_id", "id")
		isInit := lowerType == "tool_execution_start" || lowerType == "tool_call" || lowerType == "tool_use"
		recordToolCall(id, isInit, out, seenCalls)
		if args := firstMap(ev, "args", "input", "arguments"); args != nil {
			recordFileRead(args, out, seen)
		}
	}
	// Nested item (codex).
	if item, ok := ev["item"].(map[string]any); ok {
		if name := firstString(item, "tool", "tool_name", "name"); isInspectionTool(name) {
			id := firstString(item, "id", "call_id", "tool_call_id", "toolCallId")
			recordToolCall(id, lowerType == "item.started", out, seenCalls)
			if args := firstMap(item, "arguments", "args", "input"); args != nil {
				recordFileRead(args, out, seen)
			}
		}
	}
	// Nested tool_use blocks inside message.content (claude, pi).
	if msg, ok := ev["message"].(map[string]any); ok {
		if content, ok := msg["content"].([]any); ok {
			for _, elem := range content {
				block, ok := elem.(map[string]any)
				if !ok {
					continue
				}
				bType, _ := block["type"].(string)
				if bType != "tool_use" && bType != "toolCall" && bType != "tool_call" {
					continue
				}
				name := firstString(block, "name", "toolName", "tool_name")
				if !isInspectionTool(name) {
					continue
				}
				id := firstString(block, "id", "toolCallId", "tool_call_id", "call_id")
				recordToolCall(id, true, out, seenCalls)
				if args := firstMap(block, "input", "args", "arguments"); args != nil {
					recordFileRead(args, out, seen)
				}
			}
		}
	}
}

func recordToolCall(id string, isInit bool, out *streamResult, seenCalls map[string]struct{}) {
	if id != "" {
		if _, dup := seenCalls[id]; dup {
			return
		}
		seenCalls[id] = struct{}{}
		out.usage.ToolCalls++
		return
	}
	if isInit {
		out.usage.ToolCalls++
	}
}

func isInspectionTool(name string) bool {
	switch strings.ToLower(name) {
	case "read", "read_file", "view", "grep", "grep_search", "find", "ls", "list_dir", "glob", "search_files":
		return true
	default:
		return false
	}
}

func recordFileRead(args map[string]any, out *streamResult, seen map[contract.FileRead]struct{}) {
	p := firstString(args, "path", "file_path", "filePath", "filepath", "dir", "directory")
	if strings.TrimSpace(p) == "" {
		return
	}
	start := int(readInt64(args, "start_line", "offset").val)
	end := int(readInt64(args, "end_line").val)
	if end == 0 && start > 0 {
		if lim := int(readInt64(args, "limit").val); lim > 0 {
			end = start + lim - 1
		}
	}
	if start < 0 {
		start = 0
	}
	if end < 0 || (end > 0 && start > end) {
		end = 0
	}
	entry := contract.FileRead{Path: p, StartLine: start, EndLine: end}
	if _, dup := seen[entry]; dup {
		return
	}
	seen[entry] = struct{}{}
	out.filesRead = append(out.filesRead, entry)
}

// extractFinalText accepts verdict text strictly from explicit terminal
// assistant/result events, never from tool calls, tool outputs, or non-terminal
// events that happen to carry a "result" or "final_output" field.
func extractFinalText(lowerType string, ev map[string]any) string {
	switch lowerType {
	case "result":
		if isErr, _ := ev["is_error"].(bool); isErr {
			return ""
		}
		if s, ok := ev["result"].(string); ok && strings.TrimSpace(s) != "" {
			return s
		}
	case "message_end":
		if msg, ok := ev["message"].(map[string]any); ok {
			if role, _ := msg["role"].(string); strings.EqualFold(role, "assistant") {
				if s := extractContentText(msg["content"]); strings.TrimSpace(s) != "" {
					return s
				}
			}
		}
	case "turn.completed":
		if s, ok := ev["final_output"].(string); ok && strings.TrimSpace(s) != "" {
			return s
		}
		if msg, ok := ev["message"].(map[string]any); ok {
			if role, _ := msg["role"].(string); strings.EqualFold(role, "assistant") {
				if s := extractContentText(msg["content"]); strings.TrimSpace(s) != "" {
					return s
				}
			}
		}
	case "item.completed":
		if item, ok := ev["item"].(map[string]any); ok {
			itype, _ := item["type"].(string)
			switch strings.ToLower(itype) {
			case "agent_message", "assistant_message":
				if s, ok := item["text"].(string); ok && strings.TrimSpace(s) != "" {
					return s
				}
				if s := extractContentText(item["content"]); strings.TrimSpace(s) != "" {
					return s
				}
			case "message":
				if role, _ := item["role"].(string); strings.EqualFold(role, "assistant") {
					if s := extractContentText(item["content"]); strings.TrimSpace(s) != "" {
						return s
					}
					if s, ok := item["text"].(string); ok && strings.TrimSpace(s) != "" {
						return s
					}
				}
			}
		}
	}
	return ""
}

func extractContentText(raw any) string {
	switch v := raw.(type) {
	case string:
		return v
	case []any:
		var last string
		for _, elem := range v {
			block, ok := elem.(map[string]any)
			if !ok {
				continue
			}
			bType, _ := block["type"].(string)
			if bType == "" || bType == "text" || bType == "output_text" {
				if s, ok := block["text"].(string); ok && strings.TrimSpace(s) != "" {
					last = s
				}
			}
		}
		return last
	default:
		return ""
	}
}

func firstString(m map[string]any, keys ...string) string {
	for _, k := range keys {
		if s, ok := m[k].(string); ok && s != "" {
			return s
		}
	}
	return ""
}

func firstMap(m map[string]any, keys ...string) map[string]any {
	for _, k := range keys {
		if sub, ok := m[k].(map[string]any); ok {
			return sub
		}
	}
	return nil
}
