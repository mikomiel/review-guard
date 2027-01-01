package cli

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"

	"github.com/mikomiel/review-guard/internal/contract"
	"github.com/mikomiel/review-guard/internal/verdict"
)

const maxNDJSONLineBytes int64 = 4 << 20

type streamResult struct {
	finalText         string
	lastAssistantText string
	lastStopReason    string
	model             string
	usage             contract.Usage
	msgUsage          contract.Usage
	termUsage         contract.Usage
	filesRead         []contract.FileRead
	sawUsageField     bool
	sawMsgUsage       bool
	sawTermUsage      bool
	sawProgressEvnt   bool
	sawTerminal       bool
	notStarted        bool // set with an error when no process was started
	// answered is true while the last assistant text has no tool call after it.
	// Text before a tool call is a remark: a run that ends well ignores it too.
	answered bool
	// rejected stays true after a complete rejection, even when the model then
	// called a tool: a verdict is never a remark.
	rejected bool
	// notedCalls holds the ids of the tool calls that noteToolCall already saw.
	notedCalls map[string]struct{}
	// sawSchemaAnswer stays true after a call of StructuredOutput, the tool that
	// claude uses to give the answer for --json-schema.
	sawSchemaAnswer bool
	lastUsageID     string // message whose usage was added last
}

func readRawVerdictStream(ctx context.Context, r io.Reader, limit int64, onProgress, _ func()) (streamResult, error) {
	if err := ctx.Err(); err != nil {
		return streamResult{}, contract.WrapRefusal(contract.RefusalCancelled, "CLI reviewer cancelled", err)
	}
	data, err := io.ReadAll(io.LimitReader(r, limit+1))
	if err != nil {
		return streamResult{answered: len(bytes.TrimSpace(data)) > 0}, contract.WrapRefusal(contract.RefusalReviewerError, "read CLI reviewer stdout", err)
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
	return streamResult{finalText: string(trimmed), sawProgressEvnt: true, answered: true}, nil
}

// reduceStream processes NDJSON events line-by-line in constant memory,
// bounding both single-line length and total stdout bytes, extracting tool
// files_read entries, accumulating usage, signaling OnProgress only on real
// tool/message events, and capturing the latest final verdict text. A p that is
// not nil also collects the proof of the read.
func (p *diffProof) reduceStream(ctx context.Context, r io.Reader, limit int64, onProgress, onTurnStart func()) (out streamResult, err error) {
	seenFiles := make(map[contract.FileRead]struct{})
	seenCalls := make(map[string]struct{})
	pendingReads := make(map[string]contract.FileRead)

	defer out.settleUsage() // a refused run was paid for too

	totalBytes, err := eachNDJSONLine(ctx, r, limit, func(line []byte) error {
		return applyNDJSONLine(line, &out, p, seenFiles, seenCalls, pendingReads, onProgress, onTurnStart)
	})
	if err != nil {
		return out, err
	}

	out.settleUsage()
	totalTokens := out.usage.InputTokens + out.usage.OutputTokens + out.usage.CacheReadTokens + out.usage.CacheWriteTokens
	if totalBytes == 0 {
		return out, contract.NewRefusal(contract.RefusalReviewerNotStarted, "CLI reviewer produced no output")
	}
	if out.sawUsageField && totalTokens == 0 {
		return out, contract.NewRefusal(contract.RefusalReviewerNotStarted, "CLI reviewer reported zero token usage")
	}
	if !out.sawTerminal {
		if !out.sawProgressEvnt && strings.TrimSpace(out.lastAssistantText) == "" {
			return out, contract.NewRefusal(contract.RefusalReviewerNotStarted, "CLI reviewer exited without reaching a terminal event")
		}
		return out, contract.NewRefusal(contract.RefusalReviewerMalformed, "CLI reviewer exited without a terminal completion event")
	}
	if strings.TrimSpace(out.finalText) == "" {
		return out, contract.NewRefusal(contract.RefusalReviewerNotStarted, "CLI reviewer exited without producing a verdict message")
	}
	return out, nil
}

// eachNDJSONLine calls fn for each line that is not blank and returns the number
// of bytes read. It bounds the length of a line and of the whole stream.
func eachNDJSONLine(ctx context.Context, r io.Reader, limit int64, fn func(line []byte) error) (total int64, err error) {
	br := bufio.NewReaderSize(r, 32<<10)
	for {
		if err := ctx.Err(); err != nil {
			return total, contract.WrapRefusal(contract.RefusalCancelled, "CLI reviewer cancelled", err)
		}
		line, eof, lineOverflow, err := readBoundedLine(br, maxNDJSONLineBytes)
		if err != nil {
			return total, contract.WrapRefusal(contract.RefusalReviewerError, "read CLI reviewer stream", err)
		}
		if lineOverflow {
			return total, contract.NewRefusal(contract.RefusalReviewerOutputOverflow, fmt.Sprintf("CLI reviewer NDJSON line exceeded %d bytes", maxNDJSONLineBytes))
		}
		total += int64(len(line))
		if total > limit {
			return total, contract.NewRefusal(contract.RefusalReviewerOutputOverflow, fmt.Sprintf("CLI reviewer stream exceeded %d bytes", limit))
		}
		if trimmed := bytes.TrimSpace(line); len(trimmed) > 0 {
			if err := fn(trimmed); err != nil {
				return total, err
			}
		}
		if eof {
			return total, nil
		}
	}
}

func (out *streamResult) noteAssistantText(s string) {
	out.lastAssistantText, out.answered = s, true
	out.noteRejection(s)
}

func (out *streamResult) noteRejection(content any) {
	out.rejected = out.rejected || verdict.IsRejection(extractContentText(content))
	blocks, _ := content.([]any)
	for _, block := range blocks {
		out.rejected = out.rejected || verdict.IsRejection(extractContentText([]any{block}))
	}
}

// noteToolCall turns the text before a new tool call into a remark. The same
// call can come again when it starts to run: text after the call then stays.
// This is the only place that clears answered. A tool result never does.
func (out *streamResult) noteToolCall(id string) {
	if id != "" {
		if _, dup := out.notedCalls[id]; dup {
			return
		}
		if out.notedCalls == nil {
			out.notedCalls = make(map[string]struct{})
		}
		out.notedCalls[id] = struct{}{}
	}
	out.answered = false
}

// takeAnswer makes the last text the final answer, unless it is only a remark.
func (out *streamResult) takeAnswer() {
	if out.answered {
		out.finalText = out.lastAssistantText
	}
}

// settleUsage prefers the totals of a terminal event over the sum of messages.
func (out *streamResult) settleUsage() {
	toolCalls := out.usage.ToolCalls
	if out.sawTermUsage {
		out.usage = out.termUsage
		out.sawUsageField = true
	} else {
		out.usage = out.msgUsage
		out.sawUsageField = out.sawMsgUsage
	}
	out.usage.ToolCalls = toolCalls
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

func applyNDJSONLine(line []byte, out *streamResult, proof *diffProof, seenFiles map[contract.FileRead]struct{}, seenCalls map[string]struct{}, pendingReads map[string]contract.FileRead, onProgress, onTurnStart func()) error {
	var ev map[string]any
	if err := json.Unmarshal(line, &ev); err != nil {
		return contract.NewRefusal(contract.RefusalReviewerMalformed, "CLI reviewer emitted invalid NDJSON event")
	}
	proof.observe(ev)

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
	extractUsage(lowerType, ev, out)
	handleToolEvents(lowerType, ev, out, seenFiles, seenCalls, pendingReads)

	if isProgressEvent(lowerType, ev) {
		out.sawProgressEvnt = true
		if onProgress != nil {
			onProgress()
		}
	}

	err := applyTerminalState(lowerType, ev, out)
	if out.sawSchemaAnswer || strings.TrimSpace(out.finalText) != "" {
		out.answered = true
	}
	return err
}

func isProgressEvent(lowerType string, ev map[string]any) bool {
	switch lowerType {
	case "assistant", "message", "message_end", "message_update", "agent_end",
		"tool_execution_start", "tool_execution_end", "tool_call", "tool_result", "tool_use",
		"item.started", "item.completed", "turn.completed",
		"content_block_start", "content_block_delta", "result":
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

func isTerminalUsageEvent(lowerType string) bool {
	switch lowerType {
	case "result", "agent_end", "turn.completed":
		return true
	default:
		return false
	}
}

func extractUsage(lowerType string, ev map[string]any, out *streamResult) {
	dst := &out.msgUsage
	saw := &out.sawMsgUsage
	if isTerminalUsageEvent(lowerType) {
		dst = &out.termUsage
		saw = &out.sawTermUsage
	}
	if u, ok := ev["usage"].(map[string]any); ok && !isPiUsage(u) {
		addUsageMap(u, dst, saw)
	}
	if msg, ok := ev["message"].(map[string]any); ok {
		// claude prints one event for each content block and repeats the usage.
		id := firstString(msg, "id")
		u, ok := msg["usage"].(map[string]any)
		// pi repeats it in each event of a message, and only message_end is complete.
		repeated := id != "" && id == out.lastUsageID || isPiUsage(u) && lowerType != "message_end"
		if ok && !repeated {
			out.lastUsageID = id
			addUsageMap(u, dst, saw)
		}
	}
	if stats, ok := ev["stats"].(map[string]any); ok {
		addUsageMap(stats, dst, saw)
	}
}

func isPiUsage(u map[string]any) bool { return readInt64(u, "cacheRead").present }

func addUsageMap(u map[string]any, dst *contract.Usage, saw *bool) {
	in := readInt64(u, "input_tokens", "prompt_tokens", "input")
	outTok := readInt64(u, "output_tokens", "completion_tokens", "output")
	cacheRead := readInt64(u, "cache_read_input_tokens", "cache_read_tokens", "cacheRead")
	cacheWrite := readInt64(u, "cache_creation_input_tokens", "cache_write_tokens", "cacheWrite")
	if cached := readInt64(u, "cached_input_tokens"); cached.present { // codex counts both as input too
		cacheRead, cacheWrite = cached, readInt64(u, "cache_write_input_tokens")
		in.val = max(0, in.val-cacheRead.val-cacheWrite.val)
	}

	if in.present || outTok.present || cacheRead.present || cacheWrite.present {
		*saw = true
	}
	dst.InputTokens += in.val
	dst.OutputTokens += outTok.val
	dst.CacheReadTokens += cacheRead.val
	dst.CacheWriteTokens += cacheWrite.val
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

func handleToolEvents(lowerType string, ev map[string]any, out *streamResult, seenFiles map[contract.FileRead]struct{}, seenCalls map[string]struct{}, pendingReads map[string]contract.FileRead) {
	switch lowerType {
	case "tool_execution_start", "tool_call", "tool_use":
		out.noteToolCall(firstString(ev, "toolCallId", "tool_call_id", "call_id", "id"))
		if name := firstString(ev, "toolName", "tool_name", "tool"); isInspectionTool(name) {
			id := firstString(ev, "toolCallId", "tool_call_id", "call_id", "id")
			recordToolCallInit(id, out, seenCalls)
			if isFileReadTool(name) && id != "" {
				if args := firstMap(ev, "args", "input", "arguments"); args != nil {
					if entry, ok := buildFileRead(args); ok {
						pendingReads[id] = entry
					}
				}
			}
		}

	case "item.started":
		if item, ok := ev["item"].(map[string]any); ok {
			switch strings.ToLower(firstString(item, "type")) {
			case "agent_message", "assistant_message", "message", "reasoning", "error":
			case "command_execution": // codex reads files with shell commands
				recordToolCallInit(firstString(item, "id"), out, seenCalls)
				fallthrough
			default:
				out.noteToolCall(firstString(item, "id", "call_id", "tool_call_id", "toolCallId"))
			}
			if name := firstString(item, "tool", "tool_name", "name"); isInspectionTool(name) {
				id := firstString(item, "id", "call_id", "tool_call_id", "toolCallId")
				recordToolCallInit(id, out, seenCalls)
				if isFileReadTool(name) && id != "" {
					if args := firstMap(item, "arguments", "args", "input"); args != nil {
						if entry, ok := buildFileRead(args); ok {
							pendingReads[id] = entry
						}
					}
				}
			}
		}

	case "tool_execution_end", "tool_result":
		id := firstString(ev, "toolCallId", "tool_call_id", "call_id", "id")
		commitPendingRead(id, ev, out, seenFiles, pendingReads)

	case "item.completed":
		if item, ok := ev["item"].(map[string]any); ok {
			id := firstString(item, "id", "call_id", "tool_call_id", "toolCallId")
			commitPendingRead(id, ev, out, seenFiles, pendingReads)
		}
	}

	// Nested assistant tool_use blocks (claude, pi) are initiation events.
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
				out.noteToolCall(firstString(block, "id", "toolCallId", "tool_call_id", "call_id"))
				name := firstString(block, "name", "toolName", "tool_name")
				if name == "StructuredOutput" {
					out.sawSchemaAnswer = true
					if ev["parent_tool_use_id"] == nil {
						if input := firstMap(block, "input", "args", "arguments"); input != nil {
							if raw, err := json.Marshal(input); err == nil {
								out.rejected = out.rejected || verdict.IsRejection(string(raw))
							}
						}
					}
				}
				if !isInspectionTool(name) {
					continue
				}
				id := firstString(block, "id", "toolCallId", "tool_call_id", "call_id")
				recordToolCallInit(id, out, seenCalls)
				if isFileReadTool(name) && id != "" {
					if args := firstMap(block, "input", "args", "arguments"); args != nil {
						if entry, ok := buildFileRead(args); ok {
							pendingReads[id] = entry
						}
					}
				}
			}
		}
	}

	// Nested tool_result blocks inside user message.content (claude).
	if lowerType == "user" {
		if msg, ok := ev["message"].(map[string]any); ok {
			if content, ok := msg["content"].([]any); ok {
				for _, elem := range content {
					block, ok := elem.(map[string]any)
					if !ok {
						continue
					}
					if bType, _ := block["type"].(string); bType != "tool_result" {
						continue
					}
					id := firstString(block, "tool_use_id", "toolCallId", "tool_call_id", "call_id", "id")
					commitPendingRead(id, block, out, seenFiles, pendingReads)
				}
			}
		}
	}
}

func recordToolCallInit(id string, out *streamResult, seenCalls map[string]struct{}) {
	if id != "" {
		if _, dup := seenCalls[id]; dup {
			return
		}
		seenCalls[id] = struct{}{}
	}
	out.usage.ToolCalls++
}

func commitPendingRead(id string, ev map[string]any, out *streamResult, seenFiles map[contract.FileRead]struct{}, pendingReads map[string]contract.FileRead) {
	if id == "" {
		return
	}
	entry, ok := pendingReads[id]
	if !ok {
		return
	}
	delete(pendingReads, id)
	if eventHasError(ev) {
		return
	}
	if _, dup := seenFiles[entry]; dup {
		return
	}
	seenFiles[entry] = struct{}{}
	out.filesRead = append(out.filesRead, entry)
}

func eventHasError(ev map[string]any) bool {
	if mapHasError(ev) {
		return true
	}
	if item, ok := ev["item"].(map[string]any); ok {
		return mapHasError(item)
	}
	return false
}

func mapHasError(m map[string]any) bool {
	if v, ok := m["is_error"].(bool); ok && v {
		return true
	}
	if v, ok := m["isError"].(bool); ok && v {
		return true
	}
	if raw, exists := m["error"]; exists && raw != nil {
		switch v := raw.(type) {
		case bool:
			if v {
				return true
			}
		case string:
			if strings.TrimSpace(v) != "" {
				return true
			}
		default:
			return true
		}
	}
	if status, ok := m["status"].(string); ok {
		switch strings.ToLower(status) {
		case "error", "failed":
			return true
		}
	}
	return false
}

func isFileReadTool(name string) bool {
	switch strings.ToLower(name) {
	case "read", "read_file", "view":
		return true
	default:
		return false
	}
}

func isInspectionTool(name string) bool {
	if isFileReadTool(name) {
		return true
	}
	switch strings.ToLower(name) {
	case "grep", "grep_search", "find", "ls", "list_dir", "glob", "search_files":
		return true
	default:
		return false
	}
}

func buildFileRead(args map[string]any) (contract.FileRead, bool) {
	p := firstString(args, "path", "file_path", "filePath", "filepath")
	if strings.TrimSpace(p) == "" {
		return contract.FileRead{}, false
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
	return contract.FileRead{Path: p, StartLine: start, EndLine: end}, true
}

// applyTerminalState tracks intermediate assistant text/stop reasons and
// promotes finalText strictly on explicit terminal events.
func applyTerminalState(lowerType string, ev map[string]any, out *streamResult) error {
	switch lowerType {
	case "assistant", "message_update":
		msg, _ := ev["message"].(map[string]any)
		out.noteRejection(msg["content"])
		if hasAnswerText(msg["content"], firstString(msg, "stopReason", "stop_reason")) {
			// Only claude sends "assistant" events. With a usage of zero tokens
			// the text is a notice of the CLI itself. The partial messages of pi
			// can have zero tokens too, but the model wrote them.
			var used contract.Usage
			var saw bool
			if u, ok := msg["usage"].(map[string]any); ok && lowerType == "assistant" {
				addUsageMap(u, &used, &saw)
			}
			if !saw || used != (contract.Usage{}) {
				out.answered = true
			}
		}

	case "result":
		out.noteRejection(ev["result"])
		if isErr, _ := ev["is_error"].(bool); isErr {
			return contract.NewRefusal(contract.RefusalReviewerError, "CLI reviewer reported error result")
		}
		if s, ok := ev["result"].(string); ok && strings.TrimSpace(s) != "" {
			out.finalText = s
		}
		out.sawTerminal = true

	case "message_end":
		if msg, ok := ev["message"].(map[string]any); ok {
			if role, _ := msg["role"].(string); strings.EqualFold(role, "assistant") {
				stopReason := strings.ToLower(firstString(msg, "stopReason", "stop_reason"))
				if stopReason == "" {
					stopReason = strings.ToLower(firstString(ev, "stopReason", "stop_reason"))
				}
				if s := extractContentText(msg["content"]); strings.TrimSpace(s) != "" {
					out.lastAssistantText = s
				}
				out.noteRejection(msg["content"])
				if hasAnswerText(msg["content"], stopReason) {
					out.answered = true
				}
				switch stopReason {
				case "error":
					return contract.NewRefusal(contract.RefusalReviewerError, "CLI reviewer assistant message stopped with error")
				case "length", "max_tokens":
					return contract.NewRefusal(contract.RefusalReviewerTruncated, "CLI reviewer assistant message was truncated")
				}
				if stopReason != "" {
					out.lastStopReason = stopReason
				}
			}
		}

	case "agent_end":
		if willRetry, _ := ev["willRetry"].(bool); willRetry {
			return contract.NewRefusal(contract.RefusalReviewerMalformed, "CLI reviewer ended with pending retry")
		}
		if willRetry, _ := ev["will_retry"].(bool); willRetry {
			return contract.NewRefusal(contract.RefusalReviewerMalformed, "CLI reviewer ended with pending retry")
		}
		if out.lastStopReason != "" && out.lastStopReason != "stop" {
			return contract.NewRefusal(contract.RefusalReviewerMalformed, fmt.Sprintf("CLI reviewer ended with stop reason %q", out.lastStopReason))
		}
		out.takeAnswer()
		out.sawTerminal = true

	case "item.completed":
		if item, ok := ev["item"].(map[string]any); ok {
			itype := strings.ToLower(firstString(item, "type"))
			switch itype {
			case "agent_message", "assistant_message":
				out.noteRejection(item["content"])
				if s, ok := item["text"].(string); ok && strings.TrimSpace(s) != "" {
					out.noteAssistantText(s)
				} else if s := extractContentText(item["content"]); strings.TrimSpace(s) != "" {
					out.noteAssistantText(s)
				}
			case "message":
				if role, _ := item["role"].(string); strings.EqualFold(role, "assistant") {
					out.noteRejection(item["content"])
					if s := extractContentText(item["content"]); strings.TrimSpace(s) != "" {
						out.noteAssistantText(s)
					} else if s, ok := item["text"].(string); ok && strings.TrimSpace(s) != "" {
						out.noteAssistantText(s)
					}
				}
			}
		}

	case "turn.completed":
		if s, ok := ev["final_output"].(string); ok && strings.TrimSpace(s) != "" {
			out.finalText = s
		} else if msg, ok := ev["message"].(map[string]any); ok {
			if role, _ := msg["role"].(string); strings.EqualFold(role, "assistant") {
				if s := extractContentText(msg["content"]); strings.TrimSpace(s) != "" {
					out.finalText = s
				}
			}
		}
		if strings.TrimSpace(out.finalText) == "" {
			out.takeAnswer()
		}
		out.sawTerminal = true
	}
	return nil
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

// hasAnswerText reports whether a message has text with no tool call after it.
// In a message that was cut, any text counts.
func hasAnswerText(content any, stopReason string) bool {
	blocks, ok := content.([]any)
	if !ok {
		return strings.TrimSpace(extractContentText(content)) != ""
	}
	switch strings.ToLower(stopReason) {
	case "length", "max_tokens", "error":
		return strings.TrimSpace(extractContentText(content)) != ""
	}
	for _, elem := range slices.Backward(blocks) {
		block, _ := elem.(map[string]any)
		switch bType, _ := block["type"].(string); bType {
		case "tool_use", "toolCall", "tool_call":
			return false
		}
		if extractContentText([]any{elem}) != "" {
			return true
		}
	}
	return false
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
