// agent_v3_decoder.go 把 create_agent_task 的 SSE 字节流解码成与 T1 SOLO 相同形状的
// *SOLOEvent（移植自 traework2api-panel/internal/upstream/agent_v3_decoder.go）：
//
//	thought                    → output{reasoning_content, response=thought}
//	output / message           → output{reasoning_content, response}
//	tool_call                  → 缓冲到流尾合并（run_mcp 拆包）→ output{tool_calls}
//	token_usage                → token_usage{合并后的 usage}
//	turn_completion / done     → 流尾统一产出 done{finish_reason}
//	error / 首帧 JSON 错误信封   → error{code, message}
//
// 流在 turn_completion 前结束且无正文 → errAgentV3Empty；有正文 → errAgentV3Truncated。
package traework

import (
	"bufio"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
)

// errAgentV3Truncated 上游流在 turn_completion 之前结束，但已经流出过正文
// （调用方补 finish_reason=length 的截断终态）。
var errAgentV3Truncated = errors.New("agent-v3 stream ended before turn_completion")

// errAgentV3Empty 上游流在 turn_completion 之前结束且没有任何正文（空流）。
var errAgentV3Empty = errors.New("agent-v3 stream ended empty")

// AgentV3Decoder 把 create_agent_task 的 SSE 字节流解码成 SOLOEvent。
type AgentV3Decoder struct {
	br      *bufio.Reader
	closer  io.Closer
	allowed map[string]bool

	// SSE 事件装配
	evName   string
	evData   strings.Builder
	sawEvent bool

	pending     []*SOLOEvent
	terminalErr error
	done        bool
	eof         bool

	firstEvent        bool
	hasText           bool
	hasReasoning      bool
	toolOrder         []string
	toolSlots         map[string]*av3ToolSlot
	usage             map[string]any
	usageTotalGiven   bool
	hasExplicitCredit bool // 上游帧本身给过 "credit" 键：后续帧不再用别名覆盖
	finishReason      string
	sawTurnCompletion bool
	taskCompletion    *bool
	// taskID 上游 task_created 事件里的 task_id（断流时调用方拿它打 interrupt 释放上游任务）。
	taskID      string
	emittedDone bool
}

type av3ToolSlot struct {
	id        string
	name      string
	fragments []any
}

// NewAgentV3Decoder 包装 agent-v3 SSE 流。r 若实现 io.Closer，Close 时一并关闭。
func NewAgentV3Decoder(r io.Reader, allowedNames []string) *AgentV3Decoder {
	d := &AgentV3Decoder{
		br:         bufio.NewReaderSize(r, 64*1024),
		firstEvent: true,
		toolSlots:  map[string]*av3ToolSlot{},
	}
	if c, ok := r.(io.Closer); ok {
		d.closer = c
	}
	if len(allowedNames) > 0 {
		d.allowed = make(map[string]bool, len(allowedNames))
		for _, n := range allowedNames {
			d.allowed[n] = true
		}
	}
	return d
}

// TaskID 上游 task_created 事件给的 task_id（空 = 还没收到 / 上游没发）。
func (d *AgentV3Decoder) TaskID() string { return d.taskID }

// TaskFinished 流里是否出现过终止事件，或 finalize 已经补出了 done 帧。
func (d *AgentV3Decoder) TaskFinished() bool { return d.sawTurnCompletion || d.emittedDone }

func (d *AgentV3Decoder) Close() error {
	if d.closer != nil {
		return d.closer.Close()
	}
	return nil
}

// nextRawEvent 读下一条 SSE 事件（event 名 + 已解析 data）。io.EOF 表示流结束。
func (d *AgentV3Decoder) nextRawEvent() (string, any, error) {
	if d.eof {
		return "", nil, io.EOF
	}
	for {
		line, err := sseLine(d.br)
		if err != nil && err != io.EOF {
			return "", nil, err
		}
		line = strings.TrimRight(line, "\r\n")
		if line == "" {
			if d.evName != "" || d.evData.Len() > 0 {
				name, data := d.flushEvent()
				return name, data, nil
			}
			if err == io.EOF {
				d.eof = true
				return "", nil, io.EOF
			}
			continue
		}
		switch {
		case strings.HasPrefix(line, ":"):
			// 注释行（含 keepalive）：忽略
		case strings.HasPrefix(line, "event:"):
			d.sawEvent = true
			d.evName = strings.TrimSpace(line[len("event:"):])
		case strings.HasPrefix(line, "data:"):
			val := strings.TrimLeft(line[len("data:"):], " ")
			if d.evData.Len() > 0 {
				d.evData.WriteByte('\n')
			}
			d.evData.WriteString(val)
		default:
			// 容忍 HTTP 200 的错误页直接回裸 JSON 行
			if !d.sawEvent && d.evData.Len() == 0 && strings.HasPrefix(strings.TrimSpace(line), "{") {
				d.evData.WriteString(strings.TrimSpace(line))
			}
		}
		if err == io.EOF {
			d.eof = true
			if d.evName != "" || d.evData.Len() > 0 {
				name, data := d.flushEvent()
				return name, data, nil
			}
			return "", nil, io.EOF
		}
	}
}

func (d *AgentV3Decoder) flushEvent() (string, any) {
	name := d.evName
	raw := d.evData.String()
	d.evName = ""
	d.evData.Reset()
	if strings.TrimSpace(raw) == "" {
		return name, map[string]any{}
	}
	var v any
	if err := json.Unmarshal([]byte(raw), &v); err != nil {
		return name, raw // 非 JSON：保留原文（string）
	}
	return name, v
}

// Next 产出下一条归一化事件；流结束返回 io.EOF。
func (d *AgentV3Decoder) Next() (*SOLOEvent, error) {
	for {
		if len(d.pending) > 0 {
			ev := d.pending[0]
			d.pending[0] = nil
			d.pending = d.pending[1:]
			if len(d.pending) == 0 {
				d.pending = d.pending[:0]
			}
			return ev, nil
		}
		if d.terminalErr != nil {
			err := d.terminalErr
			d.terminalErr = nil
			d.done = true
			return nil, err
		}
		if d.done {
			return nil, io.EOF
		}
		name, data, err := d.nextRawEvent()
		if err == io.EOF {
			d.done = true
			d.finalize()
			continue
		}
		if err != nil {
			d.done = true
			return nil, err
		}
		d.handleEvent(name, data)
	}
}

func (d *AgentV3Decoder) emitError(code any, msg string) {
	d.pending = append(d.pending, &SOLOEvent{
		Event:        "error",
		ErrorCode:    av3ToInt64(code),
		ErrorMessage: msg,
	})
	// 与参考实现一致：error 事件处直接收尾，后续事件不再处理。
	d.done = true
}

func (d *AgentV3Decoder) handleEvent(event string, data any) {
	if d.firstEvent {
		d.firstEvent = false
		if event == "" {
			if s, ok := data.(string); ok && strings.HasPrefix(strings.TrimSpace(s), "{") {
				var m map[string]any
				if json.Unmarshal([]byte(strings.TrimSpace(s)), &m) == nil {
					data = m
				}
			}
			if m, ok := data.(map[string]any); ok && (m["code"] != nil || m["error"] != nil) {
				code := m["code"]
				msg := agentV3FirstNonEmpty(agentV3Str(m["message"]), agentV3Str(m["msg"]))
				if em, ok := m["error"].(map[string]any); ok {
					if code == nil {
						code = em["code"]
					}
					if msg == "" {
						msg = agentV3Str(em["message"])
					}
				}
				if msg == "" {
					msg = agentV3Str(m["error"])
				}
				if msg == "" {
					if cs := agentV3Str(code); cs != "" {
						msg = cs // 非数字字符串业务码保留进 msg
					}
				}
				d.emitError(code, msg)
				return
			}
		}
	}
	m, ok := data.(map[string]any)
	if !ok {
		if event == "error" {
			d.emitError(nil, agentV3ToString(data))
		}
		return
	}
	switch event {
	case "task_created":
		// 只记 id：释放残留任务要靠它（interrupt 的 task_id 就是这里来的）。
		if tid := strings.TrimSpace(agentV3Str(m["task_id"])); tid != "" {
			d.taskID = tid
		}
	case "error":
		code := m["code"]
		msg := agentV3FirstNonEmpty(agentV3Str(m["message"]), agentV3Str(m["msg"]))
		if em, ok := m["error"].(map[string]any); ok {
			if c, has := m["code"]; !has || c == nil {
				code = em["code"]
			}
			if msg == "" {
				msg = agentV3Str(em["message"])
			}
		}
		if msg == "" {
			msg = agentV3Str(m["error"])
		}
		if msg == "" {
			if cs := agentV3Str(code); cs != "" {
				msg = cs
			}
		}
		d.emitError(code, msg)
	case "thought":
		reasoning := agentV3Str(m["reasoning_content"])
		thought := agentV3Str(m["thought"])
		if thought != "" {
			d.hasText = true
		}
		if reasoning != "" {
			d.hasReasoning = true
		}
		if reasoning != "" || thought != "" {
			d.pending = append(d.pending, &SOLOEvent{Event: "output", Reasoning: reasoning, Response: thought})
		}
	case "output", "message":
		reasoning := agentV3Str(m["reasoning_content"])
		text := agentV3Str(m["response"])
		if text == "" {
			text = agentV3Str(m["content"])
		}
		if text != "" {
			d.hasText = true
		}
		if reasoning != "" {
			d.hasReasoning = true
		}
		if reasoning != "" || text != "" {
			d.pending = append(d.pending, &SOLOEvent{Event: "output", Response: text, Reasoning: reasoning})
		}
	case "tool_call":
		d.handleToolCall(m)
	case "token_usage":
		d.handleTokenUsage(m)
	case "turn_completion":
		d.sawTurnCompletion = true
		if v, ok := m["task_completion"]; ok {
			b := av3Truthy(v)
			d.taskCompletion = &b
		}
		reason := strings.ToLower(strings.TrimSpace(agentV3FirstNonEmpty(
			agentV3Str(m["finish_reason"]), agentV3Str(m["stop_reason"]))))
		if r := av3MapFinishReason(reason, true); r != "" {
			d.finishReason = r
		}
	case "done", "chat_done":
		d.sawTurnCompletion = true
		reason := strings.ToLower(strings.TrimSpace(agentV3FirstNonEmpty(
			agentV3Str(m["finish_reason"]), agentV3Str(m["stop_reason"]))))
		if reason != "" {
			d.finishReason = av3MapFinishReason(reason, false)
		}
	}
}

func av3MapFinishReason(reason string, whitelist bool) string {
	if whitelist {
		switch reason {
		case "stop", "end_turn", "tool_use", "tool_calls", "length", "max_tokens", "content_filter":
		default:
			return ""
		}
	}
	switch reason {
	case "end_turn":
		return "stop"
	case "tool_use":
		return "tool_calls"
	case "max_tokens":
		return "length"
	}
	return reason
}

func (d *AgentV3Decoder) handleToolCall(m map[string]any) {
	tcid := strings.TrimSpace(agentV3FirstNonEmpty(
		agentV3Str(m["toolcall_id"]), agentV3Str(m["tool_call_id"]), agentV3Str(m["toolCallId"])))
	name := strings.TrimSpace(agentV3FirstNonEmpty(agentV3Str(m["tool_name"]), agentV3Str(m["name"])))
	if tcid == "" && name == "" {
		return
	}
	key := tcid
	if key == "" {
		key = "name:" + name
	}
	slot, ok := d.toolSlots[key]
	if !ok {
		slot = &av3ToolSlot{id: tcid, name: name}
		if slot.id == "" {
			slot.id = "call_" + av3RandHex(12)
		}
		d.toolSlots[key] = slot
		d.toolOrder = append(d.toolOrder, key)
	}
	if name != "" {
		slot.name = name
	}
	if args, has := m["arguments"]; has && args != nil {
		if s, ok := args.(string); !ok || s != "" {
			slot.fragments = append(slot.fragments, args)
		}
	} else if args, has := m["args"]; has && args != nil {
		slot.fragments = append(slot.fragments, args)
	}
}

// handleTokenUsage 合并多帧 token_usage（数值字段取最后，details 合并，多别名缓存字段全保留；坏帧整帧丢弃）。
func (d *AgentV3Decoder) handleTokenUsage(m map[string]any) {
	src := m
	if u, ok := m["usage"].(map[string]any); ok {
		src = u
	}
	numericKeys := []string{
		"prompt_tokens", "completion_tokens", "total_tokens", "reasoning_tokens",
		"cache_creation_input_tokens", "cache_read_input_tokens", "cached_tokens",
		"prompt_cache_hit_tokens", "prompt_cache_miss_tokens",
	}
	incoming := map[string]any{}
	bad := false
	for _, key := range numericKeys {
		v, ok := src[key]
		if !ok || v == nil {
			continue
		}
		if _, isBool := v.(bool); isBool {
			bad = true
			break
		}
		n, ok := av3NonNegInt(v)
		if !ok {
			bad = true
			break
		}
		incoming[key] = float64(n)
	}
	if !bad {
		if _, ok := incoming["prompt_tokens"]; !ok {
			if v, ok := src["input_tokens"]; ok && v != nil {
				if n, ok := av3NonNegInt(v); ok {
					incoming["prompt_tokens"] = float64(n)
				} else {
					bad = true
				}
			}
		}
	}
	if !bad {
		if _, ok := incoming["completion_tokens"]; !ok {
			if v, ok := src["output_tokens"]; ok && v != nil {
				if n, ok := av3NonNegInt(v); ok {
					incoming["completion_tokens"] = float64(n)
				} else {
					bad = true
				}
			}
		}
	}
	if bad {
		return
	}
	// credits / details 即使单独成帧（无 token 数字）也要保留：先于空判定提取。
	for _, key := range []string{"credits", "credit", "original_credits", "credit_cost", "consumed_credits"} {
		if v, ok := src[key]; ok && v != nil {
			incoming[key] = v
		}
	}
	if v, ok := src["billable"]; ok && v != nil {
		incoming["billable"] = av3Truthy(v)
	}
	for _, key := range []string{"prompt_tokens_details", "completion_tokens_details"} {
		if dd, ok := src[key].(map[string]any); ok {
			cp := make(map[string]any, len(dd))
			for k, v := range dd {
				cp[k] = v
			}
			incoming[key] = cp
		}
	}
	if len(incoming) == 0 {
		return
	}
	if d.usage == nil {
		d.usage = map[string]any{}
	}
	if _, ok := incoming["total_tokens"]; ok {
		d.usageTotalGiven = true
	}
	for k, v := range incoming {
		if k == "prompt_tokens_details" || k == "completion_tokens_details" {
			if old, ok := d.usage[k].(map[string]any); ok {
				if nv, ok := v.(map[string]any); ok {
					merged := make(map[string]any, len(old)+len(nv))
					for kk, vv := range old {
						merged[kk] = vv
					}
					for kk, vv := range nv {
						merged[kk] = vv
					}
					d.usage[k] = merged
					continue
				}
			}
		}
		d.usage[k] = v
	}
	if !d.usageTotalGiven {
		pt, _ := av3NonNegInt(d.usage["prompt_tokens"])
		ct, _ := av3NonNegInt(d.usage["completion_tokens"])
		d.usage["total_tokens"] = float64(pt + ct)
	}
	if _, ok := src["credit"]; ok && src["credit"] != nil {
		d.hasExplicitCredit = true
	}
	if !d.hasExplicitCredit {
		for _, k := range []string{"credits", "original_credits", "credit_cost", "consumed_credits"} {
			if v, ok := incoming[k]; ok && v != nil {
				d.usage["credit"] = v
				break
			}
		}
	}
	mirrorOpenAIUsage(d.usage)
	d.pending = append(d.pending, &SOLOEvent{Event: "token_usage", Usage: av3CloneUsage(d.usage)})
}

func av3CloneUsage(u map[string]any) map[string]any {
	out := make(map[string]any, len(u))
	for k, v := range u {
		if m, ok := v.(map[string]any); ok {
			cp := make(map[string]any, len(m))
			for kk, vv := range m {
				cp[kk] = vv
			}
			out[k] = cp
		} else {
			out[k] = v
		}
	}
	return out
}

// finalize 在流正常结束时产出工具调用帧 + done，或给出终态错误。
func (d *AgentV3Decoder) finalize() {
	calls := make([]map[string]any, 0, len(d.toolOrder))
	for _, key := range d.toolOrder {
		slot := d.toolSlots[key]
		argsObj := av3MergeToolArgs(slot.fragments)
		name, args := av3UnwrapToolCall(slot.name, argsObj, d.allowed)
		if name == "" {
			continue
		}
		argsJSON, err := marshalNoEscape(args)
		if err != nil {
			argsJSON = []byte("{}")
		}
		calls = append(calls, map[string]any{
			"index": len(calls),
			"id":    slot.id,
			"type":  "function",
			"function": map[string]any{
				"name":      name,
				"arguments": string(argsJSON),
			},
		})
	}
	visible := d.hasText || d.hasReasoning
	if len(calls) > 0 {
		if !d.sawTurnCompletion && d.finishReason == "" {
			if visible {
				d.terminalErr = errAgentV3Truncated
			} else {
				d.terminalErr = errAgentV3Empty
			}
			return
		}
		fr := d.finishReason
		switch fr {
		case "", "stop", "tool_calls":
			fr = "tool_calls"
		case "length":
			// 保持 length
		default:
			fr = "tool_calls"
		}
		raw, merr := json.Marshal(calls)
		if merr != nil {
			d.terminalErr = merr
			return
		}
		d.pending = append(d.pending, &SOLOEvent{Event: "output", ToolCalls: raw})
		d.pending = append(d.pending, &SOLOEvent{Event: "done", FinishReason: fr})
		d.emittedDone = true
		return
	}
	if !d.sawTurnCompletion {
		if visible {
			d.terminalErr = errAgentV3Truncated
		} else {
			d.terminalErr = errAgentV3Empty
		}
		return
	}
	if !visible {
		d.terminalErr = errAgentV3Empty
		return
	}
	fr := d.finishReason
	if fr == "" {
		fr = "stop"
	}
	d.pending = append(d.pending, &SOLOEvent{Event: "done", FinishReason: fr})
	d.emittedDone = true
}

// mirrorOpenAIUsage 补齐 OpenAI 形状的缓存/思考字段（保留 Anthropic 原字段）。
func mirrorOpenAIUsage(u map[string]any) {
	if u == nil {
		return
	}
	if c, ok := u["cache_read_input_tokens"].(float64); ok {
		u["cached_tokens"] = c
		u["prompt_cache_hit_tokens"] = c
		u["prompt_tokens_details"] = map[string]any{"cached_tokens": c}
	}
	if r, ok := u["reasoning_tokens"].(float64); ok {
		u["completion_tokens_details"] = map[string]any{"reasoning_tokens": r}
	}
}

// maxSSELine 单行上限（防永不换行的坏帧堆内存；真实帧最大也就 tool_calls 参数级别）。
const maxSSELine = 8 << 20

// sseLine 读一行（含换行符），语义同 bufio.ReadString('\n')，但单行超过 maxSSELine 时报错。
func sseLine(br *bufio.Reader) (string, error) {
	var sb strings.Builder
	for {
		chunk, err := br.ReadSlice('\n')
		if sb.Len()+len(chunk) > maxSSELine {
			return "", fmt.Errorf("SSE 单行超过 %d 字节，判流坏", maxSSELine)
		}
		sb.Write(chunk)
		if err == nil {
			return sb.String(), nil
		}
		if err == bufio.ErrBufferFull {
			continue
		}
		return sb.String(), err // io.EOF 等：连已读部分一起返回
	}
}

// av3RandHex 返回 n 字节随机数的 hex 串（2n 个字符）。
func av3RandHex(nBytes int) string {
	b := make([]byte, nBytes)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

// av3UUIDv4 生成 uuid v4 字面量（版本位/variant 位按 RFC 4122 置位）。
func av3UUIDv4() string {
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	b[6] = (b[6] & 0x0F) | 0x40
	b[8] = (b[8] & 0x3F) | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}
