package traework

import (
	"encoding/json"
	"errors"
	"io"
)

// t2SOLOReader 把 AgentV3Decoder 产出的归一化事件编码回 SOLO SSE 文本流，
// 让现有 streamOpts / AggregateWithModel 原样消费（T2 与 T1 共用同一套 OpenAI 帧转换、
// 用量归一化与思考链守卫，无需在两条传输上各写一份）。
type t2SOLOReader struct {
	dec *AgentV3Decoder
	buf []byte
	eof bool
}

func newT2SOLOReader(dec *AgentV3Decoder) *t2SOLOReader {
	return &t2SOLOReader{dec: dec}
}

func (r *t2SOLOReader) Read(p []byte) (int, error) {
	for len(r.buf) == 0 {
		if r.eof {
			return 0, io.EOF
		}
		ev, err := r.dec.Next()
		if err != nil {
			if errors.Is(err, io.EOF) {
				r.eof = true
				return 0, io.EOF
			}
			if errors.Is(err, errAgentV3Truncated) {
				// 截断（turn_completion 前结束但已有正文）：补 finish_reason=length 终态，
				// 让客户端拿到说得清的结果（与面板 streamOptsDec 同口径）。
				r.buf = encodeSoloSSE(&SOLOEvent{Event: "done", FinishReason: "length"})
				r.eof = true
				break
			}
			r.eof = true
			return 0, err
		}
		r.buf = encodeSoloSSE(ev)
	}
	n := copy(p, r.buf)
	r.buf = r.buf[n:]
	return n, nil
}

func (r *t2SOLOReader) Close() error { return r.dec.Close() }

// encodeSoloSSE 把一条归一化事件编码为 SOLO 风格 SSE 帧（event: <name>\ndata: <json>\n\n）。
func encodeSoloSSE(ev *SOLOEvent) []byte {
	if ev == nil || ev.Event == "" {
		return nil
	}
	var data map[string]any
	switch ev.Event {
	case "output":
		data = map[string]any{}
		if ev.Response != "" {
			data["response"] = ev.Response
		}
		if ev.Reasoning != "" {
			data["reasoning_content"] = ev.Reasoning
		}
		if len(ev.ToolCalls) > 0 && string(ev.ToolCalls) != "null" {
			data["tool_calls"] = ev.ToolCalls
		}
		if len(data) == 0 {
			return nil
		}
	case "token_usage":
		if ev.Usage == nil {
			return nil
		}
		data = ev.Usage
	case "done":
		data = map[string]any{"finish_reason": ev.FinishReason}
	case "error":
		data = map[string]any{"code": ev.ErrorCode, "message": ev.ErrorMessage}
	default:
		return nil
	}
	raw, err := json.Marshal(data)
	if err != nil {
		return nil
	}
	out := make([]byte, 0, len(raw)+32)
	out = append(out, "event: "...)
	out = append(out, ev.Event...)
	out = append(out, "\ndata: "...)
	out = append(out, raw...)
	out = append(out, "\n\n"...)
	return out
}
