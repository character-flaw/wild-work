package traework

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"wild-work/internal/auth"
	"wild-work/internal/provider"
)

func testT2Auth() *auth.Auth {
	return &auth.Auth{AccessToken: "at", RefreshToken: "rt", UID: "u1", DeviceID: "1501272580037859", MachineID: strings.Repeat("a", 64)}
}

func TestBuildAgentV3RequestBody(t *testing.T) {
	payload := map[string]any{
		"model": "glm-5.2",
		"messages": []any{
			map[string]any{"role": "system", "content": "你是助手"},
			map[string]any{"role": "user", "content": "你好"},
		},
		"tools": []any{map[string]any{"type": "function", "function": map[string]any{
			"name": "get_weather", "description": "查天气",
			"parameters": map[string]any{"type": "object", "properties": map[string]any{"city": map[string]any{"type": "string"}}},
		}}},
		"reasoning_effort": "high",
	}
	req, err := BuildAgentV3Request(testT2Auth(), payload, AgentV3Options{
		ModelKey: "glm-5.2", Effort: AgentV3Effort("glm-5.2", payload), SessionScope: "trae-v3:u1:salt",
	})
	if err != nil {
		t.Fatalf("BuildAgentV3Request: %v", err)
	}
	var body map[string]any
	if err := json.Unmarshal(req.Body, &body); err != nil {
		t.Fatalf("unmarshal body: %v", err)
	}
	if body["function"] != "solo_agent" || body["config_name"] != "glm-5.2" || body["model_name"] != "glm-5.2" {
		t.Fatalf("function/config_name 不对: %v / %v / %v", body["function"], body["config_name"], body["model_name"])
	}
	if body["reasoning_effort_level"] != "high" {
		t.Fatalf("effort=%v", body["reasoning_effort_level"])
	}
	avail, _ := body["available_tool_list"].([]any)
	if len(avail) < 10 {
		t.Fatalf("available_tool_list 至少 10 项，got %d", len(avail))
	}
	if len(req.AllowedNames) != 1 || req.AllowedNames[0] != "get_weather" {
		t.Fatalf("allowed=%v", req.AllowedNames)
	}
	if req.ConversationID == "" {
		t.Fatal("conversation_id 为空")
	}
	// 同 scope + 同首条用户消息 → 稳定同一 conversation_id；换 scope → 变。
	req2, _ := BuildAgentV3Request(testT2Auth(), payload, AgentV3Options{ModelKey: "glm-5.2", SessionScope: "trae-v3:u1:salt"})
	if req2.ConversationID != req.ConversationID {
		t.Fatalf("conversation_id 不稳定: %s vs %s", req.ConversationID, req2.ConversationID)
	}
	req3, _ := BuildAgentV3Request(testT2Auth(), payload, AgentV3Options{ModelKey: "glm-5.2", SessionScope: "trae-v3:u2:salt"})
	if req3.ConversationID == req.ConversationID {
		t.Fatal("换 scope 后 conversation_id 应变化（避免跨号复用）")
	}
	// system 进 raw_rules、user 进 query
	rules, _ := body["raw_rules"].([]any)
	if len(rules) != 1 {
		t.Fatalf("raw_rules=%v", body["raw_rules"])
	}
	if !strings.Contains(string(req.Body), "User: 你好") {
		t.Fatalf("query 未包含展平后的用户消息: %s", string(req.Body)[:200])
	}
}

func TestAgentV3DecoderEvents(t *testing.T) {
	sse := strings.Join([]string{
		"event: task_created",
		"data: {\"task_id\":\"t-1\"}",
		"",
		"event: thought",
		"data: {\"reasoning_content\":\"先想\",\"thought\":\"想\"}",
		"",
		"event: output",
		"data: {\"response\":\"你好\"}",
		"",
		"event: tool_call",
		"data: {\"toolcall_id\":\"c1\",\"tool_name\":\"run_mcp\",\"arguments\":{\"server_name\":\"client\",\"tool_name\":\"get_weather\",\"args\":\"{\\\"city\\\":\\\"北京\\\"}\"}}",
		"",
		"event: token_usage",
		"data: {\"prompt_tokens\":10,\"completion_tokens\":5,\"cache_read_input_tokens\":3}",
		"",
		"event: turn_completion",
		"data: {\"finish_reason\":\"tool_use\"}",
		"",
	}, "\n")
	dec := NewAgentV3Decoder(strings.NewReader(sse), []string{"get_weather"})
	var text, reasoning string
	var toolCalls json.RawMessage
	var done string
	var usage map[string]any
	for {
		ev, err := dec.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatalf("Next: %v", err)
		}
		switch ev.Event {
		case "output":
			text += ev.Response
			reasoning += ev.Reasoning
			if len(ev.ToolCalls) > 0 {
				toolCalls = ev.ToolCalls
			}
		case "token_usage":
			usage = ev.Usage
		case "done":
			done = ev.FinishReason
		}
	}
	if dec.TaskID() != "t-1" {
		t.Fatalf("task id=%q", dec.TaskID())
	}
	if !strings.Contains(text, "你好") || !strings.Contains(reasoning, "先想") {
		t.Fatalf("text=%q reasoning=%q", text, reasoning)
	}
	if done != "tool_calls" {
		t.Fatalf("finish_reason=%q want tool_calls", done)
	}
	if usage == nil || usage["prompt_tokens"] != float64(10) || usage["total_tokens"] != float64(15) {
		t.Fatalf("usage=%v", usage)
	}
	if usage["prompt_cache_hit_tokens"] != float64(3) {
		t.Fatalf("usage 未镜像缓存字段: %v", usage)
	}
	var calls []map[string]any
	if err := json.Unmarshal(toolCalls, &calls); err != nil || len(calls) != 1 {
		t.Fatalf("tool_calls=%s err=%v", string(toolCalls), err)
	}
	fn, _ := calls[0]["function"].(map[string]any)
	if fn["name"] != "get_weather" || !strings.Contains(fn["arguments"].(string), "北京") {
		t.Fatalf("tool call 拆包不对: %v", fn)
	}
}

func TestChatStreamT2RoundTrip(t *testing.T) {
	var gotPath, gotFunc, gotModel, gotPin, gotAt string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != EpAgentV3Task {
			http.NotFound(w, r)
			return
		}
		gotPath = r.URL.Path
		gotPin = r.Header.Get("X-Request-Pin")
		gotAt = r.Header.Get("X-Requested-At")
		raw, _ := io.ReadAll(r.Body)
		plain, derr := DecryptChatBody(string(raw), gotPin, gotAt)
		if derr != nil {
			t.Errorf("decrypt body: %v", derr)
			http.Error(w, "bad body", 400)
			return
		}
		var m map[string]any
		_ = json.Unmarshal(plain, &m)
		gotFunc, _ = m["function"].(string)
		gotModel, _ = m["config_name"].(string)
		w.Header().Set("Content-Type", "text/event-stream")
		_, _ = io.WriteString(w, "event: task_created\ndata: {\"task_id\":\"t9\"}\n\n")
		_, _ = io.WriteString(w, "event: output\ndata: {\"response\":\"你好世界\"}\n\n")
		_, _ = io.WriteString(w, "event: token_usage\ndata: {\"prompt_tokens\":7,\"completion_tokens\":3}\n\n")
		_, _ = io.WriteString(w, "event: turn_completion\ndata: {\"finish_reason\":\"end_turn\"}\n\n")
	}))
	defer srv.Close()

	c := New()
	c.T2Host = srv.URL
	c.HTTP = srv.Client()
	c.StreamHTTP = srv.Client()
	body, _ := json.Marshal(map[string]any{
		"model":    "glm-5.2",
		"stream":   true,
		"messages": []any{map[string]any{"role": "user", "content": "hi"}},
	})

	// 聚合路径
	rc, status, respBody, err := c.ChatStream(testT2Auth(), body)
	if err != nil || status != 200 {
		t.Fatalf("ChatStream: status=%d err=%v body=%s", status, err, string(respBody))
	}
	resp, aerr := AggregateWithModel(rc, "traework/glm-5.2")
	rc.Close()
	if aerr != nil {
		t.Fatalf("Aggregate: %v", aerr)
	}
	if gotPath != EpAgentV3Task || gotFunc != "solo_agent" || gotModel != "glm-5.2" {
		t.Fatalf("上游收到 path=%q function=%q config_name=%q", gotPath, gotFunc, gotModel)
	}
	if gotPin == "" || gotAt == "" {
		t.Fatalf("缺少加密配对头 pin=%q at=%q", gotPin, gotAt)
	}
	choices, _ := resp["choices"].([]any)
	if len(choices) != 1 {
		t.Fatalf("choices=%v", resp["choices"])
	}
	msg := choices[0].(map[string]any)["message"].(map[string]any)
	if msg["content"] != "你好世界" {
		t.Fatalf("content=%v", msg["content"])
	}
	if choices[0].(map[string]any)["finish_reason"] != "stop" {
		t.Fatalf("finish_reason=%v", choices[0].(map[string]any)["finish_reason"])
	}

	// 流式路径
	rc2, _, _, err := c.ChatStream(testT2Auth(), body)
	if err != nil {
		t.Fatalf("ChatStream(stream): %v", err)
	}
	rec := httptest.NewRecorder()
	usage, serr := StreamWithModel(rec, rc2, "traework/glm-5.2")
	rc2.Close()
	if serr != nil {
		t.Fatalf("Stream: %v", serr)
	}
	out := rec.Body.String()
	if !strings.Contains(out, "你好世界") || !strings.Contains(out, "[DONE]") {
		t.Fatalf("SSE 输出不完整: %s", out)
	}
	if usage == nil || usage["prompt_tokens"] != float64(7) {
		t.Fatalf("usage=%v", usage)
	}
}

func TestChatStreamT2HTTPErrorClassify(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusForbidden)
		_, _ = io.WriteString(w, `{"code":4011,"message":"access_rejected [U002]"}`)
	}))
	defer srv.Close()
	c := New()
	c.T2Host = srv.URL
	c.HTTP = srv.Client()
	c.StreamHTTP = srv.Client()
	body, _ := json.Marshal(map[string]any{"model": "glm-5.2", "messages": []any{map[string]any{"role": "user", "content": "hi"}}})
	_, status, respBody, err := c.ChatStream(testT2Auth(), body)
	if err != nil || status != http.StatusForbidden {
		t.Fatalf("status=%d err=%v", status, err)
	}
	if got := c.Classify(status, string(respBody)); got != provider.ErrClient {
		t.Fatalf("U002 应归 ErrClient（不罚号），got %v", got)
	}
	if got := Classify(http.StatusForbidden, `{"code":4011,"message":"rate limit"}`); got != provider.ErrSoftRate {
		t.Fatalf("4011 限流应归 ErrSoftRate，got %v", got)
	}
}

// TestBuildAgentV3RequestTrimsOversizedPrompt 单条超大消息（user_input 序列化后超 256KiB 上限）
// 必须被截断到预算内，并带截断标记（上游超限回 403 access_rejected [U002]）。
func TestBuildAgentV3RequestTrimsOversizedPrompt(t *testing.T) {
	payload := map[string]any{
		"model": "deepseek-v4.1-flash",
		"messages": []any{
			map[string]any{"role": "system", "content": "sys"},
			map[string]any{"role": "user", "content": strings.Repeat("a", 700000)},
		},
	}
	req, err := BuildAgentV3Request(testT2Auth(), payload, AgentV3Options{ModelKey: "deepseek-v4.1-flash", SessionScope: "s1"})
	if err != nil {
		t.Fatalf("BuildAgentV3Request: %v", err)
	}
	var body map[string]any
	if err := json.Unmarshal(req.Body, &body); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	ui, _ := body["user_input"].(map[string]any)
	q, _ := ui["query"].(string)
	if rawUI, merr := marshalNoEscape(ui); merr != nil || len(rawUI) > maxAgentV3UserInputBytes {
		t.Fatalf("user_input 序列化后仍超预算: %d > %d (err=%v)", len(rawUI), maxAgentV3UserInputBytes, merr)
	}
	if !strings.Contains(q, "内容过长，已截断") {
		t.Fatal("截断后的 query 应带截断标记")
	}
	if body["config_name"] != "deepseek-v4.1-flash" {
		t.Fatalf("config_name=%v", body["config_name"])
	}
}

// TestBuildAgentV3RequestDropsOldestMessages 多条消息超预算时：丢弃最旧的非 system 消息，
// 保留 system 与最近的消息（不丢最新上下文）。
func TestBuildAgentV3RequestDropsOldestMessages(t *testing.T) {
	payload := map[string]any{
		"model": "m",
		"messages": []any{
			map[string]any{"role": "system", "content": "SYS-MARKER"},
			map[string]any{"role": "user", "content": "OLD-" + strings.Repeat("x", 600000)},
			map[string]any{"role": "assistant", "content": "A"},
			map[string]any{"role": "user", "content": "LATEST-MARKER"},
		},
	}
	req, err := BuildAgentV3Request(testT2Auth(), payload, AgentV3Options{ModelKey: "m", SessionScope: "s1"})
	if err != nil {
		t.Fatalf("BuildAgentV3Request: %v", err)
	}
	var body map[string]any
	_ = json.Unmarshal(req.Body, &body)
	ui, _ := body["user_input"].(map[string]any)
	q, _ := ui["query"].(string)
	if rawUI, merr := marshalNoEscape(ui); merr != nil || len(rawUI) > maxAgentV3UserInputBytes {
		t.Fatalf("user_input 仍超预算: %d (err=%v)", len(rawUI), merr)
	}
	if !strings.Contains(q, "LATEST-MARKER") {
		t.Fatal("应保留最新的消息")
	}
	if strings.Contains(q, "OLD-") {
		t.Fatal("应丢弃最旧的大消息")
	}
	if !strings.Contains(string(req.Body), "SYS-MARKER") {
		t.Fatal("system 消息应保留")
	}
}
