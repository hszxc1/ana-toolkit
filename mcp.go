package main

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"time"
)

type Config struct {
	Host  string
	Port  int
	Token string
}

var cfg = Config{Port: 18765}

type LogEntry struct {
	Time   string `json:"time"`
	Method string `json:"method"`
	Tool   string `json:"tool"`
	OK     bool   `json:"ok"`
	Ms     int64  `json:"ms"`
	Note   string `json:"note"`
}

type LogRing struct {
	mu      sync.Mutex
	items   []LogEntry
	total   int
	toolRun int
}

var logs = &LogRing{}

func (l *LogRing) add(e LogEntry) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.items = append(l.items, e)
	if len(l.items) > 200 {
		l.items = l.items[len(l.items)-200:]
	}
	l.total++
	if e.Tool != "" {
		l.toolRun++
	}
}

func (l *LogRing) snapshot() ([]LogEntry, int, int) {
	l.mu.Lock()
	defer l.mu.Unlock()
	out := make([]LogEntry, len(l.items))
	copy(out, l.items)
	return out, l.total, l.toolRun
}

type rpcError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

func rpcOK(id json.RawMessage, result any) map[string]any {
	return map[string]any{"jsonrpc": "2.0", "id": id, "result": result}
}

func rpcErr(id json.RawMessage, code int, msg string) map[string]any {
	return map[string]any{"jsonrpc": "2.0", "id": id, "error": rpcError{Code: code, Message: msg}}
}

func callTool(name string, args map[string]any) (map[string]any, error) {
	var found *Tool
	for i := range registry {
		if registry[i].Name == name {
			found = &registry[i]
			break
		}
	}
	if found == nil {
		return map[string]any{
			"content": []any{map[string]any{"type": "text", "text": "未知工具: " + name}},
			"isError": true,
		}, nil
	}
	data, err := found.Fn(args)
	if err != nil {
		return map[string]any{
			"content": []any{map[string]any{"type": "text", "text": err.Error()}},
			"isError": true,
		}, nil
	}
	b, _ := json.MarshalIndent(data, "", "  ")
	isErr := false
	if m, ok := data.(map[string]any); ok {
		if v, ok := m["ok"].(bool); ok && !v {
			isErr = true
		}
	}
	return map[string]any{
		"content": []any{map[string]any{"type": "text", "text": string(b)}},
		"isError": isErr,
	}, nil
}

func dispatch(m map[string]json.RawMessage) map[string]any {
	id, hasID := m["id"]
	if !hasID {
		return nil
	}
	var method string
	_ = json.Unmarshal(m["method"], &method)

	switch method {
	case "initialize":
		var p struct {
			ProtocolVersion string `json:"protocolVersion"`
		}
		_ = json.Unmarshal(m["params"], &p)
		pv := p.ProtocolVersion
		if pv == "" {
			pv = "2025-06-18"
		}
		return rpcOK(id, map[string]any{
			"protocolVersion": pv,
			"capabilities":    map[string]any{"tools": map[string]any{"listChanged": false}},
			"serverInfo":      map[string]any{"name": "ana-toolkit-public", "version": version},
			"instructions":    "ANA工具台 公开版（Windows 本地）。先调 sys_info 看环境，再调 tool_list 看可用工具。",
		})
	case "ping":
		return rpcOK(id, map[string]any{})
	case "tools/list":
		out := []map[string]any{}
		for _, t := range registry {
			out = append(out, map[string]any{
				"name": t.Name, "description": t.Desc, "inputSchema": t.Schema,
			})
		}
		return rpcOK(id, map[string]any{"tools": out})
	case "tools/call":
		var p struct {
			Name      string         `json:"name"`
			Arguments map[string]any `json:"arguments"`
		}
		_ = json.Unmarshal(m["params"], &p)
		t0 := time.Now()
		res, _ := callTool(p.Name, p.Arguments)
		ok := true
		if v, _ := res["isError"].(bool); v {
			ok = false
		}
		logs.add(LogEntry{
			Time:   time.Now().Format("15:04:05"),
			Method: "tools/call",
			Tool:   p.Name,
			OK:     ok,
			Ms:     time.Since(t0).Milliseconds(),
		})
		return rpcOK(id, res)
	case "resources/list":
		return rpcOK(id, map[string]any{"resources": []any{}})
	case "prompts/list":
		return rpcOK(id, map[string]any{"prompts": []any{}})
	default:
		return rpcErr(id, -32601, "method not found: "+method)
	}
}

func handleMCP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Access-Control-Allow-Origin", "*")
	w.Header().Set("Access-Control-Allow-Headers", "Authorization, Content-Type, Accept, Mcp-Session-Id, MCP-Protocol-Version")
	w.Header().Set("Access-Control-Allow-Methods", "POST, GET, DELETE, OPTIONS")

	if r.Method == http.MethodOptions {
		w.WriteHeader(204)
		return
	}
	if r.Method == http.MethodGet {
		writeJSON(w, 405, map[string]any{"error": "GET not supported, use POST"})
		return
	}
	if r.Method == http.MethodDelete {
		writeJSON(w, 200, map[string]any{})
		return
	}
	if r.Method != http.MethodPost {
		writeJSON(w, 405, map[string]any{"error": "method not allowed"})
		return
	}
	path := strings.SplitN(r.URL.Path, "?", 2)[0]
	if path != "/mcp" && path != "/mcp/" {
		writeJSON(w, 404, map[string]any{"error": "not found"})
		return
	}
	if cfg.Token != "" {
		auth := r.Header.Get("Authorization")
		if auth != "Bearer "+cfg.Token {
			writeJSON(w, 401, map[string]any{"error": "unauthorized"})
			return
		}
	}
	raw, err := io.ReadAll(io.LimitReader(r.Body, 4<<20))
	if err != nil {
		writeJSON(w, 400, map[string]any{"jsonrpc": "2.0", "id": nil, "error": rpcError{Code: -32700, Message: "read error"}})
		return
	}
	t0 := time.Now()

	trimmed := strings.TrimSpace(string(raw))
	if strings.HasPrefix(trimmed, "[") {
		var arr []map[string]json.RawMessage
		if err := json.Unmarshal(raw, &arr); err != nil {
			writeJSON(w, 400, map[string]any{"jsonrpc": "2.0", "id": nil, "error": rpcError{Code: -32700, Message: "parse error: " + err.Error()}})
			return
		}
		out := []any{}
		for _, m := range arr {
			if res := dispatch(m); res != nil {
				out = append(out, res)
			}
		}
		if len(out) == 0 {
			w.WriteHeader(202)
			return
		}
		writeJSON(w, 200, out)
		logs.add(LogEntry{Time: time.Now().Format("15:04:05"), Method: "batch", OK: true, Ms: time.Since(t0).Milliseconds()})
		return
	}

	var m map[string]json.RawMessage
	if err := json.Unmarshal(raw, &m); err != nil {
		writeJSON(w, 400, map[string]any{"jsonrpc": "2.0", "id": nil, "error": rpcError{Code: -32700, Message: "parse error: " + err.Error()}})
		return
	}
	res := dispatch(m)
	if res == nil {
		w.WriteHeader(202)
		return
	}
	var method string
	_ = json.Unmarshal(m["method"], &method)
	logs.add(LogEntry{Time: time.Now().Format("15:04:05"), Method: method, OK: true, Ms: time.Since(t0).Milliseconds()})
	writeJSON(w, 200, res)
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	b, _ := json.Marshal(v)
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Content-Length", fmt.Sprint(len(b)))
	w.WriteHeader(code)
	w.Write(b)
}
