package main

import (
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"time"

	"golang.org/x/text/encoding/simplifiedchinese"
)

// ---------------- 通用 CLI 工具适配层 ----------------
// 目标：让每个外部工具都成为独立的 MCP 函数（HexStrike 形态），
// 而不是只有 tool_run 一个字符串入口。

type cliParam struct {
	Key   string // 参数名（MCP schema 里的 key）
	Type  string // string / int / bool
	Help  string // schema 描述
	Flag  string // 命令行旗标，如 -u；为空表示位置参数或字面量
	Lit   string // 固定字面量（如子命令 dir、enum）
	Def   any    // 默认值
	Req   bool   // 必填
}

type cliTool struct {
	Name    string // MCP 函数名
	Tool    string // 可执行文件名（不含 .exe），用于定位
	Bin     string // 指定子目录里的具体 exe，留空自动找
	Desc    string
	Params  []cliParam
	Prefix  []string // 固定前置参数（子命令等）
	Parse   string   // auto / jsonl / json / xml / text
	Timeout int      // 默认超时秒
	Group   string   // 分类，仅用于展示
}

func pStr(key, flag, help string) cliParam {
	return cliParam{Key: key, Type: "string", Flag: flag, Help: help}
}
func pStrD(key, flag, help, def string) cliParam {
	return cliParam{Key: key, Type: "string", Flag: flag, Help: help, Def: def}
}
func pPos(key, help string) cliParam {
	return cliParam{Key: key, Type: "string", Help: help}
}
func pPosReq(key, help string) cliParam {
	return cliParam{Key: key, Type: "string", Help: help, Req: true}
}
func pInt(key, flag, help string, def int) cliParam {
	return cliParam{Key: key, Type: "int", Flag: flag, Help: help, Def: def}
}
func pBool(key, flag, help string) cliParam {
	return cliParam{Key: key, Type: "bool", Flag: flag, Help: help}
}
func pLit(lit string) cliParam { return cliParam{Lit: lit} }

// 生成 MCP inputSchema
func (t cliTool) schema() map[string]any {
	props := map[string]any{
		"extra":   S("附加原始参数，原样拼在末尾，如 --proxy http://127.0.0.1:8080"),
		"timeout": I("超时秒数，默认 " + strconv.Itoa(t.defTimeout())),
	}
	req := []string{}
	for _, p := range t.Params {
		if p.Lit != "" {
			continue
		}
		h := p.Help
		if p.Def != nil {
			h += "（默认 " + strconv.Itoa(intOf(p.Def)) + "）"
		}
		switch p.Type {
		case "int":
			props[p.Key] = I(h)
		case "bool":
			props[p.Key] = B(h)
		default:
			props[p.Key] = S(h)
		}
		if p.Req {
			req = append(req, p.Key)
		}
	}
	return schema(props, req...)
}

func (t cliTool) defTimeout() int {
	if t.Timeout > 0 {
		return t.Timeout
	}
	return 300
}

func intOf(v any) int {
	switch x := v.(type) {
	case int:
		return x
	case float64:
		return int(x)
	}
	return 0
}

// 参数 → argv
func (t cliTool) argv(a map[string]any) []string {
	argv := append([]string{}, t.Prefix...)
	for _, p := range t.Params {
		if p.Lit != "" {
			argv = append(argv, p.Lit)
			continue
		}
		if p.Type == "bool" {
			if aBool(a, p.Key, boolOf(p.Def)) {
				if p.Flag != "" {
					argv = append(argv, p.Flag)
				}
			}
			continue
		}
		var val string
		if p.Type == "int" {
			n := aInt(a, p.Key, intOf(p.Def))
			if n != 0 {
				val = strconv.Itoa(n)
			}
		} else {
			def := ""
			if s, ok := p.Def.(string); ok {
				def = s
			}
			val = strings.TrimSpace(aStr(a, p.Key, def))
		}
		if val == "" {
			continue
		}
		if p.Flag != "" {
			argv = append(argv, p.Flag, val)
		} else if p.Key == "args" || p.Key == "raw" {
			argv = append(argv, splitArgs(val)...)
		} else {
			argv = append(argv, val)
		}
	}
	if extra := strings.TrimSpace(aStr(a, "extra", "")); extra != "" {
		argv = append(argv, splitArgs(extra)...)
	}
	return argv
}

func boolOf(v any) bool {
	if b, ok := v.(bool); ok {
		return b
	}
	return false
}

// ---------------- 可执行文件定位 ----------------

func exeName(s string) string {
	if runtime.GOOS == "windows" && !strings.HasSuffix(strings.ToLower(s), ".exe") {
		return s + ".exe"
	}
	return s
}

// ana 工具树常见落点
func anaRoots() []string {
	roots := []string{}
	if v := os.Getenv("ANA_HOME"); v != "" {
		roots = append(roots, v)
	}
	if runtime.GOOS == "windows" {
		roots = append(roots, `D:\ana`)
		if d := os.Getenv("SystemDrive"); d != "" {
			roots = append(roots, d+`\ana`)
		}
	}
	if wd, err := os.Getwd(); err == nil {
		roots = append(roots, wd, filepath.Dir(wd))
	}
	return roots
}

// 在 <root>\Global\apps\<tool>\current 或 <root>\Base\apps\... 下找
func findInAna(tool, bin string) (string, bool) {
	want := bin
	if want == "" {
		want = exeName(tool)
	}
	for _, root := range anaRoots() {
		for _, sub := range []string{"Global", "Base"} {
			base := filepath.Join(root, sub, "apps", tool, "current")
			if st, err := os.Stat(base); err != nil || !st.IsDir() {
				continue
			}
			// manifest 优先
			for _, mf := range []string{"scoop-manifest.json", "manifest.json"} {
				b, err := os.ReadFile(filepath.Join(base, mf))
				if err != nil {
					continue
				}
				var m struct {
					Bin any `json:"bin"`
				}
				if json.Unmarshal(b, &m) == nil {
					switch v := m.Bin.(type) {
					case string:
						c := filepath.Join(base, filepath.FromSlash(v))
						if st, err := os.Stat(c); err == nil && !st.IsDir() {
							return c, true
						}
					case []any:
						for _, it := range v {
							if s, ok := it.(string); ok {
								c := filepath.Join(base, filepath.FromSlash(s))
								if st, err := os.Stat(c); err == nil && !st.IsDir() {
									return c, true
								}
							}
						}
					}
				}
			}
			// 直接找
			if st, err := os.Stat(filepath.Join(base, want)); err == nil && !st.IsDir() {
				return filepath.Join(base, want), true
			}
			matches, _ := filepath.Glob(filepath.Join(base, "*.exe"))
			if len(matches) == 1 {
				return matches[0], true
			}
			for _, m := range matches {
				if strings.EqualFold(filepath.Base(m), want) {
					return m, true
				}
			}
		}
	}
	return "", false
}

func resolveCLI(t cliTool) (exe, dir string, ok bool) {
	if spec, isPack := packs[strings.ToLower(t.Tool)]; isPack {
		d, err := ensurePack(strings.ToLower(t.Tool))
		if err != nil {
			return "", "", false
		}
		e := filepath.Join(d, filepath.FromSlash(spec.Exe))
		_ = spec
		return e, filepath.Dir(e), true
	}
	if p, found := findInAna(t.Tool, t.Bin); found {
		return p, filepath.Dir(p), true
	}
	if p, found := findExternal(t.Tool); found {
		return p, filepath.Dir(p), true
	}
	return "", "", false
}

// ---------------- 执行 ----------------

func runCLI(t cliTool, a map[string]any) (any, error) {
	exe, dir, ok := resolveCLI(t)
	if !ok {
		return map[string]any{
			"ok":     false,
			"error":  "未找到 " + t.Tool,
			"hint":   "把工具放到 D:\\ana\\Global\\apps\\" + t.Tool + "\\current\\ 下，或 exe 同目录 bin\\，或加入 PATH",
			"tool":   t.Tool,
			"argv":   t.argv(a),
			"source": "resolve",
		}, nil
	}
	argv := t.argv(a)
	timeout := aInt(a, "timeout", t.defTimeout())
	if timeout < 5 {
		timeout = 5
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Duration(timeout)*time.Second)
	defer cancel()

	cmd := exec.CommandContext(ctx, exe, argv...)
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), "PYTHONUTF8=1", "PYTHONIOENCODING=utf-8", "NO_COLOR=1")
	t0 := time.Now()
	out, runErr := cmd.CombinedOutput()
	text := decodeMaybeGBK(out)
	code := 0
	timedOut := false
	if runErr != nil {
		code = -1
		if ee, ok := runErr.(*exec.ExitError); ok {
			code = ee.ExitCode()
		}
		if ctx.Err() == context.DeadlineExceeded {
			timedOut = true
			text += "\n[timeout] " + strconv.Itoa(timeout) + "s 已到，进程被终止"
		}
	}
	if len(text) > 60000 {
		text = text[:20000] + "\n...(中间截断)...\n" + text[len(text)-40000:]
	}
	res := map[string]any{
		"ok":        code == 0 && !timedOut,
		"tool":      t.Tool,
		"exit_code": code,
		"elapsed":   round(time.Since(t0).Seconds()),
		"cmd":       filepath.Base(exe) + " " + strings.Join(argv, " "),
		"path":      exe,
	}
	if parsed := parseOutput(t.Parse, text); parsed != nil {
		res["parsed"] = parsed
	}
	res["output"] = text
	return res, nil
}

func decodeMaybeGBK(b []byte) string {
	s := string(b)
	if strings.ContainsRune(s, 0xFFFD) {
		if g, err := simplifiedchinese.GBK.NewDecoder().Bytes(b); err == nil && len(g) > 0 {
			return string(g)
		}
	}
	return s
}

// ---------------- 输出解析 ----------------

func parseOutput(mode, text string) map[string]any {
	trimmed := strings.TrimSpace(text)
	if trimmed == "" {
		return nil
	}
	if mode == "" || mode == "auto" {
		switch {
		case strings.HasPrefix(trimmed, "<"):
			mode = "xml"
		case strings.HasPrefix(trimmed, "{"), strings.HasPrefix(trimmed, "["):
			lines := strings.Split(trimmed, "\n")
			jsonLines := 0
			for _, ln := range lines {
				l := strings.TrimSpace(ln)
				if l == "" {
					continue
				}
				if (strings.HasPrefix(l, "{") && strings.HasSuffix(l, "}")) || (strings.HasPrefix(l, "[") && strings.HasSuffix(l, "]")) {
					jsonLines++
				} else {
					break
				}
			}
			if jsonLines > 1 {
				mode = "jsonl"
			} else {
				mode = "json"
			}
		default:
			mode = "text"
		}
	}
	switch mode {
	case "jsonl":
		items := []any{}
		for _, ln := range strings.Split(trimmed, "\n") {
			l := strings.TrimSpace(ln)
			if l == "" {
				continue
			}
			var v any
			if json.Unmarshal([]byte(l), &v) == nil {
				items = append(items, v)
			}
			if len(items) >= 500 {
				break
			}
		}
		if len(items) == 0 {
			return map[string]any{"format": "jsonl", "count": 0}
		}
		keys := map[string]bool{}
		if m, ok := items[0].(map[string]any); ok {
			for k := range m {
				keys[k] = true
			}
		}
		ks := make([]string, 0, len(keys))
		for k := range keys {
			ks = append(ks, k)
		}
		sort.Strings(ks)
		sample := items
		if len(sample) > 30 {
			sample = sample[:30]
		}
		return map[string]any{"format": "jsonl", "count": len(items), "fields": ks, "sample": sample}
	case "json":
		var v any
		if json.Unmarshal([]byte(trimmed), &v) != nil {
			return nil
		}
		return map[string]any{"format": "json", "data": v}
	case "xml":
		return map[string]any{"format": "xml", "note": "XML 结果，见 output 原文；可用 -oX 落盘后二次解析"}
	}
	return map[string]any{"format": "text", "lines": len(strings.Split(trimmed, "\n"))}
}

// 把一批 cli 工具注册进 MCP（名字去重）
func cliTools() []Tool {
	var out []Tool
	seen := map[string]bool{}
	for _, c := range cliRegistry {
		if seen[c.Name] {
			continue
		}
		seen[c.Name] = true
		cc := c
		out = append(out, Tool{
			Name:   cc.Name,
			Desc:   cc.Desc,
			Schema: cc.schema(),
			Fn: func(a map[string]any) (any, error) {
				return runCLI(cc, a)
			},
		})
	}
	return out
}

// cliNames 供白名单与 tool_list 使用
func cliNames() []string {
	var out []string
	for _, c := range cliRegistry {
		out = append(out, c.Tool)
	}
	return out
}
