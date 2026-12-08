package main

import (
	"context"
	"embed"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

//go:embed assets/tools/*.zip
var packFS embed.FS

type packSpec struct {
	Zip    string
	Exe    string
	Prefix []string
	Env    []string
}

var packs = map[string]packSpec{
	"nmap":      {Zip: "nmap.zip", Exe: "nmap.exe"},
	"sqlmap":    {Zip: "sqlmap.zip", Exe: "python/python.exe", Prefix: []string{"sqlmap.py"}, Env: []string{"PYTHONUTF8=1"}},
	"httpx":     {Zip: "httpx.zip", Exe: "httpx.exe"},
	"subfinder": {Zip: "subfinder.zip", Exe: "subfinder.exe"},
	"naabu":     {Zip: "naabu.zip", Exe: "naabu.exe"},
	"katana":    {Zip: "katana.zip", Exe: "katana.exe"},
	"ffuf":      {Zip: "ffuf.zip", Exe: "ffuf.exe"},
	"dalfox":    {Zip: "dalfox.zip", Exe: "dalfox.exe"},
	"fscan":     {Zip: "fscan.zip", Exe: "fscan.exe"},
}

func packDir(name string) string { return anaDir("bin", "packs", name) }

func ensurePack(name string) (string, error) {
	spec := packs[name]
	dir := packDir(name)
	if _, err := os.Stat(filepath.Join(dir, ".ok")); err == nil {
		return dir, nil
	}
	data, err := packFS.ReadFile("assets/tools/" + spec.Zip)
	if err != nil {
		return "", err
	}
	os.RemoveAll(dir)
	if _, err := unzipBytes(data, dir); err != nil {
		return "", err
	}
	// sqlmap 用的 embeddable python：把上一层（sqlmap 根目录）写进 ._pth，脚本才能 import 自己的库
	if name == "sqlmap" {
		if m, _ := filepath.Glob(filepath.Join(dir, "python", "python*._pth")); len(m) > 0 {
			b, _ := os.ReadFile(m[0])
			s := string(b)
			if !strings.Contains(s, "\n..") {
				s += "\r\n..\r\n"
				os.WriteFile(m[0], []byte(s), 0o644)
			}
		}
	}
	os.WriteFile(filepath.Join(dir, ".ok"), []byte(name+" ready"), 0o644)
	return dir, nil
}

func splitArgs(s string) []string {
	out := []string{}
	var b strings.Builder
	var quote rune
	has := false
	flush := func() {
		if has || b.Len() > 0 {
			out = append(out, b.String())
			b.Reset()
			has = false
		}
	}
	for _, r := range s {
		switch {
		case quote != 0:
			if r == quote {
				quote = 0
			} else {
				b.WriteRune(r)
			}
		case r == '"' || r == '\'':
			quote = r
			has = true
		case r == ' ' || r == '\t' || r == '\r' || r == '\n':
			flush()
		default:
			b.WriteRune(r)
		}
	}
	flush()
	return out
}

func runPack(name, argsStr string, timeout int) (any, error) {
	spec := packs[name]
	dir, err := ensurePack(name)
	if err != nil {
		return map[string]any{"ok": false, "output": "内置包解压失败: " + err.Error()}, nil
	}
	exe := filepath.Join(dir, filepath.FromSlash(spec.Exe))
	if _, err := os.Stat(exe); err != nil {
		return map[string]any{"ok": false, "output": "内置包里找不到可执行文件: " + spec.Exe}, nil
	}
	argv := append([]string{}, spec.Prefix...)
	argv = append(argv, splitArgs(argsStr)...)
	if timeout < 5 {
		timeout = 5
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Duration(timeout)*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, exe, argv...)
	cmd.Dir = dir
	env := append([]string{}, os.Environ()...)
	env = append(env, spec.Env...)
	cmd.Env = env
	t0 := time.Now()
	out, runErr := cmd.CombinedOutput()
	text := string(out)
	if len(text) > 30000 {
		text = "...(截断)\n" + text[len(text)-30000:]
	}
	code := 0
	if runErr != nil {
		code = -1
		if ee, ok := runErr.(*exec.ExitError); ok {
			code = ee.ExitCode()
		}
		if ctx.Err() == context.DeadlineExceeded {
			text += "\n[timeout] " + itoa(timeout) + "s 已到，进程被终止"
			code = -1
		}
	}
	return map[string]any{
		"ok": code == 0, "tool": name, "exit_code": code,
		"output": text, "elapsed": round(time.Since(t0).Seconds()),
		"path": exe,
	}, nil
}

func itoa(i int) string {
	if i == 0 {
		return "0"
	}
	neg := i < 0
	if neg {
		i = -i
	}
	var b []byte
	for i > 0 {
		b = append([]byte{byte('0' + i%10)}, b...)
		i /= 10
	}
	if neg {
		return "-" + string(b)
	}
	return string(b)
}

// packTools 把 9 个内置 CLI 暴露成独立 MCP 工具，便于直接选择
func packTools() []Tool {
	desc := map[string]string{
		"nmap":      "端口与服务扫描（内置 Nmap 7.97，支持 -sV、--script、-p 区间）",
		"sqlmap":    "SQL 注入检测与利用（内置 1.10 + Python 运行时，自动 --batch 友好）",
		"httpx":     "HTTP 探活与指纹：状态码、标题、技术栈、CDN",
		"subfinder": "被动子域名枚举（内置 v2.7.1，需自带 API key 才全量）",
		"naabu":     "快速端口扫描（SYN/CONNECT，内置 v2.3.4）",
		"katana":    "Web 爬虫与 URL 收集（内置 v1.1.3，支持 -jc/-d）",
		"ffuf":      "目录/参数/虚拟主机爆破（内置 v2.3.0，需 -w 字典）",
		"dalfox":    "XSS 扫描与 DOM 检测（内置 v2.11.0）",
		"fscan":     "内网综合扫描：主机存活、端口、常见服务弱口令（内置 v1.8.4）",
	}
	order := []string{"nmap", "sqlmap", "httpx", "subfinder", "naabu", "katana", "ffuf", "dalfox", "fscan"}
	out := make([]Tool, 0, len(order))
	for _, n := range order {
		name := n
		out = append(out, Tool{
			Name: name,
			Desc: desc[name],
			Schema: schema(map[string]any{
				"args":    S("命令行参数，按 shell 习惯写，支持引号。例：-sV -p 80,443 example.com"),
				"timeout": I("超时秒数，默认 300"),
			}),
			Fn: func(a map[string]any) (any, error) {
				return runPack(name, aStr(a, "args", ""), aInt(a, "timeout", 300))
			},
		})
	}
	return out
}
