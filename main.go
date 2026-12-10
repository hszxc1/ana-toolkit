package main

import (
	"embed"
	"flag"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"time"
)

//go:embed ui/panel.html ui/disclaimer.md ui/bg.webp
var assets embed.FS

var (
	version   = "0.0.2"
	serverTag = "ANA工具台"
	startAt   = time.Now()
)

func openBrowser(u string) {
	var cmd *exec.Cmd
	switch runtime.GOOS {
	case "windows":
		cmd = exec.Command("rundll32", "url.dll,FileProtocolHandler", u)
	case "darwin":
		cmd = exec.Command("open", u)
	default:
		cmd = exec.Command("xdg-open", u)
	}
	_ = cmd.Start()
}

func main() {
	port := flag.Int("port", 18765, "监听端口")
	host := flag.String("host", "127.0.0.1", "监听地址；填 0.0.0.0 可对局域网开放")
	token := flag.String("token", "", "可选 Bearer Token；设置后请求须带 Authorization: Bearer <token>")
	noopen := flag.Bool("noopen", false, "启动后不自动打开浏览器")
	flag.Parse()

	cfg.Host = *host
	cfg.Port = *port
	cfg.Token = *token

	mux := http.NewServeMux()
	mux.HandleFunc("/", handlePanel)
	mux.HandleFunc("/api/status", handleStatus)
	mux.HandleFunc("/api/disclaimer", handleDisclaimer)
	mux.HandleFunc("/bg.webp", handleBG)
	mux.HandleFunc("/api/shutdown", handleShutdown)
	mux.HandleFunc("/mcp", handleMCP)
	mux.HandleFunc("/mcp/", handleMCP)

	addr := net.JoinHostPort(*host, strconv.Itoa(*port))
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		fmt.Printf("\n[启动失败] %s 无法监听（%v）\n可能端口被占用，试试：ANA-Toolkit-Public.exe -port 28765\n按回车退出…\n", addr, err)
		fmt.Scanln()
		os.Exit(1)
	}

	urlHost := *host
	if urlHost == "0.0.0.0" || urlHost == "" {
		urlHost = "127.0.0.1"
	}
	page := fmt.Sprintf("http://%s:%d/", urlHost, *port)
	mcpURL := fmt.Sprintf("http://%s:%d/mcp", urlHost, *port)

	fmt.Println()
	fmt.Println("  ANA工具台 · 公开版 " + version + "   by 长安宁")
	fmt.Println("  ─────────────────────────────────────────────")
	fmt.Printf("  控制面板 : %s\n", page)
	fmt.Printf("  MCP 端点 : %s\n", mcpURL)
	fmt.Printf("  内置工具 : %d 个\n", len(registry))
	fmt.Printf("  监听地址 : %s\n", addr)
	if *token != "" {
		fmt.Println("  Bearer   : 已启用（请求需带 Authorization 头）")
	}
	fmt.Println("  ─────────────────────────────────────────────")
	fmt.Println("  关闭此窗口即停止服务。")
	fmt.Println()

	srv := &http.Server{Handler: mux}
	logs.add(LogEntry{Time: time.Now().Format("15:04:05"), Method: "server", Note: "启动 " + addr})

	if !*noopen {
		go func() {
			time.Sleep(400 * time.Millisecond)
			openBrowser(page)
		}()
	}
	if err := srv.Serve(ln); err != nil && err != http.ErrServerClosed {
		fmt.Println("[服务异常]", err)
	}
}

func handlePanel(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/" {
		http.NotFound(w, r)
		return
	}
	b, err := assets.ReadFile("ui/panel.html")
	if err != nil {
		http.Error(w, "panel missing", 500)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Write(b)
}

func handleBG(w http.ResponseWriter, r *http.Request) {
	// exe 同级目录若放了 bg.webp，优先用它（换图不必重新编译）
	if exe, err := os.Executable(); err == nil {
		if b, err := os.ReadFile(filepath.Join(filepath.Dir(exe), "bg.webp")); err == nil {
			w.Header().Set("Content-Type", "image/webp")
			w.Header().Set("Cache-Control", "no-cache")
			w.Write(b)
			return
		}
	}
	b, err := assets.ReadFile("ui/bg.webp")
	if err != nil {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", "image/webp")
	w.Header().Set("Cache-Control", "public, max-age=86400")
	w.Write(b)
}

func handleDisclaimer(w http.ResponseWriter, r *http.Request) {
	b, err := assets.ReadFile("ui/disclaimer.md")
	if err != nil {
		http.Error(w, "missing", 500)
		return
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Write(b)
}

func handleStatus(w http.ResponseWriter, r *http.Request) {
	items, total, toolRun := logs.snapshot()
	tools := []map[string]any{}
	for _, t := range registry {
		tools = append(tools, map[string]any{"name": t.Name, "description": t.Desc, "builtin": true, "category": categoryOf(t.Name)})
	}
	ext := []map[string]any{}
	if p, ok := findBPB(); ok {
		ext = append(ext, map[string]any{"name": "bypassbehinder", "path": p})
	}
	for _, n := range externalNames() {
		if p, ok := findExternal(n); ok {
			ext = append(ext, map[string]any{"name": n, "path": p})
		}
	}
	writeJSON(w, 200, map[string]any{
		"product":    serverTag,
		"version":    version,
		"author":     "长安宁",
		"uptime":     int(time.Since(startAt).Seconds()),
		"port":       cfg.Port,
		"host":       cfg.Host,
		"token":      cfg.Token != "",
		"tools":      tools,
		"categories": categoryOrder,
		"external":   ext,
		"requests":   total,
		"calls":      toolRun,
		"logs":       items,
		"os":         runtime.GOOS + "/" + runtime.GOARCH,
	})
}

func handleShutdown(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, 405, map[string]any{"error": "POST only"})
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true})
	go func() {
		time.Sleep(200 * time.Millisecond)
		os.Exit(0)
	}()
}
