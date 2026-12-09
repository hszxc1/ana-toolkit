package main

import (
	"bytes"
	"crypto/md5"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/tls"
	_ "embed"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"golang.org/x/text/encoding/simplifiedchinese"
)

type Tool struct {
	Name   string         `json:"name"`
	Desc   string         `json:"description"`
	Schema map[string]any `json:"inputSchema"`
	Fn     func(map[string]any) (any, error)
}

func S(desc string) map[string]any { return map[string]any{"type": "string", "description": desc} }
func I(desc string) map[string]any { return map[string]any{"type": "integer", "description": desc} }
func B(desc string) map[string]any { return map[string]any{"type": "boolean", "description": desc} }

func schema(props map[string]any, req ...string) map[string]any {
	if props == nil {
		props = map[string]any{}
	}
	return map[string]any{"type": "object", "properties": props, "required": req}
}

func aStr(m map[string]any, k, def string) string {
	if v, ok := m[k]; ok {
		if s, ok := v.(string); ok && s != "" {
			return s
		}
	}
	return def
}

func aInt(m map[string]any, k string, def int) int {
	switch v := m[k].(type) {
	case float64:
		return int(v)
	case string:
		if n, err := strconv.Atoi(v); err == nil {
			return n
		}
	}
	return def
}

func aBool(m map[string]any, k string, def bool) bool {
	if v, ok := m[k].(bool); ok {
		return v
	}
	return def
}

// ---------------- 工具实现 ----------------

func tSysInfo(a map[string]any) (any, error) {
	hn, _ := os.Hostname()
	ips := []string{}
	if addrs, err := net.InterfaceAddrs(); err == nil {
		for _, ad := range addrs {
			if ipn, ok := ad.(*net.IPNet); ok && !ipn.IP.IsLoopback() && ipn.IP.To4() != nil {
				ips = append(ips, ipn.IP.String())
			}
		}
	}
	sort.Strings(ips)
	return map[string]any{
		"ok":       true,
		"product":  serverTag,
		"version":  version,
		"os":       runtime.GOOS,
		"arch":     runtime.GOARCH,
		"hostname": hn,
		"go":       runtime.Version(),
		"cpus":     runtime.NumCPU(),
		"lan_ips":  ips,
		"port":     cfg.Port,
		"tools":    len(registry),
		"uptime":   int(time.Since(startAt).Seconds()),
	}, nil
}

func tToolList(a map[string]any) (any, error) {
	kw := strings.ToLower(aStr(a, "keyword", ""))
	rows := []map[string]any{}
	for _, t := range registry {
		if kw != "" && !strings.Contains(strings.ToLower(t.Name), kw) {
			continue
		}
		rows = append(rows, map[string]any{"name": t.Name, "description": t.Desc, "builtin": true})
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
	emb := []map[string]any{}
	for n := range packs {
		emb = append(emb, map[string]any{"name": n, "builtin": true, "hint": "tool_run name=" + n})
	}
	sort.Slice(emb, func(i, j int) bool { return emb[i]["name"].(string) < emb[j]["name"].(string) })
	return map[string]any{"ok": true, "count": len(rows), "tools": rows, "external": ext, "embedded_packs": emb}, nil
}

func tDNS(a map[string]any) (any, error) {
	domain := strings.TrimSpace(aStr(a, "domain", ""))
	if domain == "" {
		return nil, fmt.Errorf("domain 不能为空")
	}
	rtype := strings.ToUpper(aStr(a, "type", "A"))
	res := map[string]any{"ok": true, "domain": domain, "type": rtype}
	switch rtype {
	case "A", "AAAA":
		ips, err := net.LookupIP(domain)
		if err != nil {
			return map[string]any{"ok": false, "output": err.Error()}, nil
		}
		out := []string{}
		for _, ip := range ips {
			if (rtype == "A" && ip.To4() != nil) || (rtype == "AAAA" && ip.To4() == nil) {
				out = append(out, ip.String())
			}
		}
		sort.Strings(out)
		res["records"] = out
	case "CNAME":
		c, err := net.LookupCNAME(domain)
		if err != nil {
			return map[string]any{"ok": false, "output": err.Error()}, nil
		}
		res["records"] = []string{c}
	case "NS":
		ns, err := net.LookupNS(domain)
		if err != nil {
			return map[string]any{"ok": false, "output": err.Error()}, nil
		}
		out := []string{}
		for _, n := range ns {
			out = append(out, n.Host)
		}
		res["records"] = out
	case "MX":
		mx, err := net.LookupMX(domain)
		if err != nil {
			return map[string]any{"ok": false, "output": err.Error()}, nil
		}
		out := []string{}
		for _, m := range mx {
			out = append(out, fmt.Sprintf("%d %s", m.Pref, m.Host))
		}
		res["records"] = out
	case "TXT":
		tx, err := net.LookupTXT(domain)
		if err != nil {
			return map[string]any{"ok": false, "output": err.Error()}, nil
		}
		res["records"] = tx
	default:
		return nil, fmt.Errorf("不支持的 type: %s（可选 A/AAAA/CNAME/NS/MX/TXT）", rtype)
	}
	return res, nil
}

func expandPorts(spec string) ([]int, error) {
	spec = strings.TrimSpace(spec)
	if spec == "" {
		spec = "21,22,23,25,53,80,110,135,139,143,443,445,1433,1521,3306,3389,5432,6379,7001,8080,8081,8443,9000,9200,11211,27017"
	}
	seen := map[int]bool{}
	out := []int{}
	for _, part := range strings.Split(spec, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		if strings.Contains(part, "-") {
			ab := strings.SplitN(part, "-", 2)
			lo, err1 := strconv.Atoi(strings.TrimSpace(ab[0]))
			hi, err2 := strconv.Atoi(strings.TrimSpace(ab[1]))
			if err1 != nil || err2 != nil || lo < 1 || hi > 65535 || lo > hi {
				return nil, fmt.Errorf("端口区间不合法: %s", part)
			}
			for p := lo; p <= hi; p++ {
				if !seen[p] {
					seen[p] = true
					out = append(out, p)
				}
			}
			continue
		}
		p, err := strconv.Atoi(part)
		if err != nil || p < 1 || p > 65535 {
			return nil, fmt.Errorf("端口不合法: %s", part)
		}
		if !seen[p] {
			seen[p] = true
			out = append(out, p)
		}
	}
	if len(out) > 4096 {
		return nil, fmt.Errorf("端口数量 %d 超过上限 4096，请缩小范围", len(out))
	}
	return out, nil
}

func tPortScan(a map[string]any) (any, error) {
	target := strings.TrimSpace(aStr(a, "target", ""))
	if target == "" {
		return nil, fmt.Errorf("target 不能为空")
	}
	ports, err := expandPorts(aStr(a, "ports", ""))
	if err != nil {
		return nil, err
	}
	timeout := time.Duration(aInt(a, "timeout_ms", 800)) * time.Millisecond
	conc := aInt(a, "concurrency", 200)
	if conc < 1 || conc > 512 {
		conc = 200
	}
	t0 := time.Now()
	open := []int{}
	var mu sync.Mutex
	var wg sync.WaitGroup
	sem := make(chan struct{}, conc)
	addr := target
	if _, _, e := net.SplitHostPort(addr); e != nil {
		addr = net.JoinHostPort(target, "0")
	}
	hostOnly := target
	if h, _, e := net.SplitHostPort(addr); e == nil {
		hostOnly = h
	}
	for _, p := range ports {
		wg.Add(1)
		sem <- struct{}{}
		go func(port int) {
			defer wg.Done()
			defer func() { <-sem }()
			c, e := net.DialTimeout("tcp", net.JoinHostPort(hostOnly, strconv.Itoa(port)), timeout)
			if e == nil {
				c.Close()
				mu.Lock()
				open = append(open, port)
				mu.Unlock()
			}
		}(p)
	}
	wg.Wait()
	sort.Ints(open)
	return map[string]any{
		"ok":      true,
		"target":  target,
		"scanned": len(ports),
		"open":    open,
		"count":   len(open),
		"elapsed": round(time.Since(t0).Seconds()),
		"note":    "TCP 连接扫描（无需管理员权限，不等于 SYN 扫描）",
	}, nil
}

func round(f float64) float64 {
	return float64(int(f*100)) / 100
}

func doRequest(method, rawurl string, headers map[string]string, body string, timeout int, follow bool) (*http.Response, []byte, time.Duration, error) {
	tr := &http.Transport{
		TLSClientConfig:   &tls.Config{InsecureSkipVerify: true},
		DisableKeepAlives: true,
	}
	cli := &http.Client{Transport: tr, Timeout: time.Duration(timeout) * time.Second}
	if !follow {
		cli.CheckRedirect = func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		}
	}
	var rd *strings.Reader
	if body != "" {
		rd = strings.NewReader(body)
	} else {
		rd = strings.NewReader("")
	}
	req, err := http.NewRequest(strings.ToUpper(method), rawurl, rd)
	if err != nil {
		return nil, nil, 0, err
	}
	req.Header.Set("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) ANA-Toolkit/"+version)
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	t0 := time.Now()
	resp, err := cli.Do(req)
	if err != nil {
		return nil, nil, time.Since(t0), err
	}
	defer resp.Body.Close()
	buf := make([]byte, 0, 64*1024)
	tmp := make([]byte, 8192)
	total := 0
	for {
		n, e := resp.Body.Read(tmp)
		if n > 0 {
			total += n
			if len(buf) < 30*1024 {
				buf = append(buf, tmp[:n]...)
			}
		}
		if e != nil {
			break
		}
	}
	return resp, buf, time.Since(t0), nil
}

func tHTTPRequest(a map[string]any) (any, error) {
	rawurl := strings.TrimSpace(aStr(a, "url", ""))
	if rawurl == "" {
		return nil, fmt.Errorf("url 不能为空")
	}
	if !strings.HasPrefix(rawurl, "http://") && !strings.HasPrefix(rawurl, "https://") {
		rawurl = "http://" + rawurl
	}
	headers := map[string]string{}
	if hm, ok := a["headers"].(map[string]any); ok {
		for k, v := range hm {
			if s, ok := v.(string); ok {
				headers[k] = s
			}
		}
	}
	resp, body, el, err := doRequest(aStr(a, "method", "GET"), rawurl, headers, aStr(a, "body", ""), aInt(a, "timeout", 20), aBool(a, "follow", true))
	if err != nil {
		return map[string]any{"ok": false, "output": err.Error(), "elapsed": round(el.Seconds())}, nil
	}
	return map[string]any{
		"ok":      true,
		"status":  resp.StatusCode,
		"headers": resp.Header,
		"length":  len(body),
		"body":    string(body),
		"elapsed": round(el.Seconds()),
	}, nil
}

var securityHeaders = []string{
	"Content-Security-Policy", "Strict-Transport-Security", "X-Frame-Options",
	"X-Content-Type-Options", "Referrer-Policy", "Permissions-Policy",
}

func tWebHeaders(a map[string]any) (any, error) {
	rawurl := strings.TrimSpace(aStr(a, "url", ""))
	if rawurl == "" {
		return nil, fmt.Errorf("url 不能为空")
	}
	if !strings.HasPrefix(rawurl, "http://") && !strings.HasPrefix(rawurl, "https://") {
		rawurl = "http://" + rawurl
	}
	resp, _, el, err := doRequest("GET", rawurl, map[string]string{}, "", aInt(a, "timeout", 20), false)
	if err != nil {
		return map[string]any{"ok": false, "output": err.Error()}, nil
	}
	missing := []string{}
	for _, h := range securityHeaders {
		if resp.Header.Get(h) == "" {
			missing = append(missing, h)
		}
	}
	return map[string]any{
		"ok":          true,
		"status":      resp.StatusCode,
		"server":      resp.Header.Get("Server"),
		"powered_by":  resp.Header.Get("X-Powered-By"),
		"headers":     resp.Header,
		"missing":     missing,
		"missing_num": len(missing),
		"elapsed":     round(el.Seconds()),
	}, nil
}

func tCertInfo(a map[string]any) (any, error) {
	host := strings.TrimSpace(aStr(a, "host", ""))
	if host == "" {
		return nil, fmt.Errorf("host 不能为空")
	}
	if _, _, e := net.SplitHostPort(host); e != nil {
		host = net.JoinHostPort(host, "443")
	}
	d := &net.Dialer{Timeout: 8 * time.Second}
	conn, err := tls.DialWithDialer(d, "tcp", host, &tls.Config{InsecureSkipVerify: true})
	if err != nil {
		return map[string]any{"ok": false, "output": err.Error()}, nil
	}
	defer conn.Close()
	certs := conn.ConnectionState().PeerCertificates
	if len(certs) == 0 {
		return map[string]any{"ok": false, "output": "未取到证书"}, nil
	}
	c := certs[0]
	days := int(time.Until(c.NotAfter).Hours() / 24)
	return map[string]any{
		"ok":         true,
		"subject":    c.Subject.String(),
		"issuer":     c.Issuer.String(),
		"dns_names":  c.DNSNames,
		"not_before": c.NotBefore.Format("2006-01-02 15:04:05"),
		"not_after":  c.NotAfter.Format("2006-01-02 15:04:05"),
		"days_left":  days,
		"expired":    days < 0,
		"serial":     c.SerialNumber.String(),
	}, nil
}

func tEncode(a map[string]any) (any, error) {
	op := strings.ToLower(aStr(a, "op", "b64e"))
	in := aStr(a, "input", "")
	switch op {
	case "b64e":
		return map[string]any{"ok": true, "result": base64.StdEncoding.EncodeToString([]byte(in))}, nil
	case "b64d":
		b, err := base64.StdEncoding.DecodeString(strings.TrimSpace(in))
		if err != nil {
			b, err = base64.RawStdEncoding.DecodeString(strings.TrimSpace(in))
		}
		if err != nil {
			b, err = base64.URLEncoding.DecodeString(strings.TrimSpace(in))
		}
		if err != nil {
			return map[string]any{"ok": false, "output": "不是合法的 base64: " + err.Error()}, nil
		}
		return map[string]any{"ok": true, "result": string(b)}, nil
	case "urle":
		return map[string]any{"ok": true, "result": url.QueryEscape(in)}, nil
	case "urld":
		s, err := url.QueryUnescape(in)
		if err != nil {
			return map[string]any{"ok": false, "output": err.Error()}, nil
		}
		return map[string]any{"ok": true, "result": s}, nil
	case "hexe":
		return map[string]any{"ok": true, "result": hex.EncodeToString([]byte(in))}, nil
	case "hexd":
		b, err := hex.DecodeString(strings.TrimSpace(in))
		if err != nil {
			return map[string]any{"ok": false, "output": err.Error()}, nil
		}
		return map[string]any{"ok": true, "result": string(b)}, nil
	case "hash":
		algo := strings.ToLower(aStr(a, "algo", "sha256"))
		switch algo {
		case "md5":
			s := md5.Sum([]byte(in))
			return map[string]any{"ok": true, "algo": "md5", "result": hex.EncodeToString(s[:])}, nil
		case "sha1":
			s := sha1.Sum([]byte(in))
			return map[string]any{"ok": true, "algo": "sha1", "result": hex.EncodeToString(s[:])}, nil
		default:
			s := sha256.Sum256([]byte(in))
			return map[string]any{"ok": true, "algo": "sha256", "result": hex.EncodeToString(s[:])}, nil
		}
	}
	return nil, fmt.Errorf("不支持的 op: %s（b64e/b64d/urle/urld/hexe/hexd/hash）", op)
}

var externalWhitelist = []string{"nmap", "nuclei", "httpx", "subfinder", "naabu", "ffuf", "katana", "dalfox", "fscan", "sqlmap"}

func externalNames() []string { return externalWhitelist }

func findExternal(name string) (string, bool) {
	exe := name
	if runtime.GOOS == "windows" {
		exe += ".exe"
	}
	dirs := []string{"bin", filepath.Join(".", "bin"), filepath.Join("tools", "bin")}
	for _, d := range dirs {
		p := filepath.Join(d, exe)
		if st, err := os.Stat(p); err == nil && !st.IsDir() {
			abs, _ := filepath.Abs(p)
			return abs, true
		}
	}
	if p, err := exec.LookPath(exe); err == nil {
		return p, true
	}
	return "", false
}

func tToolRun(a map[string]any) (any, error) {
	name := strings.TrimSpace(aStr(a, "name", ""))
	if name == "" {
		return nil, fmt.Errorf("name 不能为空")
	}
	allowed := false
	for _, n := range externalWhitelist {
		if strings.EqualFold(n, name) {
			allowed = true
			name = n
			break
		}
	}
	if !allowed {
		for _, c := range cliRegistry {
			if strings.EqualFold(c.Tool, name) {
				allowed = true
				name = c.Tool
				break
			}
		}
	}
	if !allowed {
		return map[string]any{"ok": false, "output": "公开版只允许调用: " + strings.Join(externalWhitelist, ", ")}, nil
	}
	if _, isPack := packs[strings.ToLower(name)]; isPack {
		return runPack(strings.ToLower(name), aStr(a, "args", ""), aInt(a, "timeout", 300))
	}
	p, ok := findExternal(name)
	if !ok {
		return map[string]any{"ok": false, "output": "本机未检测到 " + name + "，请把它放进 exe 同目录的 bin\\ 文件夹"}, nil
	}
	args := aStr(a, "args", "")
	timeout := aInt(a, "timeout", 300)
	var cmd *exec.Cmd
	if runtime.GOOS == "windows" {
		line := "\"" + p + "\" " + args
		cmd = exec.Command("cmd", "/c", line)
	} else {
		cmd = exec.Command("sh", "-c", "\""+p+"\" "+args)
	}
	type res struct {
		out []byte
		err error
	}
	ch := make(chan res, 1)
	t0 := time.Now()
	go func() {
		o, e := cmd.CombinedOutput()
		ch <- res{o, e}
	}()
	select {
	case r := <-ch:
		out := string(r.out)
		if len(out) > 30000 {
			out = "...(截断)\n" + out[len(out)-30000:]
		}
		code := 0
		if r.err != nil {
			code = -1
			if ee, ok := r.err.(*exec.ExitError); ok {
				code = ee.ExitCode()
			}
		}
		return map[string]any{"ok": code == 0, "exit_code": code, "output": out, "elapsed": round(time.Since(t0).Seconds())}, nil
	case <-time.After(time.Duration(timeout) * time.Second):
		if cmd.Process != nil {
			cmd.Process.Kill()
		}
		return map[string]any{"ok": false, "exit_code": -1, "output": fmt.Sprintf("timeout %ds 后强制结束", timeout)}, nil
	}
}

// ---- ByPassBehinder（冰蝎 WebShell 免杀生成，Tas9er）----

//go:embed assets/ByPassBehinder.exe
var bpbEmbedded []byte

// ensureBPB 先找本机现成的，找不到就把内置副本释放到 %LocalAppData%\ANA-Toolkit\bin
func ensureBPB() (string, error) {
	if p, ok := findBPB(); ok {
		return p, nil
	}
	if runtime.GOOS != "windows" {
		return "", fmt.Errorf("ByPassBehinder 是 Windows 程序，当前系统不可用")
	}
	base, err := os.UserCacheDir()
	if err != nil || base == "" {
		base = os.TempDir()
	}
	dir := filepath.Join(base, "ANA-Toolkit", "bin")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return "", fmt.Errorf("创建释放目录失败: %v", err)
	}
	p := filepath.Join(dir, "ByPassBehinder.exe")
	if st, err := os.Stat(p); err == nil && st.Size() == int64(len(bpbEmbedded)) {
		return p, nil
	}
	tmp := p + ".tmp"
	if err := os.WriteFile(tmp, bpbEmbedded, 0o755); err != nil {
		return "", fmt.Errorf("释放内置程序失败（可能被杀软拦截，加白名单后重试）: %v", err)
	}
	if err := os.Rename(tmp, p); err != nil {
		os.Remove(tmp)
		return "", fmt.Errorf("落盘失败: %v", err)
	}
	return p, nil
}

func findBPB() (string, bool) {
	if os.Getenv("ANA_BPB_EMBED_ONLY") == "1" {
		return "", false
	}
	if v := os.Getenv("ANA_BPB_PATH"); v != "" {
		if st, err := os.Stat(v); err == nil && !st.IsDir() {
			return v, true
		}
	}
	exe, _ := os.Executable()
	base := filepath.Dir(exe)
	cands := []string{
		filepath.Join(base, "bin", "ByPassBehinder.exe"),
		filepath.Join(base, "ByPassBehinder.exe"),
	}
	if m, _ := filepath.Glob(`D:\ana\Global\apps\ByPassBehinder\*\ByPassBehinder.exe`); len(m) > 0 {
		sort.Strings(m)
		cands = append(cands, m[len(m)-1])
	}
	cands = append(cands, `D:\ana\Global\shims\bypassbehinder.exe`)
	for _, c := range cands {
		if st, err := os.Stat(c); err == nil && !st.IsDir() {
			return c, true
		}
	}
	return "", false
}

func gbkToText(b []byte) string {
	if utf8.Valid(b) {
		return string(b)
	}
	if out, err := simplifiedchinese.GBK.NewDecoder().Bytes(b); err == nil {
		return string(out)
	}
	return strings.ToValidUTF8(string(b), "?")
}

// tByPassGenerate 自动喂选项，收集生成出来的文件（不回传源码内容，只给路径/大小/哈希）
func tByPassGenerate(p, source string, a map[string]any) (any, error) {
	alias := map[string]string{
		"1": "1", "asp": "1",
		"2": "2", "aspx": "2", "asp.net": "2", "net": "2",
		"3": "3", "php": "3",
		"4": "4", "jsp": "4",
		"5": "5", "jspx": "5",
		"6": "6", "all": "6",
	}
	choice := strings.ToLower(strings.TrimSpace(aStr(a, "type", "3")))
	num, ok := alias[choice]
	if !ok {
		return map[string]any{"ok": false, "output": "type 只支持 1-6 或 asp/aspx/php/jsp/jspx/all"}, nil
	}

	dir := aStr(a, "dir", "")
	if dir == "" {
		base, err := os.UserCacheDir()
		if err != nil || base == "" {
			base = os.TempDir()
		}
		dir = filepath.Join(base, "ANA-Toolkit", "out", time.Now().Format("20060102-150405"))
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return map[string]any{"ok": false, "output": "创建输出目录失败: " + err.Error()}, nil
	}
	before := map[string]bool{}
	if es, err := os.ReadDir(dir); err == nil {
		for _, e := range es {
			before[e.Name()] = true
		}
	}

	// 程序固定把文件写在自己所在目录，先记一份快照
	exeDir := filepath.Dir(p)
	beforeExe := map[string]bool{}
	if es, err := os.ReadDir(exeDir); err == nil {
		for _, e := range es {
			beforeExe[e.Name()] = true
		}
	}

	cmd := exec.Command(p)
	cmd.Dir = dir
	stdin, err := cmd.StdinPipe()
	if err != nil {
		return map[string]any{"ok": false, "output": err.Error()}, nil
	}
	var buf bytes.Buffer
	cmd.Stdout = &buf
	cmd.Stderr = &buf
	if err := cmd.Start(); err != nil {
		return map[string]any{"ok": false, "output": "启动失败: " + err.Error()}, nil
	}
	io.WriteString(stdin, num+"\r\n")
	if pw := aStr(a, "password", ""); pw != "" {
		io.WriteString(stdin, pw+"\r\n")
	}
	stdin.Close()

	wait := aInt(a, "wait", 6)
	if wait < 2 {
		wait = 2
	}
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	killed := false
	select {
	case <-done:
	case <-time.After(time.Duration(wait) * time.Second):
		killed = true
		if cmd.Process != nil {
			cmd.Process.Kill()
		}
		<-done
	}
	time.Sleep(300 * time.Millisecond)

	// 把 exe 目录里新增的文件搬进 dir
	if exeDir != dir {
		if es, err := os.ReadDir(exeDir); err == nil {
			for _, e := range es {
				n := e.Name()
				if e.IsDir() || beforeExe[n] || before[n] || n == filepath.Base(p) {
					continue
				}
				src := filepath.Join(exeDir, n)
				dst := filepath.Join(dir, n)
				if err := os.Rename(src, dst); err != nil {
					if b, err2 := os.ReadFile(src); err2 == nil {
						if os.WriteFile(dst, b, 0o644) == nil {
							os.Remove(src)
						}
					}
				}
			}
		}
	}

	files := []map[string]any{}
	collect := func(d string) {
		es, err := os.ReadDir(d)
		if err != nil {
			return
		}
		for _, e := range es {
			if e.IsDir() || before[e.Name()] {
				continue
			}
			fp := filepath.Join(d, e.Name())
			if st, err := os.Stat(fp); err != nil || st.Size() == 0 {
				continue
			}
			b, err := os.ReadFile(fp)
			if err != nil {
				continue
			}
			sum := sha256.Sum256(b)
			files = append(files, map[string]any{"name": e.Name(), "path": fp, "size": len(b), "sha256": hex.EncodeToString(sum[:])})
		}
	}
	collect(dir)

	out := gbkToText(buf.Bytes())
	if len(out) > 8000 {
		out = "...(截断)\n" + out[len(out)-8000:]
	}
	note := "生成物在 dir 里，返回只给文件名/大小/哈希，不回传源码内容"
	if killed {
		note += "；程序在等待后续输入，已按 wait 超时结束"
	}
	return map[string]any{
		"ok": len(files) > 0, "choice": num, "dir": dir, "files": files,
		"count": len(files), "output": out, "source": source, "note": note,
	}, nil
}

func tByPassBehinder(a map[string]any) (any, error) {
	p, err := ensureBPB()
	if err != nil {
		return map[string]any{"ok": false, "output": err.Error()}, nil
	}
	source := "本机"
	if ext, ok := findBPB(); !ok || ext != p {
		source = "内置释放"
	}
	action := aStr(a, "action", "launch")
	if action == "generate" {
		return tByPassGenerate(p, source, a)
	}
	if action == "check" {
		b, err := os.ReadFile(p)
		if err != nil {
			return map[string]any{"ok": false, "path": p, "output": err.Error()}, nil
		}
		sum := md5.Sum(b)
		return map[string]any{
			"ok":     true,
			"path":   p,
			"size":   len(b),
			"md5":    hex.EncodeToString(sum[:]),
			"source": source,
			"note":   "仅确认文件就绪，未启动窗口",
		}, nil
	}
	if action == "run" {
		line := "\"" + p + "\" " + aStr(a, "args", "")
		timeout := aInt(a, "timeout", 120)
		type res struct {
			out []byte
			err error
		}
		cmd := exec.Command("cmd", "/c", line)
		cmd.Dir = filepath.Dir(p)
		ch := make(chan res, 1)
		t0 := time.Now()
		go func() { o, e := cmd.CombinedOutput(); ch <- res{o, e} }()
		select {
		case r := <-ch:
			out := string(r.out)
			if len(out) > 30000 {
				out = "...(截断)\n" + out[len(out)-30000:]
			}
			code := 0
			if r.err != nil {
				code = -1
				if ee, ok := r.err.(*exec.ExitError); ok {
					code = ee.ExitCode()
				}
			}
			return map[string]any{"ok": code == 0, "path": p, "source": source, "exit_code": code, "output": out, "elapsed": round(time.Since(t0).Seconds())}, nil
		case <-time.After(time.Duration(timeout) * time.Second):
			if cmd.Process != nil {
				cmd.Process.Kill()
			}
			return map[string]any{"ok": false, "path": p, "output": fmt.Sprintf("timeout %ds 后强制结束（GUI/交互式程序请用 action=launch）", timeout)}, nil
		}
	}
	cmd := exec.Command("cmd", "/c", "start", "", p)
	cmd.Dir = filepath.Dir(p)
	if err := cmd.Start(); err != nil {
		return map[string]any{"ok": false, "path": p, "output": err.Error()}, nil
	}
	go cmd.Wait()
	return map[string]any{
		"ok":     true,
		"path":   p,
		"pid":    cmd.Process.Pid,
		"action": "launch",
		"note":   "已在独立窗口打开 ByPassBehinder；交互操作请在窗口里进行，输出不回到本面板",
	}, nil
}

var registry []Tool

func init() {
	registry = []Tool{
		{Name: "sys_info", Desc: "查看运行环境：系统、架构、局域网 IP、服务端口、工具数", Schema: schema(nil), Fn: tSysInfo},
		{Name: "tool_list", Desc: "列出内置工具，以及本机 bin\\ 目录里检测到的外部工具", Schema: schema(map[string]any{"keyword": S("按名字过滤，可空")}), Fn: tToolList},
		{Name: "dns_lookup", Desc: "域名解析：A / AAAA / CNAME / NS / MX / TXT，判断是否接入 CDN", Schema: schema(map[string]any{"domain": S("根域名"), "type": S("A/AAAA/CNAME/NS/MX/TXT，默认 A")}, "domain"), Fn: tDNS},
		{Name: "port_scan", Desc: "TCP 端口扫描（连接扫描，无需管理员权限），支持端口区间", Schema: schema(map[string]any{"target": S("IP 或域名"), "ports": S("如 80,443,8000-8100，留空扫常见 26 个端口"), "timeout_ms": I("单端口超时毫秒，默认 800"), "concurrency": I("并发数，默认 200")}, "target"), Fn: tPortScan},
		{Name: "http_request", Desc: "发送任意 HTTP 请求：自定义方法、请求头、请求体，可关闭跳转跟随", Schema: schema(map[string]any{"url": S("完整 URL"), "method": S("GET/POST/...，默认 GET"), "headers": map[string]any{"type": "object", "description": "请求头键值对"}, "body": S("请求体"), "timeout": I("秒，默认 20"), "follow": B("是否跟随跳转，默认 true")}, "url"), Fn: tHTTPRequest},
		{Name: "web_headers", Desc: "抓响应头并审计安全头缺失（CSP/HSTS/X-Frame-Options 等）", Schema: schema(map[string]any{"url": S("完整 URL"), "timeout": I("秒，默认 20")}, "url"), Fn: tWebHeaders},
		{Name: "cert_info", Desc: "读取 HTTPS 证书：颁发者、SAN、到期天数", Schema: schema(map[string]any{"host": S("域名或 host:port")}, "host"), Fn: tCertInfo},
		{Name: "encode_tool", Desc: "编解码与哈希：base64 / url / hex / sha256 / sha1 / md5", Schema: schema(map[string]any{"op": S("b64e/b64d/urle/urld/hexe/hexd/hash"), "input": S("原文"), "algo": S("hash 时用：sha256/sha1/md5")}, "op", "input"), Fn: tEncode},
		{Name: "tool_run", Desc: "调用内置渗透工具（nmap/sqlmap/httpx/subfinder/naabu/katana/ffuf/dalfox/fscan）或 bin\\ 下外部工具", Schema: schema(map[string]any{"name": S("工具名，如 nmap"), "args": S("命令行参数"), "timeout": I("秒，默认 300")}, "name"), Fn: tToolRun},
		{Name: "nuclei", Desc: "内置 Nuclei 扫描引擎（v3.11.1 + 1.4 万模板，免安装）：漏洞扫描、技术指纹、指纹识别", Schema: schema(map[string]any{"action": S("scan=扫描（默认）；check=检查引擎与模板；version=版本；update_templates=重解压内置模板"), "target": S("单个目标，如 https://example.com"), "targets": S("多目标，逗号或换行分隔"), "severity": S("默认 critical,high,medium,low"), "tags": S("按标签筛选，如 cve,rce,tech"), "exclude_tags": S("排除标签"), "template": S("指定模板路径或 ID，留空用内置全库"), "rate_limit": I("每秒请求数，默认 150"), "concurrency": I("并发模板数，默认 25"), "timeout": I("单请求超时秒，默认 10"), "max_time": I("整体超时秒，默认 300"), "extra": S("附加原始参数，如 -header \"X: 1\"")}), Fn: tNuclei},
		{Name: "bypass_behinder", Desc: "启动 ByPassBehinder（冰蝎 WebShell 免杀生成，Tas9er）", Schema: schema(map[string]any{"action": S("launch=开窗口（默认）；generate=自动生成；run=命令行执行；check=只检查文件"), "args": S("action=run 时的参数"), "timeout": I("action=run 的超时秒数，默认 120"), "type": S("generate 时选：1/asp、2/aspx、3/php、4/jsp、5/jspx、6/all"), "password": S("generate 时可选，默认 Tas9er"), "dir": S("generate 输出目录，留空自动"), "wait": I("generate 等待秒数，默认 6")}), Fn: tByPassBehinder},
	}
	registry = append(registry, cliTools()...)
}
