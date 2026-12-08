package main

import (
	"archive/zip"
	"bufio"
	"bytes"
	"context"
	_ "embed"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

//go:embed assets/nuclei.zip
var nucleiZip []byte

//go:embed assets/nuclei-templates.zip
var nucleiTplZip []byte

const nucleiEngineVer = "3.11.1"

func anaDir(sub ...string) string {
	base, err := os.UserCacheDir()
	if err != nil || base == "" {
		base = os.TempDir()
	}
	parts := append([]string{base, "ANA-Toolkit"}, sub...)
	return filepath.Join(parts...)
}

func unzipBytes(data []byte, dest string) (int, error) {
	zr, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		return 0, err
	}
	root := filepath.Clean(dest)
	n := 0
	for _, f := range zr.File {
		name := filepath.FromSlash(f.Name)
		p := filepath.Join(root, name)
		if p != root && !strings.HasPrefix(p, root+string(os.PathSeparator)) {
			continue
		}
		if f.FileInfo().IsDir() {
			os.MkdirAll(p, 0o755)
			continue
		}
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			continue
		}
		rc, err := f.Open()
		if err != nil {
			continue
		}
		w, err := os.Create(p)
		if err != nil {
			rc.Close()
			continue
		}
		_, cerr := io.Copy(w, rc)
		w.Close()
		rc.Close()
		if cerr == nil {
			n++
		}
	}
	return n, nil
}

// ensureNuclei 释放内置引擎，返回路径与来源说明
func ensureNuclei() (string, string, error) {
	exe := anaDir("bin", "nuclei.exe")
	if st, err := os.Stat(exe); err == nil && st.Size() > 1<<20 {
		return exe, "已就绪", nil
	}
	if len(nucleiZip) == 0 {
		return "", "", fmt.Errorf("产物里没有内置 nuclei 包")
	}
	zr, err := zip.NewReader(bytes.NewReader(nucleiZip), int64(len(nucleiZip)))
	if err != nil {
		return "", "", err
	}
	for _, f := range zr.File {
		if !strings.EqualFold(filepath.Base(f.Name), "nuclei.exe") {
			continue
		}
		if err := os.MkdirAll(filepath.Dir(exe), 0o755); err != nil {
			return "", "", err
		}
		rc, err := f.Open()
		if err != nil {
			return "", "", err
		}
		tmp := exe + ".part"
		w, err := os.Create(tmp)
		if err != nil {
			rc.Close()
			return "", "", err
		}
		_, cerr := io.Copy(w, rc)
		w.Close()
		rc.Close()
		if cerr != nil {
			os.Remove(tmp)
			return "", "", cerr
		}
		if err := os.Rename(tmp, exe); err != nil {
			os.Remove(tmp)
			return "", "", err
		}
		return exe, "已从内置包释放（v" + nucleiEngineVer + "）", nil
	}
	return "", "", fmt.Errorf("内置包里找不到 nuclei.exe")
}

func countYAML(dir string) int {
	n := 0
	filepath.WalkDir(dir, func(p string, d os.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if !d.IsDir() && (strings.HasSuffix(d.Name(), ".yaml") || strings.HasSuffix(d.Name(), ".yml")) {
			n++
			if n > 20000 {
				return io.EOF
			}
		}
		return nil
	})
	return n
}

// ensureTemplates 释放内置模板库；force=true 时重解压
func ensureTemplates(force bool) (string, int, error) {
	dir := anaDir("templates")
	marker := filepath.Join(dir, ".ana-tpl")
	if !force {
		if b, err := os.ReadFile(marker); err == nil && strings.TrimSpace(string(b)) != "" {
			return dir, countYAML(dir), nil
		}
	}
	if len(nucleiTplZip) == 0 {
		return dir, 0, fmt.Errorf("产物里没有内置模板库")
	}
	n, err := unzipBytes(nucleiTplZip, dir)
	if err != nil {
		return dir, n, err
	}
	os.WriteFile(marker, []byte(fmt.Sprintf("%s %s %d", nucleiEngineVer, time.Now().Format(time.RFC3339), n)), 0o644)
	return dir, countYAML(dir), nil
}

func runCapture(exe string, args []string, timeout time.Duration) (string, string, time.Duration, error) {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	start := time.Now()
	cmd := exec.CommandContext(ctx, exe, args...)
	var buf bytes.Buffer
	cmd.Stdout = &buf
	cmd.Stderr = &buf
	err := cmd.Run()
	out := buf.String()
	if len(out) > 300000 {
		out = out[:300000]
	}
	return out, "", time.Since(start), err
}

func tNuclei(a map[string]any) (any, error) {
	action := aStr(a, "action", "scan")
	exe, src, err := ensureNuclei()
	if err != nil {
		return map[string]any{"ok": false, "error": err.Error()}, nil
	}

	if action == "version" {
		out, _, d, _ := runCapture(exe, []string{"-version"}, 25*time.Second)
		return map[string]any{"ok": true, "engine": exe, "source": src, "version": nucleiEngineVer, "output": strings.TrimSpace(out), "elapsed_ms": d.Milliseconds()}, nil
	}

	tplDir, tplCount, tplErr := ensureTemplates(false)
	if tplErr != nil {
		return map[string]any{"ok": false, "error": "模板库解压失败: " + tplErr.Error()}, nil
	}

	if action == "check" || action == "update_templates" {
		if action == "update_templates" {
			_, tplCount, _ = ensureTemplates(true)
		}
		return map[string]any{
			"ok": true, "engine": exe, "engine_version": nucleiEngineVer, "source": src,
			"templates": tplDir, "template_files": tplCount,
		}, nil
	}

	target := strings.TrimSpace(aStr(a, "target", ""))
	targets := strings.TrimSpace(aStr(a, "targets", ""))
	if target == "" && targets == "" {
		return map[string]any{"ok": false, "error": "target 或 targets 至少给一个"}, nil
	}

	maxTime := aInt(a, "max_time", 300)
	if maxTime < 5 {
		maxTime = 5
	}
	outFile := filepath.Join(os.TempDir(), "ana-nuclei-"+strconv.FormatInt(time.Now().UnixNano(), 10)+".jsonl")
	defer os.Remove(outFile)

	args := []string{
		"-jsonl", "-silent", "-nc", "-ni", "-duc",
		"-o", outFile,
		"-timeout", strconv.Itoa(aInt(a, "timeout", 10)),
		"-rl", strconv.Itoa(aInt(a, "rate_limit", 150)),
		"-c", strconv.Itoa(aInt(a, "concurrency", 25)),
	}

	if tmpl := strings.TrimSpace(aStr(a, "template", "")); tmpl != "" {
		args = append(args, "-t", tmpl)
	} else {
		args = append(args, "-t", tplDir)
	}
	if sev := strings.TrimSpace(aStr(a, "severity", "critical,high,medium,low")); sev != "" {
		args = append(args, "-severity", sev)
	}
	if tags := strings.TrimSpace(aStr(a, "tags", "")); tags != "" {
		args = append(args, "-tags", tags)
	}
	if et := strings.TrimSpace(aStr(a, "exclude_tags", "")); et != "" {
		args = append(args, "-etags", et)
	}

	var listFile string
	if targets != "" {
		listFile = filepath.Join(os.TempDir(), "ana-nuclei-"+strconv.FormatInt(time.Now().UnixNano(), 10)+".txt")
		var lines []string
		for _, t := range strings.FieldsFunc(targets, func(r rune) bool { return r == ',' || r == '\n' || r == ';' }) {
			if t = strings.TrimSpace(t); t != "" {
				lines = append(lines, t)
			}
		}
		os.WriteFile(listFile, []byte(strings.Join(lines, "\n")), 0o644)
		defer os.Remove(listFile)
		args = append(args, "-l", listFile)
	} else {
		args = append(args, "-u", target)
	}

	if extra := strings.TrimSpace(aStr(a, "extra", "")); extra != "" {
		args = append(args, strings.Fields(extra)...)
	}

	out, _, elapsed, runErr := runCapture(exe, args, time.Duration(maxTime)*time.Second)

	findings := []map[string]any{}
	trimmed := false
	if f, err := os.Open(outFile); err == nil {
		sc := bufio.NewScanner(f)
		sc.Buffer(make([]byte, 1<<20), 4<<20)
		for sc.Scan() {
			line := strings.TrimSpace(sc.Text())
			if line == "" || !strings.HasPrefix(line, "{") {
				continue
			}
			var rec struct {
				TemplateID string `json:"template-id"`
				Info       struct {
					Name     string `json:"name"`
					Severity string `json:"severity"`
					Tags     any    `json:"tags"`
				} `json:"info"`
				Host        string `json:"host"`
				MatchedAt   string `json:"matched-at"`
				Type        string `json:"type"`
				MatcherName string `json:"matcher-name"`
				Extracted   any    `json:"extracted-results"`
			}
			if json.Unmarshal([]byte(line), &rec) != nil {
				continue
			}
			if len(findings) >= 500 {
				trimmed = true
				break
			}
			findings = append(findings, map[string]any{
				"template": rec.TemplateID, "name": rec.Info.Name, "severity": rec.Info.Severity,
				"host": rec.Host, "matched": rec.MatchedAt, "type": rec.Type,
				"matcher": rec.MatcherName, "tags": rec.Info.Tags, "extracted": rec.Extracted,
			})
		}
		f.Close()
	}

	res := map[string]any{
		"ok": true, "engine": exe, "engine_version": nucleiEngineVer, "source": src,
		"templates": tplDir, "template_files": tplCount,
		"count": len(findings), "findings": findings,
		"elapsed_ms": elapsed.Milliseconds(), "truncated": trimmed,
	}
	if runErr != nil {
		res["ok"] = len(findings) > 0
		res["note"] = "进程退出异常（可能是超时被杀）：" + runErr.Error()
	}
	// 只在没有命中或出错时回一点输出，避免把响应正文塞进 MCP 结果
	if len(out) > 0 && (len(findings) == 0 || runErr != nil) {
		tail := out
		if len(tail) > 1200 {
			tail = tail[len(tail)-1200:]
		}
		res["output_tail"] = tail
	}
	return res, nil
}
