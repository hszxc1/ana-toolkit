# ANA工具台 · 公开版（PC / Windows）源码 · v0.0.2

作者：长安宁

单个 165MB 的 exe：内置 MCP 服务 + 控制面板 + Nuclei 全库 + 9 个内嵌 CLI + 32 个外置 CLI 适配器 + ByPassBehinder，共 **52 个 MCP 函数**。

> 成品 exe 见 [Releases](../../releases)。仓库内是完整 Go 源码；`assets/` 里只是占位 zip（175 字节），真实工具包随 exe 分发，替换方式见 [`assets/README.md`](assets/README.md)。

![控制面板](docs/panel.png)

v0.0.2 的核心变化：把「一个 tool_run 拼字符串」升级成「一工具一函数」的 HexStrike 形态 —— 每个工具都有独立名字、独立参数 schema、结构化结果。

控制面板为**玻璃拟态**：毛玻璃卡片 + 背景羽翼插画 + 高光扫过；页面与背景图全部嵌进 exe，离线可渲染。`/bg.webp` 由内嵌文件输出，也可在 exe 同级放一张 `bg.webp` 覆盖，无需重新编译。

52 个工具在面板上按用途分成 7 组（系统与工具 4 / 资产与域名 9 / 端口与服务 6 / Web 探测 13 / 目录与爆破 6 / 漏洞利用 10 / 隧道与远程 4），分组表在 `category.go`，`/api/status` 每个工具都带 `category` 字段。

## 一、文件构成

| 文件 | 作用 |
|---|---|
| `main.go` / `mcp.go` | 入口、路由、MCP 协议 |
| `tools.go` | 系统/网络类工具、`tool_run`、注册表 |
| `tools_pack.go` | 9 个内嵌 CLI 的解压执行 `runPack` |
| `cli.go` | **通用 CLI 适配层**：schema 生成、argv 拼装、可执行文件定位、输出解析 |
| `cli_tools.go` | **工具矩阵**：41 条 `cliTool` 定义，一表同时驱动 schema 与命令行 |
| `nuclei.go` | Nuclei 引擎/模板释放与扫描 |
| `ui/panel.html` / `ui/disclaimer.md` | 控制面板、3444 字免责声明 |
| `assets/` | ByPassBehinder + 占位包（Nuclei 3.11.1、14,633 模板、9 个 CLI 的真实内容随 Release 分发） |
| `vendor/` | `golang.org/x/text`，离线可编译 |

## 二、52 个 MCP 函数

**基础 11**：`sys_info` `tool_list` `dns_lookup` `port_scan` `http_request` `web_headers` `cert_info` `encode_tool` `tool_run` `nuclei` `bypass_behinder`

**内嵌 CLI 9（语义化参数，v0.0.2 起不再只吃 args 字符串）**

| 函数 | 关键参数 |
|---|---|
| `nmap_scan` | target, ports, service(-sV), scripts(-sC), os, skip_ping, timing, nse |
| `sqlmap_scan` | url, data, cookie, param, level, risk, technique, tamper, dbs/tables/os_shell |
| `httpx_probe` | target/list, title, tech, status, cdn, json, threads |
| `subfinder_lookup` | domain, all, recursive, json |
| `naabu_portscan` | host, ports, top_ports, rate, json |
| `katana_crawl` | url, depth, js_crawl, headless, jsonl |
| `ffuf_fuzz` | url, wordlist, method, match_codes, filter_size, headers, data, threads |
| `dalfox_xss` | url, deep, blind, worker, format |
| `fscan_scan` | host, ports, no_ping, no_brute, no_poc, threads, timeout |

**外置 CLI 32**（自动在 `D:\ana\Global\apps\<tool>\current`、`D:\ana\Base\apps\...`、exe 同目录 `bin\`、PATH 里找）

- 信息收集：`dnsx_lookup` `uncover_query` `amass_enum` `gau_urls` `waybackurls_urls` `hakrawler_urls` `urlfinder_urls` `whois_lookup` `curl_request`
- 目录/参数：`gobuster_dir` `feroxbuster_dir` `dirsearch_scan` `arjun_param`
- 指纹/空间测绘：`whatweb_fingerprint` `tidefinger_scan` `quake_query`
- 漏洞：`afrog_scan` `nikto_scan` `commix_scan` `sstimap_scan` `osv_scan` `searchsploit_query`
- 内网：`fscan_scan` `gogo_scan` `evilwinrm_shell` `masscan_scan`
- 密码：`hydra_brute` `hashcat_crack`
- 隧道代理：`chisel_tunnel` `gost_proxy` `frpc_connect`
- 截图：`gowitness_shot`

> 统计口径：基础 11 + 内嵌 9 + 外置 32 = 52（`dns_lookup` 等与基础项同名的已合并计数）。

![工具列表](docs/tools.png)

每个函数都带三个通用参数：`extra`（追加原始参数）、`timeout`（默认按工具类型 60–1800s）。返回值统一为：

```json
{"ok":true,"tool":"nuclei","exit_code":0,"elapsed":12.4,
 "cmd":"nuclei.exe -u https://x -jsonl",
 "parsed":{"format":"jsonl","count":37,"fields":[...],"sample":[...]},
 "output":"原始输出（超长自动截断）"}
```

`parsed` 会自动识别 JSONL / JSON / XML / 纯文本：nuclei、httpx、naabu、dnsx 这类 JSONL 工具直接给出条数、字段名、前 30 条样本。

## 三、两种调法

```json
{"name":"nuclei_scan","arguments":{"target":"https://example.com","severity":"critical,high"}}
{"name":"tool_run","arguments":{"name":"nuclei","args":"-u https://example.com -severity critical,high"}}
```

新函数走参数化，`tool_run` 作为兜底入口保留 —— 没有适配器的工具仍可 `name + args` 调起。

## 四、构建

```bash
export GOOS=windows GOARCH=amd64 CGO_ENABLED=0 GOFLAGS=-mod=vendor
go build -trimpath -ldflags "-s -w" -o ANA-Toolkit-Public.exe .
```

`ui/`、`assets/` 为 `go:embed` 依赖；vendor 已带，断网可编译（占位包同样编得过，运行到具体工具时才需要真实包）。

## 五、运行

```
ANA-Toolkit-Public.exe [-port 18765] [-host 127.0.0.1] [-token 口令] [-noopen]
```

## 六、实测

- 2026-12-06：9 个内嵌 CLI 全部 Windows 真机跑通（nmap、sqlmap、httpx、subfinder、naabu、katana、ffuf、dalfox、fscan）
- 2026-12-09：Linux 构建 `tools/list` = 52 条；`curl_request` 实测返回结构化判决；缺失工具返回定位提示而非崩溃
- 2026-12-09：32 个外置工具路径统一由 `resolveCLI` 解析，未安装的只在调用时报 hint，不影响其它函数

## 七、许可

仅限授权测试与教学。nmap（GPLv2 衍生）、sqlmap（GPLv2）、Nuclei（MIT）、ByPassBehinder（Tas9er）、其余 MIT/Apache-2.0。对外分发前自行确认许可义务。
