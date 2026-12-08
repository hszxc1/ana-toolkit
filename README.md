# ANA 工具台 · 公开版

> 把 20 个安全测试工具塞进一个 Windows 单文件，通过 MCP 协议直接给 AI 调用。
> 本地运行，127.0.0.1 通信，不联网、不上报。

作者：**长安宁** · 版本 **0.0.1**

<img src="docs/screenshot.jpg" width="900" alt="ANA 工具台控制面板">

---

## 这是什么

一个 Go 写的单文件 exe。双击启动后，它在本机开一个 MCP 服务
（`http://127.0.0.1:18765/mcp`），同时拉起一个浏览器控制面板。

AI 客户端（支持 Streamable HTTP 的那类）接上这个地址，就能直接调用里头的
20 个工具——端口扫描、目录爆破、漏洞检测、DNS 查询、编码转换，都在里面。

和「套壳调用系统命令」不一样：9 个主力工具是**编译进 exe 的**，
运行时不依赖你机器上装没装 nmap、sqlmap。

## 20 个工具

**自研的 11 个**（纯 Go 实现，不依赖外部二进制）

| 工具 | 用途 |
|---|---|
| `sys_info` | 环境信息：系统、架构、可用工具 |
| `tool_list` | 列出全部工具与就绪状态 |
| `tool_run` | 按名字直接跑任意工具，参数自己拼 |
| `dns_lookup` | DNS 记录查询（A/AAAA/MX/TXT/NS/CNAME） |
| `port_scan` | TCP 端口扫描（connect 模式，无需管理员） |
| `http_request` | 任意 HTTP 请求：方法、头、Body、跟随跳转 |
| `web_headers` | 响应头分析：安全头缺失、Server 泄露、CDN 判定 |
| `cert_info` | TLS 证书解析：签发者、有效期、SAN、链完整性 |
| `encode_tool` | 编解码：Base64 / URL / Hex / HTML 实体 / Unicode |
| `nuclei` | 模板化漏洞扫描（内置引擎，可挂模板目录） |
| `bypass_behinder` | 调用本机的 ByPassBehinder 控制台（**仓库不分发该工具本体**） |

**内置的 9 个**（编译进 exe，首次调用自解压到本地目录）

| 工具 | 版本 | 用途 |
|---|---|---|
| `nmap` | 7.97 | 端口与服务扫描，支持 `-sV`、`--script` |
| `sqlmap` | 1.10 | SQL 注入检测（自带 Python 运行时） |
| `httpx` | — | HTTP 探活与指纹：状态码、标题、技术栈 |
| `subfinder` | 2.7.1 | 被动子域名枚举 |
| `naabu` | 2.3.4 | 快速端口扫描（SYN / CONNECT） |
| `katana` | 1.1.3 | Web 爬虫与 URL 收集，支持 `-jc` |
| `ffuf` | 2.3.0 | 目录 / 参数 / 虚拟主机爆破 |
| `dalfox` | 2.11.0 | XSS 扫描与 DOM 检测 |
| `fscan` | 1.8.4 | 内网综合扫描：存活、端口、弱口令 |

## 快速开始

### 用现成的

到 [Releases](../../releases) 下载 `ANA-Toolkit-0.0.1.exe`，双击即可。

首次启动会解压内置工具到 `%LOCALAPPDATA%\ANA-Toolkit\`，大约 400 MB，
之后不再重复。

### 命令行参数

```
-port   监听端口，默认 18765
-host   监听地址，默认 127.0.0.1；填 0.0.0.0 可对局域网开放
-token  可选 Bearer Token，设置后请求须带 Authorization: Bearer <token>
-noopen 启动后不自动开浏览器
```

### 接入 AI 客户端

服务地址：

```
http://127.0.0.1:18765/mcp
```

大多数客户端的配置片段：

```json
{
  "mcpServers": {
    "ana-public": {
      "type": "streamable-http",
      "url": "http://127.0.0.1:18765/mcp"
    }
  }
}
```

接上后先调 `sys_info` 看环境，再调 `tool_list` 看哪些工具就绪。

## 源码编译

仓库里的 `assets/tools/*.zip` 是**占位文件**，不含真实工具二进制。
这样仓库能独立编译，也不重分发第三方 GPL 组件。

```bash
git clone https://github.com/hszxc1/ana-toolkit.git
cd ana-toolkit
go build -trimpath -ldflags "-s -w" -o ANA-Toolkit.exe .
```

编译出的是「框架版」：20 个 MCP 工具都在，但 9 个内置工具调用时会提示
包缺失。要用完整功能，把真实工具包放进 `assets/tools/`：

```
assets/tools/nmap.zip       解压后含 nmap.exe
assets/tools/sqlmap.zip     解压后含 python/python.exe 与 sqlmap.py
assets/tools/httpx.zip      解压后含 httpx.exe
assets/tools/subfinder.zip  解压后含 subfinder.exe
assets/tools/naabu.zip      解压后含 naabu.exe
assets/tools/katana.zip     解压后含 katana.exe
assets/tools/ffuf.zip       解压后含 ffuf.exe
assets/tools/dalfox.zip     解压后含 dalfox.exe
assets/tools/fscan.zip      解压后含 fscan.exe
```

再跑一次 `go build`，就是完整版。

Windows 构建脚本见 `scripts/build.ps1`。

## 技术栈

- Go 1.23，`CGO_ENABLED=0`，静态链接，无运行库依赖
- MCP 协议：JSON-RPC 2.0，Streamable HTTP，`stateless` 模式（不强制 Session-Id）
- UI：单文件 HTML，内嵌进 exe，`//go:embed`
- 工具释放：`//go:embed` + 首次调用解压 + `.ok` 标记防重复

## 许可证

本项目代码遵循 **GNU General Public License v2.0**，全文见 [LICENSE](LICENSE)。

之所以用 GPLv2 而不是 MIT：发布版内置了 Nmap 与 sqlmap，两者均为 GPLv2。
把它们的二进制打包分发，按 GPL 要求整个作品需以同协议开放。仓库开源即满足
「提供对应源码」的义务。

九个内置工具各自归属：

| 组件 | 许可证 | 上游 |
|---|---|---|
| Nmap | GPLv2 / NPSL 双许可 | https://nmap.org |
| sqlmap | GPLv2 | https://sqlmap.org |
| httpx / subfinder / naabu / katana | MIT | https://github.com/projectdiscovery |
| ffuf | Apache-2.0 | https://github.com/ffuf/ffuf |
| dalfox | MIT | https://github.com/hahwul/dalfox |
| fscan | MIT | https://github.com/shadow1ng/fscan |

按各许可证要求，上述组件的版权归其各自作者所有。

## 免责声明

本工具面向**已获授权的**安全测试、渗透学习与自有环境排查。

使用前请阅读完整条款：[ui/disclaimer.md](ui/disclaimer.md)

要点：

- 仅可用于自有系统、或已取得明确书面授权的目标
- 严禁用于未授权的探测、入侵、窃密、破坏
- 使用者对每一次调用承担全部责任
- 工具按「现状」提供，不附带任何担保

---

作者 **长安宁** · 版本 0.0.1
