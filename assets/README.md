# assets/tools

这里的 `*.zip` 是**占位文件**，只有几百字节，不含真实工具二进制。

## 为什么

Nmap 与 sqlmap 是 GPLv2。把它们编译进 exe 分发时，GPL 要求整个作品同协议
开源——这个是遵守了（代码在仓库里）。但仓库本身不适合塞 158 MB 的二进制，
而且 git 对单个大文件有 100 MB 硬限制。

所以仓库只保留能编译的骨架，完整包放在 Releases。

## 换成真实包

从 Releases 下载完整版 exe，或自行从上游拉取，把每个工具压成 zip 放进本目录：

| 文件名 | 解压后应包含 |
|---|---|
| `nmap.zip` | `nmap.exe`（及 `ncat.exe`、`nping.exe`、`nmap-service-probes` 等） |
| `sqlmap.zip` | `sqlmap.py`、`python/python.exe`（embeddable 版） |
| `httpx.zip` | `httpx.exe` |
| `subfinder.zip` | `subfinder.exe` |
| `naabu.zip` | `naabu.exe` |
| `katana.zip` | `katana.exe` |
| `ffuf.zip` | `ffuf.exe` |
| `dalfox.zip` | `dalfox.exe` |
| `fscan.zip` | `fscan.exe` |

放好后重新 `go build`，即为完整版。
