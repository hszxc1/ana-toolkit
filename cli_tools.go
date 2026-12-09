package main

// cliRegistry 是「一工具一函数」的注册表。
// 新增工具只需在这里加一行定义：参数表同时驱动 MCP schema 与命令行拼装。
var cliRegistry = []cliTool{
	// ---------- 内置包（zip 内嵌，免安装） ----------
	{
		Name: "nmap_scan", Tool: "nmap", Desc: "端口与服务扫描（内置 Nmap 7.97）：-sV 版本识别、-sC 默认脚本、-p 端口区间、-Pn 跳过主机发现",
		Parse: "auto", Timeout: 600, Group: "端口扫描",
		Params: []cliParam{
			pPosReq("target", "目标 IP / 域名 / CIDR，如 192.168.1.0/24"),
			pStrD("ports", "-p", "端口，如 80,443 或 1-1000 或 -", "1-1000"),
			pBool("service", "-sV", "服务与版本探测"),
			pBool("scripts", "-sC", "启用默认 NSE 脚本"),
			pBool("os", "-O", "操作系统识别（需管理员）"),
			pBool("skip_ping", "-Pn", "跳过主机存活检测"),
			pStrD("timing", "-T", "速度模板 0-5", "4"),
			pStr("nse", "--script", "指定脚本，如 vuln / smb-vuln*"),
		},
	},
	{
		Name: "sqlmap_scan", Tool: "sqlmap", Desc: "SQL 注入检测与利用（内置 1.10 + Python 运行时，默认 --batch 非交互）",
		Parse: "text", Timeout: 900, Group: "漏洞扫描",
		Params: []cliParam{
			pStr("url", "-u", "目标 URL，如 http://x/a.php?id=1"),
			pStr("data", "--data", "POST 数据"),
			pStr("cookie", "--cookie", "Cookie"),
			pStr("param", "-p", "指定注入参数"),
			pStrD("level", "--level", "检测等级 1-5", "1"),
			pStrD("risk", "--risk", "风险等级 1-3", "1"),
			pStr("technique", "--technique", "注入技术 BEUSTQ"),
			pStr("tamper", "--tamper", "tamper 脚本"),
			pBool("dbs", "--dbs", "枚举数据库"),
			pBool("tables", "--tables", "枚举表"),
			pBool("os_shell", "--os-shell", "尝试执行系统命令"),
		},
	},
	{
		Name: "httpx_probe", Tool: "httpx", Desc: "HTTP 探活与指纹：状态码、标题、技术栈、CDN（内置 v1.7）",
		Parse: "jsonl", Timeout: 300, Group: "信息收集",
		Params: []cliParam{
			pStr("target", "-u", "目标 URL 或域名，如 https://a.com"),
			pStr("list", "-l", "目标列表文件"),
			pBool("title", "-title", "抓标题"),
			pBool("tech", "-tech-detect", "技术栈识别"),
			pBool("status", "-status-code", "显示状态码"),
			pBool("cdn", "-cdn", "CDN 判定"),
			pBool("json", "-json", "JSON 输出"),
			pInt("threads", "-threads", "并发线程", 50),
		},
	},
	{
		Name: "subfinder_lookup", Tool: "subfinder", Desc: "被动子域名枚举（内置 v2.7.1，需 API key 才全量）",
		Parse: "text", Timeout: 300, Group: "信息收集",
		Params: []cliParam{
			pPosReq("domain", "根域名，如 example.com"),
			pBool("all", "-all", "使用全部数据源"),
			pBool("recursive", "-recursive", "递归枚举"),
			pBool("json", "-json", "JSON 输出"),
		},
	},
	{
		Name: "naabu_portscan", Tool: "naabu", Desc: "快速端口扫描（内置 v2.3.4，SYN/CONNECT）",
		Parse: "jsonl", Timeout: 600, Group: "端口扫描",
		Params: []cliParam{
			pStr("host", "-host", "目标主机 / IP / CIDR"),
			pStr("ports", "-p", "端口，如 80,443,1-1000"),
			pInt("top_ports", "-top-ports", "Top N 端口，如 100 / 1000", 0),
			pInt("rate", "-rate", "每秒发包数", 1000),
			pBool("json", "-json", "JSON 输出"),
		},
	},
	{
		Name: "katana_crawl", Tool: "katana", Desc: "Web 爬虫与 URL 收集（内置 v1.1.3）",
		Parse: "jsonl", Timeout: 600, Group: "信息收集",
		Params: []cliParam{
			pStr("url", "-u", "起始 URL"),
			pInt("depth", "-d", "爬取深度", 3),
			pBool("js_crawl", "-jc", "解析 JS 里的接口"),
			pBool("headless", "-hl", "无头浏览器模式"),
			pBool("jsonl", "-jsonl", "JSONL 输出"),
		},
	},
	{
		Name: "ffuf_fuzz", Tool: "ffuf", Desc: "目录 / 参数 / 虚拟主机爆破（内置 v2.3.0，必须给字典 -w）",
		Parse: "auto", Timeout: 600, Group: "目录探测",
		Params: []cliParam{
			pStr("url", "-u", "URL，FUZZ 为占位符，如 http://x/FUZZ"),
			pStr("wordlist", "-w", "字典路径"),
			pStrD("method", "-X", "请求方法", "GET"),
			pStr("match_codes", "-mc", "匹配状态码，如 200,301,403"),
			pStr("filter_size", "-fs", "过滤响应长度"),
			pStr("headers", "-H", "额外请求头，如 \"X: 1\""),
			pStr("data", "-d", "POST 数据"),
			pInt("threads", "-t", "并发数", 40),
		},
	},
	{
		Name: "dalfox_xss", Tool: "dalfox", Desc: "XSS 扫描与 DOM 检测（内置 v2.11.0）",
		Parse: "text", Timeout: 600, Group: "漏洞扫描",
		Params: []cliParam{
			pPosReq("url", "目标 URL"),
			pBool("deep", "--deep-domxss", "深度 DOM 检测"),
			pBool("blind", "--blind", "盲打模式（需带 callback）"),
			pInt("worker", "--worker", "并发 worker", 10),
			pStrD("format", "--format", "输出格式 json/plain", "plain"),
		},
	},
	{
		Name: "fscan_scan", Tool: "fscan", Desc: "内网综合扫描：存活、端口、常见服务弱口令、MS17-010（内置 v1.8.4）",
		Parse: "text", Timeout: 900, Group: "内网渗透",
		Params: []cliParam{
			pPosReq("host", "目标，如 192.168.1.0/24"),
			pStr("ports", "-p", "端口，如 22,80,445 或 1-65535"),
			pBool("no_ping", "-np", "跳过存活探测"),
			pBool("no_brute", "-nobr", "不做弱口令爆破"),
			pBool("no_poc", "-nopoc", "不做 POC 检测"),
			pInt("threads", "-t", "线程数", 600),
			pInt("timeout", "-time", "单目标超时秒", 3),
		},
	},

	// ---------- 常见外置 CLI（D:\ana\Global\apps\<name>\current） ----------
	{
		Name: "gobuster_dir", Tool: "gobuster", Desc: "目录 / DNS / vhost 爆破（gobuster）",
		Parse: "text", Timeout: 600, Group: "目录探测",
		Params: []cliParam{
			pLit("dir"),
			pStr("url", "-u", "目标 URL"),
			pStr("wordlist", "-w", "字典路径"),
			pStr("extensions", "-x", "扩展名，如 php,asp,html"),
			pInt("threads", "-t", "线程", 30),
			pBool("insecure", "-k", "跳过 TLS 校验"),
			pBool("quiet", "-q", "只输出结果"),
		},
	},
	{
		Name: "feroxbuster_dir", Tool: "feroxbuster", Desc: "递归目录爆破（feroxbuster）",
		Parse: "text", Timeout: 600, Group: "目录探测",
		Params: []cliParam{
			pStr("url", "-u", "目标 URL"),
			pStr("wordlist", "-w", "字典路径"),
			pStr("extensions", "-x", "扩展名"),
			pInt("threads", "-t", "线程", 50),
			pBool("insecure", "-k", "跳过 TLS 校验"),
			pBool("quiet", "-q", "安静模式"),
			pBool("json", "--json", "JSONL 输出"),
		},
	},
	{
		Name: "dirsearch_scan", Tool: "dirsearch", Desc: "目录扫描（dirsearch）",
		Parse: "text", Timeout: 600, Group: "目录探测",
		Params: []cliParam{
			pStr("url", "-u", "目标 URL"),
			pStr("wordlist", "-w", "字典"),
			pStr("extensions", "-e", "扩展名"),
			pInt("threads", "-t", "线程", 30),
			pStr("format", "--format", "输出格式 json/simple"),
		},
	},
	{
		Name: "dnsx_lookup", Tool: "dnsx", Desc: "批量 DNS 解析与记录查询（dnsx）",
		Parse: "jsonl", Timeout: 300, Group: "信息收集",
		Params: []cliParam{
			pStr("domain", "-d", "域名"),
			pStr("list", "-l", "域名列表文件"),
			pBool("a", "-a", "查 A 记录"),
			pBool("resp", "-resp", "显示响应"),
			pBool("json", "-json", "JSON 输出"),
		},
	},
	{
		Name: "uncover_query", Tool: "uncover", Desc: "空间测绘聚合查询（fofa/hunter/quake/shodan/zoomeye）",
		Parse: "json", Timeout: 300, Group: "空间引擎",
		Params: []cliParam{
			pStr("query", "-q", "查询语法"),
			pStr("engine", "-e", "引擎，如 fofa,quake,hunter"),
			pBool("json", "-json", "JSON 输出"),
		},
	},
	{
		Name: "afrog_scan", Tool: "afrog", Desc: "PoC 漏洞扫描（afrog，内置 1000+ PoC）",
		Parse: "text", Timeout: 900, Group: "漏洞扫描",
		Params: []cliParam{
			pStr("target", "-t", "目标 URL 或文件"),
			pStr("poc", "-p", "指定 PoC 文件或目录"),
			pStr("output", "-o", "结果输出文件"),
			pStr("filter", "-f", "按关键词过滤 PoC"),
		},
	},
	{
		Name: "whatweb_fingerprint", Tool: "whatweb", Desc: "Web 指纹识别（whatweb）",
		Parse: "auto", Timeout: 300, Group: "指纹识别",
		Params: []cliParam{
			pPosReq("url", "目标 URL"),
			pInt("aggression", "-a", "强度 1-4", 3),
			pStr("log_json", "--log-json", "JSON 日志输出文件路径"),
		},
	},
	{
		Name: "nikto_scan", Tool: "nikto", Desc: "Web 服务器漏洞扫描（nikto）",
		Parse: "text", Timeout: 900, Group: "漏洞扫描",
		Params: []cliParam{
			pStr("host", "-h", "目标主机或 URL"),
			pStr("port", "-p", "端口"),
			pBool("ssl", "-ssl", "强制 HTTPS"),
			pStr("tuning", "-Tuning", "扫描类型，如 123b"),
			pStr("output", "-o", "输出文件"),
		},
	},
	{
		Name: "hydra_brute", Tool: "hydra", Desc: "在线口令爆破（hydra）：ssh/ftp/rdp/mysql 等",
		Parse: "text", Timeout: 900, Group: "密码破解",
		Params: []cliParam{
			pStr("user", "-l", "单个用户名"),
			pStr("userlist", "-L", "用户名字典"),
			pStr("pass", "-p", "单个密码"),
			pStr("passlist", "-P", "密码字典"),
			pInt("threads", "-t", "并发", 16),
			pBool("stop_first", "-f", "命中即停"),
			pPosReq("target", "目标 IP"),
			pPosReq("service", "服务名，如 ssh / ftp / rdp / mysql"),
		},
	},
	{
		Name: "hashcat_crack", Tool: "hashcat", Desc: "离线哈希破解（hashcat）",
		Parse: "text", Timeout: 1800, Group: "密码破解",
		Params: []cliParam{
			pStr("mode", "-m", "哈希类型，如 0=MD5 1000=NTLM 22000=WPA"),
			pStr("attack", "-a", "攻击模式，0=字典 3=掩码"),
			pPos("hashfile", "hash 文件路径，或直接哈希串"),
			pPos("wordlist", "字典路径"),
			pBool("force", "--force", "忽略告警强制运行"),
		},
	},
	{
		Name: "searchsploit_query", Tool: "searchsploit", Desc: "Exploit-DB 本地检索（searchsploit）",
		Parse: "text", Timeout: 120, Group: "漏洞查找",
		Params: []cliParam{
			pPosReq("terms", "关键词，如 apache 2.4.49"),
			pBool("json", "--json", "JSON 输出"),
			pBool("exact", "-e", "精确匹配"),
		},
	},
	{
		Name: "gogo_scan", Tool: "gogo", Desc: "内网资产扫描与爆破（gogo）",
		Parse: "text", Timeout: 900, Group: "内网渗透",
		Params: []cliParam{
			pStr("target", "-i", "目标 IP / CIDR / 文件"),
			pStr("ports", "-p", "端口，如 top / 80,443 / 1-65535"),
			pInt("threads", "-t", "线程", 200),
		},
	},
	{
		Name: "ksubdomain_enum", Tool: "ksubdomain", Desc: "无状态子域名爆破（ksubdomain）",
		Parse: "text", Timeout: 600, Group: "信息收集",
		Params: []cliParam{
			pLit("enum"),
			pStr("domain", "-d", "根域名"),
			pStrD("band", "-b", "带宽，如 5m / 10m", "5m"),
			pBool("silent", "-silent", "只输出域名"),
		},
	},
	{
		Name: "masscan_scan", Tool: "masscan", Desc: "高速端口扫描（masscan，需管理员/Npcap）",
		Parse: "auto", Timeout: 600, Group: "端口扫描",
		Params: []cliParam{
			pStr("ports", "-p", "端口，如 0-65535 或 80,443"),
			pStr("rate", "--rate", "每秒包数，如 1000"),
			pPosReq("target", "目标 CIDR"),
		},
	},
	{
		Name: "amass_enum", Tool: "amass", Desc: "子域名枚举（amass）",
		Parse: "text", Timeout: 900, Group: "信息收集",
		Params: []cliParam{
			pLit("enum"),
			pStr("domain", "-d", "根域名"),
			pBool("passive", "-passive", "只做被动收集"),
		},
	},
	{
		Name: "gau_urls", Tool: "gau", Desc: "从 Wayback/CommonCrawl 拉历史 URL（gau）",
		Parse: "text", Timeout: 300, Group: "信息收集",
		Params: []cliParam{
			pPosReq("domain", "域名"),
			pBool("subs", "--subs", "包含子域名"),
			pStr("blacklist", "--blacklist", "排除扩展名，如 png,jpg"),
		},
	},
	{
		Name: "waybackurls_urls", Tool: "waybackurls", Desc: "拉取 Wayback 历史 URL（waybackurls）",
		Parse: "text", Timeout: 300, Group: "信息收集",
		Params: []cliParam{pPosReq("domain", "域名")},
	},
	{
		Name: "hakrawler_urls", Tool: "hakrawler", Desc: "快速爬虫收集 URL 与 JS（hakrawler）",
		Parse: "text", Timeout: 300, Group: "信息收集",
		Params: []cliParam{
			pStr("url", "-url", "目标 URL"),
			pInt("depth", "-d", "深度", 2),
			pBool("plain", "-plain", "只输出 URL"),
		},
	},
	{
		Name: "arjun_param", Tool: "arjun", Desc: "HTTP 参数发现（arjun）",
		Parse: "text", Timeout: 600, Group: "目录探测",
		Params: []cliParam{
			pStr("url", "-u", "目标 URL"),
			pStrD("method", "-m", "方法 GET/POST", "GET"),
			pStr("wordlist", "-w", "参数字典"),
		},
	},
	{
		Name: "commix_scan", Tool: "commix", Desc: "命令注入检测（commix）",
		Parse: "text", Timeout: 900, Group: "漏洞扫描",
		Params: []cliParam{
			pStr("url", "--url", "目标 URL"),
			pStr("data", "--data", "POST 数据"),
			pBool("batch", "--batch", "非交互"),
			pStrD("level", "--level", "等级 1-3", "1"),
		},
	},
	{
		Name: "sstimap_scan", Tool: "SSTImap", Desc: "SSTI 模板注入检测（SSTImap）",
		Parse: "text", Timeout: 900, Group: "漏洞扫描",
		Params: []cliParam{
			pStr("url", "-u", "目标 URL"),
			pBool("forms", "--forms", "自动测表单"),
			pStr("data", "-d", "POST 数据"),
		},
	},
	{
		Name: "osv_scan", Tool: "osv-scanner", Desc: "依赖漏洞扫描（osv-scanner，SCA）",
		Parse: "json", Timeout: 600, Group: "漏洞扫描",
		Params: []cliParam{
			pStr("path", "-r", "要扫描的目录或清单文件"),
			pBool("json", "--format=json", "JSON 输出"),
		},
	},
	{
		Name: "quake_query", Tool: "quake_rs", Bin: "quake.exe", Desc: "360 Quake 空间测绘查询（quake）",
		Parse: "auto", Timeout: 300, Group: "空间引擎",
		Params: []cliParam{
			pStr("query", "-q", "查询语法，如 app:\"Apache\""),
			pStr("key", "-k", "API Key（留空用配置文件）"),
			pInt("size", "-s", "返回条数", 100),
		},
	},
	{
		Name: "tidefinger_scan", Tool: "tidefinger", Bin: "TideFinger.exe", Desc: " Tide 指纹识别（TideFinger）",
		Parse: "text", Timeout: 300, Group: "指纹识别",
		Params: []cliParam{
			pStr("url", "-u", "目标 URL"),
			pStr("file", "-f", "目标列表文件"),
		},
	},
	{
		Name: "urlfinder_urls", Tool: "URLFinder", Bin: "URLFinder.exe", Desc: "从页面与 JS 提取敏感 URL（URLFinder）",
		Parse: "text", Timeout: 300, Group: "信息收集",
		Params: []cliParam{
			pStr("url", "-u", "目标 URL"),
			pStr("host", "-host", "目标域名"),
			pInt("level", "-d", "爬取深度", 3),
		},
	},
	{
		Name: "gowitness_shot", Tool: "gowitness", Desc: "批量网页截图（gowitness v3）",
		Parse: "text", Timeout: 600, Group: "信息收集",
		Params: []cliParam{
			pLit("scan"),
			pLit("single"),
			pStr("url", "--url", "目标 URL"),
			pStr("file", "--file", "目标列表文件"),
		},
	},
	{
		Name: "chisel_tunnel", Tool: "chisel", Desc: "HTTP 隧道（chisel）：内网穿透 / 端口转发",
		Parse: "text", Timeout: 60, Group: "隧道代理",
		Params: []cliParam{
			pStr("args", "", "完整参数，如 server -p 8080 --socks5 或 client 1.2.3.4:8080 R:socks"),
		},
	},
	{
		Name: "gost_proxy", Tool: "gost", Desc: "多协议代理（gost）：socks5/http 转发",
		Parse: "text", Timeout: 60, Group: "隧道代理",
		Params: []cliParam{
			pStr("listen", "-L", "监听，如 :1080 或 socks5://:1080"),
			pStr("forward", "-F", "转发链，如 http://1.2.3.4:8080"),
		},
	},
	{
		Name: "frpc_connect", Tool: "frp", Bin: "frpc.exe", Desc: "frp 内网穿透客户端（frpc）",
		Parse: "text", Timeout: 60, Group: "隧道代理",
		Params: []cliParam{
			pStr("config", "-c", "配置文件路径，如 frpc.toml"),
		},
	},
	{
		Name: "evilwinrm_shell", Tool: "evil-winrm", Desc: "WinRM 远程 shell（evil-winrm，需 Ruby）",
		Parse: "text", Timeout: 300, Group: "内网渗透",
		Params: []cliParam{
			pStr("ip", "-i", "目标 IP"),
			pStr("user", "-u", "用户名"),
			pStr("pass", "-p", "密码"),
			pStr("hash", "-H", "NTLM 哈希"),
		},
	},
	{
		Name: "whois_lookup", Tool: "whois", Desc: "WHOIS 查询",
		Parse: "text", Timeout: 60, Group: "信息收集",
		Params: []cliParam{pPosReq("domain", "域名或 IP")},
	},
	{
		Name: "curl_request", Tool: "curl", Desc: "curl 原样请求：任意方法、头、体、代理",
		Parse: "auto", Timeout: 120, Group: "信息收集",
		Params: []cliParam{
			pStr("url", "", "完整 URL"),
			pStr("method", "-X", "方法"),
			pStr("headers", "-H", "请求头，如 \"A: b\""),
			pStr("data", "-d", "请求体"),
			pBool("insecure", "-k", "跳过证书校验"),
			pBool("silent", "-sS", "静默但显示错误"),
			pStr("proxy", "-x", "代理，如 http://127.0.0.1:8080"),
		},
	},
}
