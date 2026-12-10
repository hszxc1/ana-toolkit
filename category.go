package main

// 工具按用途分组：面板上按组渲染，MCP 客户端也能从 /api/status 拿到 category。
var categoryOrder = []string{
	"系统与工具",
	"资产与域名",
	"端口与服务",
	"Web 探测",
	"目录与爆破",
	"漏洞利用",
	"隧道与远程",
}

var toolCategories = map[string]string{
	// 系统与工具
	"sys_info":    "系统与工具",
	"tool_list":   "系统与工具",
	"tool_run":    "系统与工具",
	"encode_tool": "系统与工具",

	// 资产与域名
	"dns_lookup":       "资产与域名",
	"whois_lookup":     "资产与域名",
	"cert_info":        "资产与域名",
	"subfinder_lookup": "资产与域名",
	"amass_enum":       "资产与域名",
	"ksubdomain_enum":  "资产与域名",
	"dnsx_lookup":      "资产与域名",
	"uncover_query":    "资产与域名",
	"quake_query":      "资产与域名",

	// 端口与服务
	"port_scan":      "端口与服务",
	"naabu_portscan": "端口与服务",
	"masscan_scan":   "端口与服务",
	"nmap_scan":      "端口与服务",
	"fscan_scan":     "端口与服务",
	"gogo_scan":      "端口与服务",

	// Web 探测
	"http_request":        "Web 探测",
	"curl_request":        "Web 探测",
	"httpx_probe":         "Web 探测",
	"web_headers":         "Web 探测",
	"katana_crawl":        "Web 探测",
	"gau_urls":            "Web 探测",
	"waybackurls_urls":    "Web 探测",
	"hakrawler_urls":      "Web 探测",
	"urlfinder_urls":      "Web 探测",
	"whatweb_fingerprint": "Web 探测",
	"tidefinger_scan":     "Web 探测",
	"gowitness_shot":      "Web 探测",
	"arjun_param":         "Web 探测",

	// 目录与爆破
	"ffuf_fuzz":       "目录与爆破",
	"gobuster_dir":    "目录与爆破",
	"feroxbuster_dir": "目录与爆破",
	"dirsearch_scan":  "目录与爆破",
	"hydra_brute":     "目录与爆破",
	"hashcat_crack":   "目录与爆破",

	// 漏洞利用
	"nuclei":             "漏洞利用",
	"afrog_scan":         "漏洞利用",
	"nikto_scan":         "漏洞利用",
	"sqlmap_scan":        "漏洞利用",
	"dalfox_xss":         "漏洞利用",
	"commix_scan":        "漏洞利用",
	"sstimap_scan":       "漏洞利用",
	"osv_scan":           "漏洞利用",
	"searchsploit_query": "漏洞利用",
	"bypass_behinder":    "漏洞利用",

	// 隧道与远程
	"chisel_tunnel":   "隧道与远程",
	"gost_proxy":      "隧道与远程",
	"frpc_connect":    "隧道与远程",
	"evilwinrm_shell": "隧道与远程",
}

func categoryOf(name string) string {
	if c, ok := toolCategories[name]; ok {
		return c
	}
	return "其他"
}
