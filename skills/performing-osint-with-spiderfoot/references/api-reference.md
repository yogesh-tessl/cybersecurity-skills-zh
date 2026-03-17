# SpiderFoot OSINT API 参考

## REST API 端点

### 列出模块
```
GET /api/modules
响应: [{"name": "sfp_dnsresolve", "descr": "...", "group": "Footprint", "provides": [...]}]
```

### 启动扫描
```
POST /api/startscan
Content-Type: application/x-www-form-urlencoded

scanname=my-scan&scantarget=example.com&usecase=footprint
响应: {"scanid": "abc123"}
```

### 检查扫描状态
```
GET /api/scanstatus/{scan_id}
响应: {"status": "RUNNING"}  # RUNNING, FINISHED, ABORTED, ERROR-FAILED
```

### 获取扫描结果
```
GET /api/scanresults/{scan_id}
响应: [{"type": "INTERNET_NAME", "data": "sub.example.com", "module": "sfp_dnsresolve", "source": "example.com"}]
```

### 删除扫描
```
GET /api/scandelete/{scan_id}
```

### 列出扫描
```
GET /api/scanlist
```

## 扫描用途
| 用途 | 描述 |
|------|------|
| all | 所有模块（最慢，最全面） |
| footprint | 攻击面映射：子域名、IP、端口 |
| investigate | 深度分析：WHOIS、DNS、信誉检查 |
| passive | 仅被动扫描：不主动探测目标 |

## 数据元素类型
| 类型 | 描述 |
|------|------|
| INTERNET_NAME | 发现的域名/子域名 |
| IP_ADDRESS | IP 地址 |
| EMAILADDR | 电子邮件地址 |
| LEAKSITE_CONTENT | 泄露凭证/数据 |
| DNS_TEXT | DNS TXT/MX/NS 记录 |
| LINKED_URL_INTERNAL | 目标域名上的 URL |
| CO_HOSTED_SITE | 共享同一 IP 的站点 |
| AFFILIATE_INTERNET_NAME | 关联域名 |

## CLI 用法（sf.py）
```bash
# 通过 CLI 启动扫描
python sf.py -s example.com -t INTERNET_NAME,IP_ADDRESS -m sfp_dnsresolve,sfp_portscan_tcp

# 被动足迹扫描
python sf.py -s example.com -u passive

# 列出模块
python sf.py -M
```

## 代理 CLI 用法
```bash
python agent.py --target example.com --use-case footprint --output report.json
python agent.py --target 203.0.113.5 --use-case investigate --timeout 1200
python agent.py --list-modules --server http://spiderfoot:5001
```
