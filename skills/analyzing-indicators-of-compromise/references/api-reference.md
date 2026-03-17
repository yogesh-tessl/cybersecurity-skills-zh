# API 参考：IOC 富化工具

## VirusTotal API v3

### 文件哈希查询
```bash
curl -H "x-apikey: $VT_KEY" \
  "https://www.virustotal.com/api/v3/files/<sha256>"
```

### 域名查询
```bash
curl -H "x-apikey: $VT_KEY" \
  "https://www.virustotal.com/api/v3/domains/<domain>"
```

### IP 查询
```bash
curl -H "x-apikey: $VT_KEY" \
  "https://www.virustotal.com/api/v3/ip_addresses/<ip>"
```

### 关键响应字段
| 字段 | 描述 |
|-------|-------------|
| `last_analysis_stats.malicious` | 检测为恶意的杀毒引擎数量 |
| `last_analysis_stats.undetected` | 判定为安全的杀毒引擎数量 |
| `reputation` | 社区信誉分数 |
| `popular_threat_classification` | 威胁标签共识 |

### Python (vt-py)
```python
import vt
client = vt.Client("API_KEY")
file_obj = client.get_object(f"/files/{sha256}")
stats = file_obj.last_analysis_stats
client.close()
```

## AbuseIPDB API v2

### 检查 IP
```bash
curl -G "https://api.abuseipdb.com/api/v2/check" \
  -H "Key: $ABUSE_KEY" -H "Accept: application/json" \
  -d "ipAddress=1.2.3.4" -d "maxAgeInDays=90"
```

### 响应字段
| 字段 | 描述 |
|-------|-------------|
| `abuseConfidenceScore` | 0-100 滥用置信度 |
| `totalReports` | 时间范围内的报告数量 |
| `countryCode` | 来源国家代码 |
| `isp` | 互联网服务提供商 |
| `isTor` | Tor 出口节点标志 |

## MalwareBazaar API (abuse.ch)

### 哈希查询
```bash
curl -X POST "https://mb-api.abuse.ch/api/v1/" \
  -d "query=get_info" -d "hash=<sha256>"
```

### 响应字段
| 字段 | 描述 |
|-------|-------------|
| `signature` | 恶意软件家族名称 |
| `tags` | 关联标签 |
| `file_type` | 文件类型识别 |
| `first_seen` | 首次提交日期 |
| `reporter` | 提交分析师 |

## URLScan.io API

### 提交 URL 扫描
```bash
curl -X POST "https://urlscan.io/api/v1/scan/" \
  -H "API-Key: $KEY" -H "Content-Type: application/json" \
  -d '{"url": "http://suspicious.com", "visibility": "private"}'
```

### 获取结果
```bash
curl "https://urlscan.io/api/v1/result/<uuid>/"
```

## Shodan API

### IP 查询
```bash
curl "https://api.shodan.io/shodan/host/<ip>?key=$SHODAN_KEY"
```

### 响应字段
| 字段 | 描述 |
|-------|-------------|
| `ports` | 开放端口列表 |
| `os` | 操作系统 |
| `org` | 所属组织 |
| `asn` | 自治系统编号 |
| `hostnames` | 关联主机名 |

## IOC 置信度评分框架

| 分数 | 处置 | 标准 |
|-------|-------------|----------|
| >= 70 | 封锁 | 15+ 个 VirusTotal 检测，AbuseIPDB >= 70%，或 MalwareBazaar 匹配 |
| 40-69 | 监控 | 5-14 个 VirusTotal 检测，中等滥用分数 |
| < 40 | 调查 | 低检测率，无攻击活动溯源 |

## 去激活规范

| 原始形式 | 去激活形式 |
|----------|----------|
| `http://` | `hxxp://` |
| `https://` | `hxxps://` |
| `.com` | `[.]com` |
| `evil.com` | `evil[.]com` |
