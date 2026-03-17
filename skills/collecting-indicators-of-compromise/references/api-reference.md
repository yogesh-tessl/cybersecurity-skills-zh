# API 参考：IOC 收集 Agent

## 概述

使用正则表达式从文本/文件中提取失陷指标（IOC），通过 VirusTotal 和 MalwareBazaar API 进行情报丰富化，分配置信度评分，并导出为 STIX 2.1 包。

## 依赖项

| 包 | 版本 | 用途 |
|----|------|------|
| requests | >=2.28 | API 情报丰富化调用 |
| stix2 | >=3.0 | STIX 2.1 包创建 |

## CLI 用法

```bash
python agent.py --input-file incident_report.txt --vt-key <key> --output iocs.json
python agent.py --input-text "C2 at 185.220.101.42 hash a1b2c3..." --output iocs.json
```

## 关键函数

### `extract_iocs_from_text(text)`
使用正则表达式从文本中提取 IPv4 地址、域名、SHA-256/MD5 哈希和 URL。

### `extract_iocs_from_file(file_path)`
读取文件并委托给 `extract_iocs_from_text`。

### `enrich_ip_virustotal(ip_address, api_key)`
查询 VirusTotal v3 API 获取 IP 信誉（恶意检测数、ASN、国家）。

### `enrich_hash_malwarebazaar(file_hash)`
查询 MalwareBazaar 获取文件哈希元数据（家族、类型、标签）。

### `enrich_domain_abuseipdb(domain, api_key)`
通过 AbuseIPDB API 检查域名信誉（滥用置信度、报告数）。

### `score_ioc(ioc_type, enrichment_data)`
根据情报丰富化结果和检测数量分配置信度评分（0-100）。

### `export_stix_bundle(iocs_with_scores, output_path)`
创建 STIX 2.1 Indicator 对象并导出为 Bundle JSON 文件。

## 使用的外部 API

| API | 端点 | 认证 | 用途 |
|-----|------|------|------|
| VirusTotal v3 | `/api/v3/ip_addresses/{ip}` | API key 头部 | IP 信誉 |
| MalwareBazaar | `https://mb-api.abuse.ch/api/v1/` | 无 | 哈希查询 |
| AbuseIPDB | `/api/v2/check` | API key 头部 | 域名/IP 信誉 |

## 支持的 IOC 类型

| 类型 | 正则表达式 | STIX 模式 |
|------|-----------|---------|
| IPv4 | `\b(?:\d{1,3}\.){3}\d{1,3}\b` | `[ipv4-addr:value = '...']` |
| 域名 | `\b(?:[a-zA-Z0-9-]+\.)+[a-zA-Z]{2,}\b` | `[domain-name:value = '...']` |
| SHA-256 | `\b[a-fA-F0-9]{64}\b` | `[file:hashes.'SHA-256' = '...']` |
| MD5 | `\b[a-fA-F0-9]{32}\b` | `[file:hashes.MD5 = '...']` |
| URL | `https?://[^\s"'<>]+` | `[url:value = '...']` |
