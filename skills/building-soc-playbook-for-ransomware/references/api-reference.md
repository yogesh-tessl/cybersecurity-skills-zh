# API 参考：勒索软件响应手册自动化代理

## 概述

自动化勒索软件事件响应工作流：样本识别、通过 CrowdStrike 进行主机隔离、通过 MalwareBazaar 提取 IOC，以及通过 Splunk 进行全企业 IOC 扫描。

## 依赖项

| 包名 | 版本 | 用途 |
|---------|---------|---------|
| requests | >=2.28 | HTTP API 通信 |

## CLI 用法

```bash
python agent.py --incident-id IR-2024-0500 --sample encrypted_file.locked \
  --device-id <device_id> --cs-token <token> \
  --splunk-url https://splunk:8089 --splunk-key <key>
```

## 参数说明

| 参数 | 是否必填 | 说明 |
|----------|----------|-------------|
| `--incident-id` | 是 | 事件工单标识符 |
| `--sample` | 否 | 用于识别的加密文件样本路径 |
| `--device-id` | 否 | 待隔离的 CrowdStrike 设备 ID |
| `--cs-token` | 否 | CrowdStrike API Bearer Token |
| `--splunk-url` | 否 | Splunk 管理 URL |
| `--splunk-key` | 否 | Splunk 会话密钥 |
| `--output` | 否 | 输出报告文件（默认：`ransomware_ir_report.json`） |

## 核心函数

### `check_id_ransomware(sample_path)`
将加密文件样本上传至 ID Ransomware 进行变体识别。

### `query_nomoreransom(ransomware_family)`
在 No More Ransom Project 检查是否有可用的免费解密工具。

### `query_malwarebazaar_hash(file_hash)`
通过 Abuse.ch MalwareBazaar API 查询样本元数据和家族归因信息。

### `isolate_host_crowdstrike(api_base, token, device_id)`
使用 CrowdStrike Falcon `contain` 操作 API 隔离主机。

### `search_iocs_splunk(splunk_url, session_key, ioc_list)`
在 Splunk Sysmon 数据中搜索全企业 IOC 匹配项。

### `collect_iocs_from_sample(sample_path)`
计算样本的 SHA-256/MD5 哈希值，并通过 MalwareBazaar 进行富化。

## 使用的外部 API

| API | 端点 | 用途 |
|-----|----------|---------|
| MalwareBazaar | `https://mb-api.abuse.ch/api/v1/` | 哈希查找和家族识别 |
| CrowdStrike Falcon | `/devices/entities/devices-actions/v2` | 主机隔离 |
| ID Ransomware | `https://id-ransomware.malwarehunterteam.com/` | 变体识别 |
| Splunk REST | `/services/search/jobs` | 全企业 IOC 搜索 |
