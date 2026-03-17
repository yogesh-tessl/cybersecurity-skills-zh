# API 参考：Elastic SIEM 威胁狩猎 Agent

## 概述

使用结构化查询针对 Elasticsearch 索引执行主动威胁狩猎，检测映射到 MITRE ATT&CK 的 LOLBin 滥用、凭据转储、横向移动和持久化机制。

## 依赖项

| 包 | 版本 | 用途 |
|---------|---------|---------|
| elasticsearch | >= 8.0 | 用于查询的 Elasticsearch Python 客户端 |

## 核心函数

### `get_es_client(host, api_key, verify_certs)`
创建经过身份验证的 Elasticsearch 客户端。
- **参数**：`host`（str）、`api_key`（str，可选）、`verify_certs`（bool）
- **返回**：`Elasticsearch` 客户端实例

### `hunt_lolbins(es, index, days)`
狩猎 LOLBin 滥用（certutil、mshta、regsvr32 等）带可疑参数的情况。
- **ATT&CK**：T1105（工具传输入侵）、T1218（签名二进制代理执行）
- **返回**：包含 `hunt`、`total_hits`、`findings` 的 `dict`

### `hunt_credential_dumping(es, index, days)`
检测针对 lsass 的 procdump、mimikatz 执行、sekurlsa PowerShell 命令。
- **ATT&CK**：T1003（操作系统凭据转储）
- **返回**：包含狩猎结果的 `dict`

### `hunt_lateral_movement(es, index, days)`
识别 PsExec、Invoke-Command 和 SMB/WinRM 网络流。
- **ATT&CK**：T1021（远程服务）
- **返回**：包含狩猎结果的 `dict`

### `hunt_persistence(es, index, days)`
检测计划任务创建和注册表 Run 键修改。
- **ATT&CK**：T1053（计划任务）、T1547（启动/登录自动启动）
- **返回**：包含狩猎结果的 `dict`

### `create_detection_rule(es, kibana_url, name, query, severity, risk_score)`
生成用于 Elastic Security API 部署的检测规则配置。
- **返回**：`dict` - 可 POST 到 `/api/detection_engine/rules` 的规则配置

### `run_all_hunts(es, days)`
执行所有狩猎查询并聚合结果。

## 使用的 Elasticsearch 索引

| 索引模式 | 数据源 |
|---------------|-------------|
| `logs-endpoint.events.process-*` | Elastic Agent 进程事件 |
| `logs-endpoint.events.*` | 所有端点事件类型 |
| `logs-windows.sysmon_operational-*` | 通过 Winlogbeat 的 Sysmon |

## 环境变量

| 变量 | 是否必须 | 描述 |
|----------|----------|-------------|
| `ES_HOST` | 否 | Elasticsearch URL（默认：https://localhost:9200） |
| `ES_API_KEY` | 否 | 身份验证 API 密钥 |

## 使用方法

```bash
python agent.py https://elastic.corp.local:9200
```
