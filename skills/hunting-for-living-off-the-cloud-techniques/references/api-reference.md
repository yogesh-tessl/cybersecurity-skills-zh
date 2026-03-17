# API 参考——狩猎云寄生（Living-off-the-Cloud）技术

## 使用的库
- **elasticsearch**（elasticsearch-py）：查询 Elastic SIEM 获取云滥用指标
- **re**：在 DNS 日志中对云 C2 域名模式进行匹配

## CLI 接口

```
python agent.py hunt --es-host <url> --index <pattern> [--api-key <key>] [--hours <n>]
python agent.py dns --log-file <path>
```

## 核心函数

### `hunt_lotc_elastic(es_host, es_index, api_key=None, hours=24)`
针对 Elasticsearch 执行五个预置狩猎查询，检测云服务滥用。

**参数：**
| 名称 | 类型 | 描述 |
|------|------|------|
| `es_host` | str | Elasticsearch 主机 URL（如 `https://es:9200`） |
| `es_index` | str | 索引模式（默认：`logs-*`） |
| `api_key` | str | 可选的身份验证 API 密钥 |
| `hours` | int | 回溯时间窗口（小时） |

**返回值：** dict，包含 `hunts` 列表（每项含 `name`、`description`、`hits`、`events`）和 `total_hits`。

### `analyze_dns_logs(log_file)`
扫描 DNS 查询日志文件，查找连接到已知用于 C2、暂存和外泄的云服务的连接。

**参数：**
| 名称 | 类型 | 描述 |
|------|------|------|
| `log_file` | str | DNS 查询日志文件路径 |

**返回值：** dict，包含 `total_matches`、`findings` 列表和 `cloud_services_detected`。

## 狩猎查询

| 查询名称 | MITRE 技术 | 描述 |
|---------|-----------|------|
| `azure_storage_exfil` | T1567.002 | 向 Azure Blob Storage 的大量上传 |
| `aws_s3_staging` | T1537 | 异常的 S3 存储桶创建或大量 PutObject |
| `saas_c2_channel` | T1102 | 向 SaaS API（Telegram、Slack、Discord）的出站连接 |
| `cloud_function_invoke` | T1584.007 | 通过 LOLBin 调用云函数 |
| `github_raw_download` | T1105 | 从 GitHub raw 内容下载载荷 |

## Elasticsearch API 调用
- `Elasticsearch(hosts=[url], api_key=key)` — 初始化客户端
- `es.search(index=pattern, body=query)` — 执行搜索查询
- 响应：`resp["hits"]["total"]["value"]`、`resp["hits"]["hits"][]._source`

## 依赖项
```
pip install elasticsearch>=8.0
```
