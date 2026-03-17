# API 参考：威胁情报源集成代理

## 概述

从 TAXII 2.1 服务器、Abuse.ch URLhaus 和 Feodo Tracker 接入威胁情报。将所有指标规范化为 STIX 2.1 格式，执行去重，并导出为 STIX bundle。

## 依赖项

| 包名 | 版本 | 用途 |
|---------|---------|---------|
| requests | >=2.28 | HTTP API 调用 |
| taxii2-client | >=2.3 | TAXII 2.1 服务器通信 |
| stix2 | >=3.0 | STIX 2.1 对象创建和序列化 |

## CLI 用法

```bash
# 从多个源接入
python agent.py --urlhaus --feodo --output ti_bundle.json

# 从 TAXII 源接入
python agent.py --taxii-url https://taxii.example.com/taxii2/ \
  --taxii-collection https://taxii.example.com/taxii2/collections/abc/ \
  --taxii-user user --taxii-pass pass
```

## 核心函数

### `ingest_taxii_feed(taxii_url, collection_url, username, password, hours_back)`
连接到 TAXII 2.1 集合，检索在指定时间窗口内添加的指标。

### `ingest_urlhaus_feed()`
从 URLhaus API（`https://urlhaus-api.abuse.ch/v1/urls/recent/`）获取近期恶意 URL。

### `ingest_feodotracker()`
以 JSON 格式下载 Feodo Tracker 推荐的 C2 IP 封锁列表。

### `normalize_to_stix(indicators)`
将原始指标转换为 STIX 2.1 `Indicator` 对象，支持 ipv4、domain、url 和 sha256 类型的模式。

### `deduplicate(indicators)`
使用 `type:value` 的 SHA-256 哈希去除跨源的重复指标。

### `export_stix_bundle(stix_objects, output_path)`
将 STIX 对象序列化为 `Bundle` 并写入 JSON 文件。

### `push_to_splunk_ti(splunk_url, session_key, indicators)`
通过 REST API 将指标推送至 Splunk ES 威胁情报框架。

## 使用的外部 API

| API | 端点 | 认证 | 用途 |
|-----|----------|------|---------|
| TAXII 2.1 | 可配置 | 基础认证 | STIX 指标接入 |
| URLhaus | `https://urlhaus-api.abuse.ch/v1/` | 无 | 恶意 URL 源 |
| Feodo Tracker | `https://feodotracker.abuse.ch/downloads/` | 无 | C2 IP 封锁列表 |
| Splunk REST | `/services/data/threat_intel/item/ip_intel` | 会话密钥 | TI 推送 |
