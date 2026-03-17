# API 参考 — 执行指标生命周期管理

## 使用的库
- **csv**：解析 IOC Feed 的 CSV 文件
- **re**：IOC 提取的模式匹配（IP、域名、哈希、URL、邮箱、CVE）
- **pathlib**：读取文本报告以提取 IOC

## CLI 接口
```
python agent.py extract --file threat_report.txt
python agent.py ingest --csv ioc_feed.csv
python agent.py expire --csv ioc_db.csv [--ttl 90]
python agent.py dedup --csv ioc_feed.csv
python agent.py report --csv ioc_db.csv [--ttl 90]
```

## 核心函数

### `extract_iocs(text_file)` — 从非结构化文本中提取 IOC
支持的正则模式：IPv4、域名、MD5、SHA1、SHA256、URL、邮箱、CVE。

### `ingest_ioc_feed(csv_file)` — 规范化 IOC Feed 数据
若未指定类型则自动检测 IOC 类型。跨 Feed 格式规范化列名。

### `check_expiration(ioc_db_file, ttl_days)` — 识别过期指标
将 first_seen 日期与 TTL 阈值比较（默认 90 天）。

### `deduplicate_iocs(csv_file)` — 合并重复 IOC
按指标值分组，跟踪来源归因和出现次数。

### `generate_lifecycle_report(csv_file, ttl_days)` — 完整生命周期状态
将摄入、去重和过期整合为单一报告。

## IOC 模式类型
| 类型 | 示例 |
|------|---------|
| ipv4 | 192.168.1.1 |
| domain | evil.example.com |
| md5 | d41d8cd98f00b204e9800998ecf8427e |
| sha256 | e3b0c44298fc1c149afbf4c8996fb924... |
| url | https://malware.example.com/payload |
| cve | CVE-2024-12345 |

## 依赖
无外部依赖 — 仅使用 Python 标准库。
