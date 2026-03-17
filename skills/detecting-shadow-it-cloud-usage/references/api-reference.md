# API 参考 — 检测影子 IT 云使用

## 使用的库
- **pandas**：用于流量分析的 DataFrame 聚合——groupby、agg、nunique
- **tldextract**：从 URL/主机名中精确提取已注册域名
- **csv**：使用 DictReader 解析 CSV 日志
- **re**：用于 Squid 代理和 BIND DNS 查询日志格式的正则解析

## CLI 接口
```
python agent.py access.log --type proxy parse
python agent.py access.log --type proxy analyze
python agent.py dns-queries.log --type dns full
python agent.py traffic.csv --type csv --approved approved.txt full
```

## 核心函数

### `parse_proxy_log(filepath)` — 解析 Squid/通用代理访问日志
正则模式匹配 Squid 格式：`timestamp duration client_ip status bytes method url`。
如不匹配则回退到 Apache Common Log 格式解析。

### `parse_dns_log(filepath)` — 解析 BIND/named DNS 查询日志
从 `query: DOMAIN IN TYPE` 模式中提取查询名和类型。
去除 FQDN 末尾的点号。

### `parse_csv_log(filepath)` — 解析通用 CSV 流量日志
期望列：timestamp、src_ip、dst_domain、bytes_out、bytes_in。

### `analyze_traffic(records)` — 聚合并分类流量
使用 pandas groupby 按域名聚合：total_bytes（sum）、request_count（count）、
unique_users（nunique）。如 pandas 不可用则回退至 collections.defaultdict。

### `classify_domain(domain)` — 按 SaaS 数据库分类
类别：storage（存储）、email（邮件）、dev_tools（开发工具）、ai_ml（AI/ML）、messaging（消息）、file_sharing（文件共享）、vpn_proxy（VPN/代理）。

### `full_audit(log_path, log_type, approved_list)` — 完整的影子 IT 审计

## 风险评分
| 因素 | 分值 |
|------|------|
| 未批准域名 | +30 |
| 存储/文件共享/VPN 代理类别 | +25 |
| 电子邮件类别 | +15 |
| 数据量（每 10 MB） | +1（最高 20）|
| 唯一用户数（每个用户） | +3（最高 15）|

## SaaS 类别数据库
| 类别 | 示例域名 |
|------|---------|
| storage（存储） | dropbox.com、box.com、mega.nz、wetransfer.com |
| email（电子邮件） | protonmail.com、tutanota.com、guerrillamail.com |
| dev_tools（开发工具） | github.com、gitlab.com、replit.com |
| ai_ml（AI/ML） | chat.openai.com、claude.ai、huggingface.co |
| messaging（消息） | telegram.org、discord.com、signal.org |
| file_sharing（文件共享） | pastebin.com、file.io、gofile.io |
| vpn_proxy（VPN/代理） | nordvpn.com、expressvpn.com、protonvpn.com |

## 依赖
- `pandas` >= 1.5.0
- `tldextract` >= 3.4.0（可选，提高域名提取准确性）
