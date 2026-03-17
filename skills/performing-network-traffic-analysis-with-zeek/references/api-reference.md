# API 参考 — 使用 Zeek 进行网络流量分析

## 使用的库
- **pathlib**：读取 Zeek TSV 日志文件
- **subprocess**：在 PCAP 文件上执行 Zeek
- **collections.Counter**：流量模式聚合

## CLI 接口
```
python agent.py conn --log conn.log
python agent.py dns --log dns.log
python agent.py http --log http.log
python agent.py notice --log notice.log
python agent.py run --pcap capture.pcap [--output-dir /tmp/zeek_output]
```

## 核心函数

### `parse_zeek_log(log_file)` — 通用 Zeek TSV 解析器
解析 `#fields` 头部和数据行，返回字段名和记录列表。

### `analyze_conn_log(conn_log)` — 连接分析
统计信息：协议、服务、高流量 IP/端口、总字节数、长连接（>1小时）。

### `analyze_dns_log(dns_log)` — DNS 查询分析
检测：长查询（>50 字符）、TXT 查询、NXDOMAIN 响应。
标记潜在的 DNS 隧道指标。

### `analyze_http_log(http_log)` — Web 流量分析
跟踪：方法、状态码、高频主机、用户代理。
标记可疑 UA：curl、wget、python、powershell、certutil、bitsadmin。

### `analyze_notice_log(notice_log)` — 安全告警审查
解析 Zeek notice.log 中检测到的安全事件。

### `run_zeek_on_pcap(pcap_file, output_dir)` — 从 PCAP 生成 Zeek 日志
在 PCAP 上执行 Zeek 以生成 conn.log、dns.log、http.log 等。

## Zeek 日志字段
| 日志 | 关键字段 |
|------|---------|
| conn.log | id.orig_h, id.resp_h, id.resp_p, proto, service, duration, orig_bytes |
| dns.log | query, qtype_name, rcode_name |
| http.log | method, host, uri, status_code, user_agent |
| notice.log | note, msg, src, dst |

## 依赖
系统依赖：zeek（用于 PCAP 处理）
无需 Python 包。
