# Zeek 网络异常检测 API 参考

## Zeek CLI

```bash
# 处理 PCAP 文件
zeek -r capture.pcap -C

# 在实时接口上运行
zeek -i eth1

# 使用自定义脚本运行
zeek -r capture.pcap local.zeek

# ZeekControl
zeekctl deploy       # 部署并启动
zeekctl status       # 检查状态
zeekctl stop         # 停止所有工作进程
zeekctl diag         # 诊断信息
```

## Zeek 日志文件

| 日志 | 内容 | 关键字段 |
|-----|---------|------------|
| `conn.log` | 所有连接 | ts, id.orig_h, id.resp_h, service, duration |
| `dns.log` | DNS 查询/响应 | query, qtype_name, rcode_name |
| `ssl.log` | TLS 握手 | server_name, ja3, validation_status |
| `http.log` | HTTP 请求 | method, host, uri, user_agent |
| `files.log` | 文件传输 | md5, sha1, mime_type, filename |
| `notice.log` | Zeek 通知/告警 | note, msg, src, dst |
| `weird.log` | 协议异常 | name, addl |
| `x509.log` | 证书详情 | san.dns, certificate.not_valid_after |

## Zeek 脚本——自定义检测

```zeek
# 检测 DNS 隧道（长查询）
event dns_request(c: connection, msg: dns_msg, query: string, qtype: count, qclass: count) {
    if (|query| > 60) {
        NOTICE([$note=DNS::Tunneling,
                $conn=c,
                $msg=fmt("长 DNS 查询（%d 字符）：%s", |query|, query),
                $identifier=cat(c$id$orig_h)]);
    }
}

# 检测 C2 信标
@load base/frameworks/sumstats
event connection_established(c: connection) {
    if (Site::is_local_addr(c$id$orig_h) && !Site::is_local_addr(c$id$resp_h)) {
        SumStats::observe("ext_conns",
            SumStats::Key($str=cat(c$id$orig_h, "->", c$id$resp_h)),
            SumStats::Observation($num=1));
    }
}
```

## Zeek 日志解析（Python）

```python
# 解析制表符分隔的 Zeek 日志
with open("conn.log") as f:
    for line in f:
        if line.startswith("#"):
            continue
        fields = line.strip().split("\t")
        ts, uid, orig_h, orig_p, resp_h, resp_p = fields[:6]
```

## zeek-cut（CLI 字段提取）

```bash
# 提取特定字段
cat conn.log | zeek-cut id.orig_h id.resp_h id.resp_p service

# 按计数排序的 DNS 查询
cat dns.log | zeek-cut query | sort | uniq -c | sort -rn | head -20

# JA3 指纹
cat ssl.log | zeek-cut ja3 server_name | sort | uniq -c | sort -rn
```

## 信标检测公式

```
interval_avg = mean(connection_intervals)
jitter = mean(|interval - interval_avg|) / interval_avg
if jitter < 0.15 and connections > 10:
    # 标记为潜在 C2 信标
```
