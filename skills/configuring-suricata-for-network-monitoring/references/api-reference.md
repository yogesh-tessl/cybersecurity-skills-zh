# Suricata API 参考

## Suricata CLI

```bash
# 验证配置
suricata -T -c /etc/suricata/suricata.yaml -v

# 以 AF_PACKET 运行 IDS 模式
suricata -c /etc/suricata/suricata.yaml --af-packet=eth1 -D

# 以 NFQueue 运行 IPS 模式
suricata -c /etc/suricata/suricata.yaml -q 0 -D

# 分析 PCAP 文件
suricata -c /etc/suricata/suricata.yaml -r capture.pcap -l /tmp/output/

# 不重启重新加载规则（Unix 套接字）
suricatasc -c reload-rules
```

## suricata-update CLI

```bash
# 更新所有已启用的规则源
suricata-update

# 列出可用源
suricata-update list-sources

# 启用源
suricata-update enable-source et/open
suricata-update enable-source oisf/trafficid

# 通过 /etc/suricata/disable.conf 禁用特定 SID
echo "2100498" >> /etc/suricata/disable.conf
```

## EVE JSON 事件类型

| event_type | 描述 |
|------------|-------------|
| `alert` | 签名匹配的 IDS/IPS 告警 |
| `http` | HTTP 请求/响应元数据 |
| `dns` | DNS 查询和应答记录 |
| `tls` | 含 JA3/JA3S 哈希的 TLS 握手 |
| `flow` | 流完成时的网络流摘要 |
| `files` | 含哈希值的提取文件元数据 |
| `stats` | 引擎性能统计 |
| `anomaly` | 协议异常检测事件 |
| `smtp` | SMTP 事务元数据 |
| `ssh` | 含 HASSH 指纹的 SSH 握手 |

## 使用 jq 解析 EVE JSON

```bash
# 最多告警签名
jq -r 'select(.event_type=="alert") | .alert.signature' eve.json | sort | uniq -c | sort -rn

# 将告警 IOC 提取为 CSV
jq -r 'select(.event_type=="alert") | [.timestamp,.src_ip,.dest_ip,.alert.signature] | @csv' eve.json

# JA3 指纹分析
jq -r 'select(.event_type=="tls") | [.src_ip,.tls.ja3.hash,.tls.sni] | @csv' eve.json

# DNS 查询分析
jq -r 'select(.event_type=="dns" and .dns.type=="query") | [.src_ip,.dns.rrname] | @csv' eve.json

# 性能统计（检查丢包）
jq 'select(.event_type=="stats") | .stats.capture' eve.json | tail -1
```

## Suricata 规则语法

```
动作 协议 源 目标 (msg:"文本"; content:"匹配"; sid:N; rev:N;)

# 基于 JA3 的检测
alert tls $HOME_NET any -> any any (
    msg:"可疑 JA3"; ja3.hash; content:"<hash>"; sid:9000010; rev:1;
)

# DNS 关键字检测
alert dns any any -> any any (
    msg:"DNS 隧道"; dns.query; content:"."; offset:50; sid:9000011; rev:1;
)
```

## Unix 套接字控制（suricatasc）

```bash
suricatasc -c reload-rules        # 实时重新加载规则
suricatasc -c iface-list          # 列出监控接口
suricatasc -c capture-mode        # 显示捕获模式
suricatasc -c uptime              # 显示运行时间
```
