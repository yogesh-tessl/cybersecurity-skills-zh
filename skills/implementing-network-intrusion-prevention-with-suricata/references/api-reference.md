# API 参考：使用 Suricata 实施网络入侵防御

## Suricata 规则语法

```
动作 协议 源IP 源端口 -> 目标IP 目标端口 (选项;)
```

### 动作

| 动作 | 模式 | 描述 |
|------|------|------|
| `alert` | IDS/IPS | 生成告警 |
| `pass` | IDS/IPS | 停止对数据包的检测 |
| `drop` | 仅 IPS | 丢弃数据包并生成告警 |
| `reject` | 仅 IPS | 发送 RST/ICMP 不可达 + 丢弃 |
| `rejectsrc` | 仅 IPS | 向源发送 RST/不可达 |
| `rejectboth` | 仅 IPS | 向双方发送 RST/不可达 |

### 规则示例

```
# 阻断已知恶意 TLS 证书
drop tls $HOME_NET any -> $EXTERNAL_NET any (msg:"恶意 TLS 证书"; tls.cert_subject; content:"CN=badactor.com"; sid:1000001; rev:1;)

# 检测并阻断 SQL 注入尝试
drop http $EXTERNAL_NET any -> $HOME_NET any (msg:"SQL 注入尝试"; flow:established,to_server; http.uri; pcre:"/(\%27)|(\')|(\-\-)|(\%23)|(#)/i"; sid:1000002; rev:1;)

# 告警 DNS 外泄（长子域名）
alert dns $HOME_NET any -> any 53 (msg:"可能存在 DNS 外泄"; dns.query; pcre:"/^[a-z0-9]{32,}\./i"; threshold:type both, track by_src, count 10, seconds 60; sid:1000003; rev:1;)
```

## suricata-update 命令

```bash
# 更新规则源
suricata-update update-sources
suricata-update list-sources

# 启用 Emerging Threats Open 规则集
suricata-update enable-source et/open

# 更新规则并重新加载
suricata-update
suricatasc -c reload-rules
```

## Suricata CLI

```bash
# IDS 模式（被动）
suricata -c /etc/suricata/suricata.yaml -i eth0

# IPS 模式（通过 NFQUEUE 内联）
suricata -c /etc/suricata/suricata.yaml -q 0

# 离线 PCAP 分析
suricata -c /etc/suricata/suricata.yaml -r capture.pcap -l /var/log/suricata/

# 测试配置
suricata -T -c /etc/suricata/suricata.yaml

# Unix socket 控制
suricatasc -c reload-rules
suricatasc -c dump-counters
suricatasc -c iface-stat eth0
```

## EVE JSON 日志格式

```json
{
  "timestamp": "2025-01-15T10:30:00.000000+0000",
  "event_type": "alert",
  "src_ip": "192.168.1.100",
  "dest_ip": "10.0.0.5",
  "src_port": 52341,
  "dest_port": 443,
  "proto": "TCP",
  "alert": {
    "action": "blocked",
    "gid": 1,
    "signature_id": 2028759,
    "rev": 3,
    "signature": "ET MALWARE Cobalt Strike Beacon",
    "category": "A Network Trojan was detected",
    "severity": 1
  }
}
```

## 性能调优

| 设置 | 默认值 | IPS 推荐值 |
|------|--------|-----------|
| `max-pending-packets` | 1024 | 4096-65000 |
| `default-packet-size` | 1514 | 1514 |
| `runmode` | autofp | workers |
| `detect.profile` | medium | high |
| `mpm-algo` | auto | hs（Hyperscan） |

### 参考资料

- Suricata Docs: https://docs.suricata.io/en/latest/
- Suricata Rules Format: https://docs.suricata.io/en/latest/rules/intro.html
- ET Open Ruleset: https://rules.emergingthreats.net/open/
- suricata-update: https://suricata-update.readthedocs.io/en/latest/
