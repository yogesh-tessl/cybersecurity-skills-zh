# API 参考：检测网络中的勒索软件前驱活动

## Zeek (Bro) 日志字段

### conn.log
| 字段 | 类型 | 描述 |
|------|------|------|
| `ts` | time | 连接开始时间戳（Unix 纪元） |
| `id.orig_h` | addr | 源 IP 地址 |
| `id.orig_p` | port | 源端口 |
| `id.resp_h` | addr | 目标 IP 地址 |
| `id.resp_p` | port | 目标端口 |
| `proto` | enum | 传输协议（tcp/udp/icmp） |
| `orig_bytes` | count | 发起方发送的字节数 |
| `resp_bytes` | count | 响应方发送的字节数 |
| `conn_state` | string | 连接状态（SF=正常, S0=无响应, REJ=拒绝） |
| `duration` | interval | 连接持续时间 |

### smb_files.log
| 字段 | 类型 | 描述 |
|------|------|------|
| `action` | enum | SMB 操作（SMB_FILE_OPEN, SMB_FILE_WRITE, SMB_FILE_DELETE） |
| `path` | string | 访问的完整 UNC 路径 |
| `name` | string | 文件名 |
| `size` | count | 文件大小（字节） |
| `id.orig_h` | addr | 源主机（访问方） |
| `id.resp_h` | addr | 目标主机 |

### kerberos.log
| 字段 | 类型 | 描述 |
|------|------|------|
| `request_type` | string | KRB_AS_REQ, KRB_TGS_REQ |
| `client` | string | 客户端主体 |
| `service` | string | 服务主体（SPN） |
| `success` | bool | 请求是否成功 |
| `error_msg` | string | 错误类型（如 KDC_ERR_PREAUTH_REQUIRED） |

## Suricata CLI

### IDS 模式启动
```bash
suricata -c /etc/suricata/suricata.yaml -i eth0
```

### IPS 模式启动（NFQUEUE）
```bash
suricata -c /etc/suricata/suricata.yaml -q 0
# 配置 iptables 将流量发送到 NFQUEUE：
iptables -I FORWARD -j NFQUEUE --queue-num 0
```

### 对 pcap 文件运行
```bash
suricata -c /etc/suricata/suricata.yaml -r capture.pcap -l /var/log/suricata/
```

### 使用 suricata-update 更新规则
```bash
suricata-update                          # 更新所有启用的规则源
suricata-update list-sources             # 列出可用规则源
suricata-update enable-source et/open    # 启用 Emerging Threats Open
suricata-update enable-source ptresearch/attackdetection  # PT Research 规则
suricata-update update-sources           # 刷新规则源索引
suricata-update --no-reload              # 更新但不热重载
```

### 不重启热重载规则
```bash
kill -USR2 $(pidof suricata)
# 或通过 Unix socket：
suricatasc -c reload-rules
```

### 查询 eve.json 中的告警
```bash
# 最近一小时内与勒索软件相关的告警
jq 'select(.event_type=="alert") | select(.alert.signature | test("ransomware|cobalt|mimikatz|psexec";"i"))' \
  /var/log/suricata/eve.json | jq -r '[.timestamp,.src_ip,.dest_ip,.alert.signature] | @tsv'

# Top 10 告警特征
jq -r 'select(.event_type=="alert") | .alert.signature' /var/log/suricata/eve.json | \
  sort | uniq -c | sort -rn | head -10
```

## RITA（Real Intelligence Threat Analytics）

### 导入 Zeek 日志并分析
```bash
rita import --input /var/log/zeek/current/ --database my_network
rita analyze my_network
```

### 信标检测输出
```bash
rita show-beacons my_network --human-readable
# 列：Score | Source | Dest | Connections | Avg Bytes | TS Delta
# 评分 0.9+ = 高置信度信标
```

### DNS 隧道检测
```bash
rita show-exploded-dns my_network | head -20
rita show-long-connections my_network --human-readable
```

## Splunk SPL — 勒索软件前驱查询

### 通过 SMB/RDP/WinRM 的内部横向移动
```spl
index=zeek sourcetype=zeek_conn
  id.resp_p IN (445, 135, 3389, 5985, 5986)
  id.orig_h IN 10.0.0.0/8
  id.resp_h IN 10.0.0.0/8
| stats dc(id.resp_h) as targets count as conns by id.orig_h
| where targets >= 10
| sort -targets
```

### 检测信标行为（规律性连接间隔）
```spl
index=zeek sourcetype=zeek_conn
| bucket _time span=1m
| stats count as conns by id.orig_h, id.resp_h, id.resp_p, _time
| stats stdev(conns) as jitter avg(conns) as avg_conns count as minutes
    by id.orig_h, id.resp_h, id.resp_p
| where minutes > 10 AND jitter < 2 AND avg_conns > 0
| eval beacon_score = round(1 - (jitter / (avg_conns + 0.001)), 2)
| where beacon_score > 0.8
| sort -beacon_score
```

## abuse.ch 威胁情报订阅

### Feodo Tracker（C2 IP — Cobalt Strike、BazarLoader）
```bash
# CSV 格式：first_seen,dst_ip,dst_port,c2_status,malware
curl -s https://feodotracker.abuse.ch/downloads/ipblocklist.csv | \
  grep -v "^#" | awk -F, '{print $2}' > /tmp/c2_ips.txt
```

### ThreatFox IOC API
```bash
# 查询近期勒索软件 IOC
curl -s -X POST https://threatfox-api.abuse.ch/api/v1/ \
  -H "Content-Type: application/json" \
  -d '{"query":"get_iocs","days":7,"tag":"ransomware"}' | \
  jq '.data[] | [.ioc_value,.ioc_type,.malware,.confidence_level] | @tsv' -r
```

## MITRE ATT&CK 勒索软件前驱技术

| 技术 | ID | 网络指标 |
|------|----|---------|
| 远程服务：SMB/WMI | T1021.002 | 大量主机的 SMB 445 端口流量 |
| OS 凭据转储：DCSync | T1003.006 | 来自非 DC 的 DRS GetNCChanges |
| Kerberoasting | T1558.003 | 针对多个 SPN 的 TGS-REQ |
| 命令与控制 | T1071.001 | 规律性 HTTPS 信标 |
| 横向工具传输 | T1570 | 跨主机的大型 SMB 文件写入 |
| 网络服务扫描 | T1046 | 445/3389/135 端口扫描 |
