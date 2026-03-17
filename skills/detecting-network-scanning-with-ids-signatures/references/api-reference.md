# API 参考：使用 IDS 签名检测网络扫描

## 扫描类型与检测

| 扫描类型 | 方法 | 检测方式 |
|-----------|--------|-----------|
| SYN 扫描 | 半开放 SYN 数据包 | 大量 SYN 无 ACK 响应 |
| Connect 扫描 | 完整 TCP 握手 | 大量连接，持续时间短 |
| 主机扫描 | 相同端口，多台主机 | 单端口 > 10 个目标 |
| 服务枚举 | 获取 Banner | 短暂连接 |

## Suricata EVE JSON 格式

```json
{
  "event_type": "alert",
  "src_ip": "10.0.0.5",
  "dest_ip": "192.168.1.100",
  "alert": {
    "signature": "ET SCAN Nmap SYN Scan",
    "category": "Attempted Information Leak",
    "severity": 2,
    "signature_id": 2000001
  }
}
```

## Suricata 扫描检测规则

```
alert tcp any any -> $HOME_NET any (msg:"Port Scan Detected"; \
  flags:S; threshold:type both, track by_src, count 25, seconds 60; \
  sid:5000001;)
```

## Zeek conn.log 字段

```
#fields ts uid id.orig_h id.orig_p id.resp_h id.resp_p proto service
        duration orig_bytes resp_bytes conn_state
```

## 检测阈值

| 指标 | 阈值 | 严重性 |
|--------|-----------|----------|
| 每目标唯一端口数 | >20 | 高 |
| 唯一端口数 >100 | >100 | 严重 |
| 单端口扫描的主机数 | >10 | 中 |
| 主机数 >50 | >50 | 高 |

## Splunk SPL 检测

```spl
index=network
| stats dc(dest_port) as unique_ports by src_ip, dest_ip
| where unique_ports > 20
| sort -unique_ports
```

## CLI 用法

```bash
python agent.py --eve-log eve.json
python agent.py --conn-log conn.log --port-threshold 25 --sweep-threshold 15
```
