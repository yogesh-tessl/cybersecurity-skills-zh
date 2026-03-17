# 勒索软件网络指标分析 API 参考

## Zeek conn.log 字段

| 字段 | 描述 | 示例 |
|------|------|------|
| `ts` | 连接时间戳（epoch） | 1609459200.123 |
| `uid` | 唯一连接 ID | CYxTKo2zkGkGbfJFi |
| `id.orig_h` | 源 IP | 192.168.1.100 |
| `id.orig_p` | 源端口 | 49152 |
| `id.resp_h` | 目标 IP | 185.220.101.1 |
| `id.resp_p` | 目标端口 | 443 |
| `proto` | 协议 | tcp |
| `duration` | 连接持续时间（秒） | 0.5 |
| `orig_bytes` | 发起方发送字节数 | 1024 |
| `resp_bytes` | 响应方发送字节数 | 512 |
| `conn_state` | 连接状态 | SF |

## 信标检测算法

```
1. 按 (src_ip, dst_ip, dst_port) 分组连接
2. 对每组内的时间戳排序
3. 计算间隔：t[i+1] - t[i]
4. 计算统计数据：
   - mean_interval = mean(intervals)
   - stddev = stdev(intervals)
   - coefficient_of_variation = stddev / mean_interval
5. 若 CV < 0.3 则标记为信标（规律间隔模式）
   - CV < 0.1 = 严重（高度规律）
   - CV 0.1-0.3 = 高（中度规律）
```

## TOR 出口节点检测

```bash
# 获取当前 TOR 出口节点列表
curl -s https://check.torproject.org/torbulkexitlist > tor_exits.txt

# 备用：Dan.me.uk TOR 列表
curl -s https://www.dan.me.uk/torlist/?exit > tor_exits_alt.txt

# 与 Zeek conn.log 交叉比对
zeek-cut id.resp_h < conn.log | sort -u | comm -12 - tor_exits_sorted.txt
```

## RITA（Real Intelligence Threat Analytics）与 Zeek 结合使用

```bash
# 将 Zeek 日志导入 RITA
rita import /opt/zeek/logs/current rita_db

# 分析信标
rita show-beacons rita_db

# 显示长连接
rita show-long-connections rita_db

# DNS 分析
rita show-exploded-dns rita_db
```

## Zeek CLI 实时捕获

```bash
# 使用 Zeek 分析 PCAP
zeek -r capture.pcap

# 在网络接口上实时捕获
zeek -i eth0 local.zeek

# 提取 conn.log 字段
zeek-cut ts id.orig_h id.resp_h id.resp_p orig_bytes resp_bytes < conn.log
```

## MITRE ATT&CK 映射

| 技术 | ID | 网络指标 |
|------|----|---------|
| Application Layer Protocol | T1071 | C2 信标模式 |
| Encrypted Channel | T1573 | TOR/加密 C2 流量 |
| Exfiltration Over C2 Channel | T1041 | 高出站字节比率 |
| Data Encrypted for Impact | T1486 | 勒索软件加密 |
