# API 参考：Arkime 网络流量分析

## 认证
```
HTTPDigestAuth(username, password)
```
所有 API 请求均需要 Digest 认证。

## 会话搜索
```
GET /api/sessions
```
| 参数 | 类型 | 说明 |
|------|------|------|
| `date` | int | 时间范围（小时数，1 = 最近 1 小时） |
| `expression` | string | Arkime 搜索表达式 |
| `length` | int | 返回的最大结果数 |
| `order` | string | 排序字段：方向（如 `lastPacket:desc`） |
| `fields` | string | 逗号分隔的字段列表 |

## PCAP 下载
```
GET /api/sessions/pcap
GET /api/sessions/pcapng
```
| 参数 | 说明 |
|------|------|
| `date` | 时间范围（小时数） |
| `expression` | 过滤表达式 |
返回原始 PCAP/PCAPNG 二进制数据。

## 连接图谱
```
GET /api/connections
```
返回用于网络图可视化的 `nodes`（IP 节点）和 `links`（连接边）。

## SPI 视图（字段统计）
```
GET /api/spiview
```
| 参数 | 说明 |
|------|------|
| `spi` | 逗号分隔的字段列表（如 `srcIp,dstIp,dstPort`） |
返回每个字段的 Top 值及计数。

## 会话字段
| 字段 | 说明 |
|------|------|
| `srcIp` | 源 IP 地址 |
| `dstIp` | 目标 IP 地址 |
| `srcPort` | 源端口 |
| `dstPort` | 目标端口 |
| `srcBytes` | 源端发送的字节数 |
| `dstBytes` | 目标端发送的字节数 |
| `lastPacket` | 最后一个数据包的时间戳（毫秒） |
| `srcJa3` | 客户端 TLS 的 JA3 指纹 |
| `tls.issuerCN` | TLS 证书颁发者 CN |
| `tls.subjectCN` | TLS 证书主题 CN |
| `tls.notAfter` | 证书过期时间（毫秒 epoch） |

## 搜索表达式
```
ip.src == 10.0.0.0/8
port.dst == 443
protocols == tls
country.src == CN
bytes > 1000000
```

## 信标检测逻辑（Beaconing Detection）
- 按 (src, dst, port) 三元组收集连接时间戳
- 计算连续连接之间的间隔
- 计算抖动率：`std_dev / avg_interval`
- 抖动率 < 0.05 = 高置信度 C2，< 0.15 = 中置信度
