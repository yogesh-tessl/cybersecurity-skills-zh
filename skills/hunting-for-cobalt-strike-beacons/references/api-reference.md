# 狩猎 Cobalt Strike 信标——API 参考

## Cobalt Strike 默认 TLS 指标

| 指标 | 值 | 检测置信度 |
|------|----|---------|
| 默认证书序列号 | `8BB00EE` | 95%（未修改的团队服务器） |
| 默认证书颁发者 | `Major Cobalt Strike` | 95% |
| JA3S 哈希（Java TLS） | `ae4edc6faf64d08308082ad26be60767` | 80% |
| JA3S 哈希（备用） | `a0e9f5d64349fb13191bc781f81f42e1` | 80% |
| JARM 指纹 | `07d14d16d21d21d07c42d41d00041d24a458a375eef0c576d23a7bab9a9fb1` | 90% |

## 用于检测的 Zeek 日志字段

### ssl.log 关键字段

| 字段索引 | 名称 | 用途 |
|---------|------|------|
| 0 | ts | 连接时间戳 |
| 2 | id.orig_h | 源 IP |
| 4 | id.resp_h | 目标 IP（C2 服务器） |
| 5 | id.resp_p | 目标端口 |
| 20 | cert_chain_fps | 证书序列号 |
| 21 | ja3s | JA3S 服务器指纹哈希 |

### conn.log 信标时序字段

| 字段索引 | 名称 | 用途 |
|---------|------|------|
| 0 | ts | 连接 Unix 时间戳 |
| 2 | id.orig_h | 信标主机 |
| 4 | id.resp_h | C2 目标 |
| 5 | id.resp_p | C2 端口 |
| 8 | duration | 会话时长 |
| 9 | orig_bytes | 发送字节数（检查大小） |
| 10 | resp_bytes | 接收字节数（检查大小） |

## RITA 信标分析

```bash
# 将 Zeek 日志导入 RITA
rita import /opt/zeek/logs/current rita_dataset

# 显示按评分排序的信标连接
rita show-beacons rita_dataset --human-readable

# 显示长连接（持久性 C2）
rita show-long-connections rita_dataset

# 将信标结果导出为 CSV
rita show-beacons rita_dataset -H > beacons.csv

# 显示 DNS 隧道（备用 C2 通道）
rita show-exploded-dns rita_dataset
```

## Suricata 检测规则

```yaml
# 检测默认 Cobalt Strike TLS 证书
alert tls any any -> any any (msg:"ET MALWARE Cobalt Strike Default Certificate"; \
  tls.cert_serial; content:"8BB00EE"; sid:2029560; rev:3;)

# 检测已知 Cobalt Strike JA3S
alert tls any any -> any any (msg:"ET MALWARE Cobalt Strike JA3S"; \
  ja3s.hash; content:"ae4edc6faf64d08308082ad26be60767"; sid:2029561; rev:2;)

# 检测 Cobalt Strike 默认 HTTP 信标 URI
alert http any any -> any any (msg:"ET MALWARE CobaltStrike Beacon URI"; \
  content:"GET"; http_method; pcre:"/^\/[a-zA-Z]{4}$/U"; sid:2029562; rev:1;)

# 检测 Cobalt Strike 命名管道（SMB 信标）
alert smb any any -> any any (msg:"ET MALWARE CobaltStrike Named Pipe"; \
  content:"|MSRPC|"; content:"\\\\pipe\\\\"; content:"MSSE-"; sid:2029563; rev:1;)
```

## 可延展 C2 配置文件 HTTP 指标

| 模式 | URI 正则 | 上下文 |
|------|---------|--------|
| 默认 GET | `^/[a-zA-Z]{4}$` | 4 字符字母 URI（如 /aGth） |
| submit.php | `^/submit\.php\?id=\d+$` | 带数字 ID 的 POST 回调 |
| 像素追踪 | `^/pixel\.(gif\|png)$` | 虚假追踪像素 |
| UTM 信标 | `^/__utm\.gif$` | 模拟 Google Analytics |
| RSS 订阅 | `^/updates\.(rss\|json)$` | 虚假订阅端点 |
| JS 信标 | `^/visit\.js$` | 虚假 JavaScript 资源 |

## 默认 User-Agent 字符串

```
Mozilla/5.0 (compatible; MSIE 9.0; Windows NT 6.1; Trident/5.0)
Mozilla/4.0 (compatible; MSIE 7.0; Windows NT 5.1)
Mozilla/5.0 (compatible; MSIE 10.0; Windows NT 6.2; WOW64; Trident/6.0)
```

## 信标时序分析公式

```python
# 抖动百分比计算
intervals = [t[i+1] - t[i] for i in range(len(t) - 1)]
avg = sum(intervals) / len(intervals)
std = sqrt(sum((x - avg)**2 for x in intervals) / len(intervals))
jitter_pct = (std / avg) * 100

# 信标评分（0-100，越高越可能是信标）
beacon_score = max(0, 1 - (jitter_pct / 100)) * 100
# 评分 >= 85 = 严重，>= 60 = 高度可疑
```

## JARM 扫描器 CLI

```bash
# 扫描单个主机的 JARM 指纹
python3 jarm.py -p 443 suspicious-host.example.com

# 已知 Cobalt Strike JARM
# 07d14d16d21d21d07c42d41d00041d24a458a375eef0c576d23a7bab9a9fb1

# 与威胁情报 JARM 数据库对比
python3 jarm.py -p 8443 10.0.0.50 | grep -f cs_jarm_list.txt
```

## MITRE ATT&CK 映射

| 技术 | ID | 信标指标 |
|------|----|---------|
| 应用层协议 | T1071.001 | HTTP/HTTPS 信标模式 |
| 加密通道 | T1573.002 | 默认 TLS 证书/JA3S 匹配 |
| 非标准端口 | T1571 | 8080、8443、444 上的 HTTPS |
| 工具传输 | T1105 | 信标中的大 resp_bytes |
| 代理 | T1090 | 重定向器基础设施 |

### 参考资料

- JARM 扫描器：https://github.com/salesforce/jarm
- RITA：https://github.com/activecm/rita
- JA3/JA3S：https://github.com/salesforce/ja3
- Cobalt Strike 检测：https://thedfirreport.com
- MITRE T1071.001：https://attack.mitre.org/techniques/T1071/001/
