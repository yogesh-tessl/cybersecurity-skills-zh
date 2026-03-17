# 详细狩猎工作流程 - 信标频率分析

## 阶段 1：数据采集与准备

### 步骤 1.1 - 收集网络连接日志
至少采集 24 小时（理想情况为 7 天）的：
- 代理/防火墙日志（含时间戳、源/目标、字节数）
- Zeek conn.log（连接元数据）
- Zeek dns.log（DNS 查询分析）
- Zeek ssl.log（TLS 证书和 JA3 指纹）
- NetFlow/IPFIX（高层次流量数据）

### 步骤 1.2 - 统一时间戳格式
确保所有时间戳使用一致的格式（Unix 时间戳或 ISO 8601）和时区（UTC）。时间戳不一致会导致间隔计算出错。

## 阶段 2：统计频率分析

### 步骤 2.1 - Splunk 间隔计算
```spl
index=proxy OR index=firewall
| where NOT match(dest, "(?i)(microsoft|google|amazonaws|cloudflare|akamai|apple|adobe)")
| bin _time span=1s
| stats count by src_ip dest _time
| streamstats current=f last(_time) as prev_time by src_ip dest
| eval interval=_time-prev_time
| stats count avg(interval) as avg_interval stdev(interval) as stdev_interval
  min(interval) as min_interval max(interval) as max_interval
  dc(interval) as unique_intervals by src_ip dest
| where count > 50
| eval cv=stdev_interval/avg_interval
| eval jitter_pct=round((stdev_interval/avg_interval)*100, 1)
| where cv < 0.25 AND avg_interval > 30 AND avg_interval < 86400
| sort cv
| table src_ip dest count avg_interval stdev_interval cv jitter_pct
```

### 步骤 2.2 - Elastic 信标检测查询
```json
{
  "aggs": {
    "by_pair": {
      "composite": {
        "sources": [
          {"src": {"terms": {"field": "source.ip"}}},
          {"dst": {"terms": {"field": "destination.domain"}}}
        ]
      },
      "aggs": {
        "timestamps": {
          "date_histogram": {"field": "@timestamp", "fixed_interval": "1s"}
        },
        "stats": {
          "extended_stats": {"field": "event.duration"}
        }
      }
    }
  }
}
```

### 步骤 2.3 - RITA 自动化分析
```bash
# 将 Zeek 日志导入 RITA
rita import /path/to/zeek/logs mydataset

# 分析信标
rita show-beacons mydataset

# 将结果导出为 CSV
rita show-beacons mydataset --csv > beacon_results.csv

# 显示长连接
rita show-long-connections mydataset
```

## 阶段 3：抖动感知检测

### 步骤 3.1 - 检测带抖动的信标
Cobalt Strike 为其休眠时间添加可配置的抖动（0-50%）。60 秒信标配置 30% 抖动时，产生 42-78 秒的间隔。

```spl
index=proxy
| stats count by src_ip dest _time
| streamstats current=f last(_time) as prev_time by src_ip dest
| eval interval=_time-prev_time
| stats count avg(interval) as avg stdev(interval) as sd
  percentile25(interval) as p25 percentile75(interval) as p75 by src_ip dest
| where count > 50
| eval iqr=p75-p25
| eval jitter_ratio=iqr/avg
| where jitter_ratio < 0.50 AND avg > 30
| sort jitter_ratio
```

## 阶段 4：数据包大小一致性分析

### 步骤 4.1 - 载荷大小规律性
```spl
index=proxy
| stats count avg(bytes_out) as avg_bytes stdev(bytes_out) as sd_bytes
  by src_ip dest
| where count > 50
| eval data_cv=sd_bytes/avg_bytes
| where data_cv < 0.30
| sort data_cv
```

## 阶段 5：域名情报丰富

### 步骤 5.1 - 通过 WHOIS 检查域名注册时间
标记所有信标目标域名注册时间少于 30 天的情况。新注册域名与 C2 基础设施强相关。

### 步骤 5.2 - JA3/JA4 TLS 指纹
```spl
index=zeek sourcetype=bro_ssl
| stats count dc(id.resp_h) as unique_dests values(server_name) as domains by ja3
| lookup ja3_known_c2 ja3 OUTPUT framework
| where isnotnull(framework)
| table ja3 framework count unique_dests domains
```

## 阶段 6：终端关联

### 步骤 6.1 - 网络活动映射至进程
```spl
index=sysmon EventCode=3
| where NOT cidrmatch("10.0.0.0/8", DestinationIp)
  AND NOT cidrmatch("172.16.0.0/12", DestinationIp)
  AND NOT cidrmatch("192.168.0.0/16", DestinationIp)
| stats count values(DestinationPort) as ports dc(DestinationIp) as unique_ips
  by Image Computer DestinationIp
| where count > 50 AND unique_ips < 3
| sort -count
```

## 阶段 7：验证与响应

### 步骤 7.1 - 确认 C2 活动
1. 捕获可疑 C2 流量的数据包样本
2. 分析 TLS 证书（自签名、异常签发者、有效期短）
3. 在多个威胁情报来源中交叉验证域名/IP
4. 审查源终端的进程树
5. 检查相关的横向移动或工具传输

### 步骤 7.2 - 遏制动作
1. 在防火墙、代理和 DNS 沉洞（Sinkhole）处封锁 C2 域名/IP
2. 通过 EDR 网络遏制功能隔离失陷终端
3. 为取证保留内存转储和磁盘镜像
4. 重置受影响系统上使用的凭据
5. 使用已发现的失陷指标扫描环境中的其他感染主机
