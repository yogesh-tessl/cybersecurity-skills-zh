# 详细狩猎工作流程 - C2 信标检测

## 阶段 1：HTTP/HTTPS 信标检测

### 步骤 1.1 - Splunk 频率分析
```spl
index=proxy OR index=firewall
| where NOT match(dest, "(?i)(microsoft|google|amazonaws|cloudflare|akamai)")
| bin _time span=1s
| stats count by src_ip dest _time
| streamstats current=f last(_time) as prev_time by src_ip dest
| eval interval=_time-prev_time
| stats count avg(interval) as avg_interval stdev(interval) as stdev_interval min(interval) as min_interval max(interval) as max_interval by src_ip dest
| where count > 50
| eval cv=stdev_interval/avg_interval
| where cv < 0.20 AND avg_interval > 30 AND avg_interval < 86400
| sort cv
| table src_ip dest count avg_interval stdev_interval cv
```

### 步骤 1.2 - KQL 信标检测
```kql
DeviceNetworkEvents
| where Timestamp > ago(24h)
| where RemoteIPType == "Public"
| summarize ConnectionTimes=make_list(Timestamp), Count=count() by DeviceName, RemoteIP, RemoteUrl
| where Count > 50
| extend Intervals = array_sort_asc(ConnectionTimes)
| mv-apply Intervals on (
    extend NextTime = next(Intervals)
    | where isnotempty(NextTime)
    | extend IntervalSec = datetime_diff('second', NextTime, Intervals)
    | summarize AvgInterval=avg(IntervalSec), StdDev=stdev(IntervalSec)
)
| extend CV = StdDev / AvgInterval
| where CV < 0.2 and AvgInterval > 30
```

## 阶段 2：DNS 信标与隧道

### 步骤 2.1 - DNS 查询频率分析
```spl
index=dns
| rex field=query "(?<subdomain>[^.]+)\.(?<domain>[^.]+\.[^.]+)$"
| stats count dc(subdomain) as unique_subdomains avg(len(query)) as avg_query_len by src_ip domain
| where count > 100 AND (unique_subdomains > 50 OR avg_query_len > 40)
| sort -count
```

### 步骤 2.2 - DNS 熵分析
```spl
index=dns query_type IN ("TXT", "NULL", "CNAME", "MX")
| rex field=query "^(?<subdomain>[^.]+)"
| eval entropy=0
| foreach * [eval entropy=entropy]
| where len(subdomain) > 20
| stats count by src_ip query domain
| where count > 20
```

### 步骤 2.3 - RITA 风格信标分析
RITA 自动分析 Zeek 日志，检测：
- 带抖动容忍的连接频率
- DNS 隧道指标
- 长连接持续时间
- 异常 User-Agent

## 阶段 3：JA3/JA4 TLS 指纹

### 步骤 3.1 - 异常 TLS 指纹
```spl
index=zeek sourcetype=bro_ssl
| stats count dc(id.resp_h) as unique_dests values(id.resp_h) as destinations by ja3 ja3s
| where count > 10
| lookup ja3_known_bad ja3
| where match="true"
| table ja3 ja3s count unique_dests destinations
```

### 步骤 3.2 - 自签名证书检测
```spl
index=zeek sourcetype=bro_ssl
| where validation_status!="ok"
| stats count by id.orig_h id.resp_h server_name validation_status
| where count > 10
| sort -count
```

## 阶段 4：进程级关联

### 步骤 4.1 - 映射进程至网络连接
```spl
index=sysmon EventCode=3
| where NOT match(DestinationIp, "^(10\.|172\.(1[6-9]|2[0-9]|3[01])\.|192\.168\.)")
| stats count values(DestinationPort) as ports dc(DestinationIp) as unique_ips by Image Computer
| where count > 50 AND unique_ips < 5
| sort -count
```

### 步骤 4.2 - 异常进程网络活动
```spl
index=sysmon EventCode=3
| where match(Image, "(?i)(notepad|calc|mspaint|write|wordpad)")
| stats count by Image DestinationIp DestinationPort Computer
```

## 阶段 5：域名情报

### 步骤 5.1 - 新注册/年轻域名检测
检查信标分析中发现的域名：
- WHOIS 注册时间 < 30 天
- 使用隐私保护注册的域名
- 托管在防弹托管基础设施上
- 无历史被动 DNS 数据

### 步骤 5.2 - DGA 域名检测
算法生成域名（DGA）的指标：
- 高字符熵（> 每字符 3.5 比特）
- 域名中无词典单词
- 异常 TLD 组合
- 顺序注册模式

## 阶段 6：验证与响应

### 步骤 6.1 - 确认 C2 活动
1. 捕获可疑 C2 流量的数据包样本
2. 分析 TLS 证书详情
3. 在多个威胁情报来源中验证域名/IP
4. 审查终端进程树
5. 查找相关文件投放或工具传输

### 步骤 6.2 - 响应动作
1. 在防火墙和代理处封锁 C2 域名/IP
2. 隔离失陷终端
3. 保全取证证据
4. 重置受影响系统上使用的凭据
5. 使用相同失陷指标狩猎其他感染主机
