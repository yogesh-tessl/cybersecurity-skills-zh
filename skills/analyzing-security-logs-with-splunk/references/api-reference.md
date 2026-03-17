# API 参考：使用 Splunk 分析安全日志

## splunk-sdk（splunklib）

### 连接

```python
import splunklib.client as client

service = client.connect(
    host="splunk.example.com",
    port=8089,
    username="admin",
    password="secret",
    autologin=True,
)
```

### 运行搜索

```python
import splunklib.results as results

# 阻塞（同步）搜索
job = service.jobs.create(
    "search index=windows EventCode=4625 | stats count by src_ip",
    **{"earliest_time": "-24h", "latest_time": "now", "exec_mode": "blocking"}
)

# 以 JSON 格式读取结果
reader = results.JSONResultsReader(job.results(output_mode="json"))
for row in reader:
    if isinstance(row, dict):
        print(row)
job.cancel()
```

### Oneshot 搜索（简单查询）

```python
result_stream = service.jobs.oneshot(
    "search index=windows EventCode=4624 | head 10",
    earliest_time="-1h",
    output_mode="json",
)
reader = results.JSONResultsReader(result_stream)
```

### 保存的搜索

```python
# 列出保存的搜索
for saved in service.saved_searches:
    print(saved.name)

# 运行保存的搜索
saved_search = service.saved_searches["My Alert"]
job = saved_search.dispatch()
```

### KV Store 查找

```python
collection = service.kvstore["threat_intel_iocs"]
# 插入记录
collection.data.insert(json.dumps({"ip": "1.2.3.4", "threat": "C2"}))
# 查询记录
records = collection.data.query(query=json.dumps({"threat": "C2"}))
```

### 安全分析的关键 SPL 模式

| 模式 | SPL |
|------|-----|
| 登录失败 | `index=windows EventCode=4625 \| stats count by src_ip` |
| 横向移动 | `index=windows EventCode=4624 Logon_Type=3 \| stats dc(host) by src_ip` |
| 进程创建 | `index=sysmon EventCode=1 \| table _time, Image, CommandLine` |
| C2 信标 | `index=proxy \| timechart span=1m count by dest_ip` |
| DNS 隧道 | `index=dns \| stats count, avg(len(query)) by domain` |

### Splunk REST API 端点

| 端点 | 方法 | 描述 |
|------|------|------|
| `/services/search/jobs` | POST | 创建新的搜索任务 |
| `/services/search/jobs/{sid}/results` | GET | 获取搜索结果 |
| `/services/saved/searches` | GET | 列出保存的搜索 |
| `/services/data/indexes` | GET | 列出可用索引 |
| `/services/authentication/users` | GET | 列出 Splunk 用户 |

### 参考资料

- splunk-sdk PyPI: https://pypi.org/project/splunk-sdk/
- Splunk REST API 文档: https://docs.splunk.com/Documentation/Splunk/latest/RESTREF
- Splunk SDK for Python: https://dev.splunk.com/enterprise/docs/devtools/python/sdk-python/
