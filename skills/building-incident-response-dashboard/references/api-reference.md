# API 参考：构建事件响应仪表盘

## splunk-sdk (splunklib)

```python
import splunklib.client as client
import splunklib.results as results

service = client.connect(host="localhost", port=8089,
                         username="admin", password="changeme")

# 运行阻塞搜索
job = service.jobs.create(
    'search index=notable | stats count by urgency',
    earliest_time="-24h", latest_time="now", exec_mode="blocking"
)
for result in results.JSONResultsReader(job.results(output_mode="json")):
    print(result)

# 创建保存的搜索（仪表盘面板）
service.saved_searches.create("IR_Affected_Systems", search="""
    search index=notable incident_id="IR-*"
    | stats count by dest, urgency | sort - count
""")
```

## IR 仪表盘的关键 SPL 模式

```spl
--- 事件摘要单值面板
| makeresults | eval status="CONTAINMENT", affected=7, contained=5

--- SOC 指标（MTTD / MTTR）
index=notable status_label="Resolved*"
| eval mttr_hours = round((status_end - _time) / 3600, 1)
| stats avg(mttr_hours) AS avg_mttr by urgency

--- 分析师工作负载
index=notable earliest=-7d | stats count by owner | sort - count

--- IOC 扩散跟踪
index=* (src_ip IN ("1.2.3.4") OR dest="evil.com")
| timechart span=1h count by sourcetype

--- 告警处置
index=notable status_label="Closed*"
| stats count by disposition
| eventstats sum(count) AS total
| eval pct = round(count/total*100, 1)
```

## Dashboard Studio（Splunk v2）

```xml
<dashboard version="2" theme="dark">
  <label>IR 仪表盘</label>
  <row>
    <panel><title>受影响系统</title>
      <table><search><query>| inputlookup ir_systems.csv</query></search></table>
    </panel>
  </row>
</dashboard>
```

## TheHive API（案例跟踪）

```python
import requests
headers = {"Authorization": "Bearer <api_key>"}
# 列出未关闭案例
resp = requests.get("http://thehive:9000/api/case",
    headers=headers, params={"range": "0-50", "sort": "-startDate"})
```

### 参考资料

- splunk-sdk-python: https://github.com/splunk/splunk-sdk-python
- Splunk Dashboard Studio: https://docs.splunk.com/Documentation/DashboardStudio
- TheHive API: https://docs.strangebee.com/thehive/api-docs/
