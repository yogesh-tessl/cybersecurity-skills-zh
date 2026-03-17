# API 参考：在 Splunk 中对安全告警进行分类

## splunklib（Splunk Python SDK）

### 安装
```bash
pip install splunk-sdk
```

### 连接
```python
import splunklib.client as client
service = client.connect(host="localhost", port=8089,
                         username="admin", password="password")
```

### 运行搜索
```python
# 阻塞式搜索（等待结果）
job = service.jobs.create(query, exec_mode="blocking")

# 解析结果
import splunklib.results as results
for result in results.JSONResultsReader(job.results(output_mode="json")):
    if isinstance(result, dict):
        print(result)
```

### 搜索参数
| 参数 | 说明 |
|------|------|
| `exec_mode` | `blocking`（等待）或 `normal`（异步） |
| `earliest_time` | 搜索时间范围起点（如 `-24h`） |
| `latest_time` | 搜索时间范围终点（如 `now`） |
| `output_mode` | `json`、`xml` 或 `csv` |

## 分类常用 SPL 命令

| 命令 | 用途 |
|------|------|
| `` `notable` `` | 访问 ES 重要事件的宏 |
| `lookup asset_lookup_by_cidr` | 使用资产信息进行丰富化 |
| `lookup identity_lookup_expanded` | 使用身份上下文进行丰富化 |
| `lookup threat_intel_by_ip` | 对照威胁订阅检查 IP |
| `tstats` | 快速数据模型统计 |
| `sendalert update_notable_event` | 更新重要事件状态 |

## 重要事件状态值
| 值 | 状态 |
|----|------|
| 0 | 未分配 |
| 1 | 新建 |
| 2 | 处理中 |
| 3 | 等待中 |
| 4 | 已解决 |
| 5 | 已关闭 |

## 处置类别
| 处置 | 判定标准 |
|------|----------|
| 真阳性（True Positive） | 已确认存在恶意活动 |
| 良性真阳性（Benign True Positive） | 告警正确触发但活动经过授权 |
| 误报（False Positive） | 检测逻辑匹配了良性行为 |
| 待定（Undetermined） | 数据不足以完成分类 |

## 参考资料
- Splunk Python SDK：https://dev.splunk.com/enterprise/docs/devtools/python/sdk-python/
- Splunk ES 重要事件：https://docs.splunk.com/Documentation/ES/latest/Admin/Managenotableevents
- SPL 参考手册：https://docs.splunk.com/Documentation/Splunk/latest/SearchReference/
