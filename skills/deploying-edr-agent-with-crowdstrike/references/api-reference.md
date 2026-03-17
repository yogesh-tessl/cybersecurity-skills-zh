# CrowdStrike EDR 部署 — API 参考

## 库

| 库 | 安装方式 | 用途 |
|----|----------|------|
| crowdstrike-falconpy | `pip install crowdstrike-falconpy` | 官方 CrowdStrike Falcon SDK |

## 关键 FalconPy 服务类

| 类 | 描述 |
|----|------|
| `Hosts(client_id, client_secret)` | 主机/设备管理 |
| `Detections(client_id, client_secret)` | 检测查询和管理 |
| `RealTimeResponse(client_id, client_secret)` | RTR 会话管理 |
| `SensorDownload(client_id, client_secret)` | 传感器安装包下载 |
| `Prevention(client_id, client_secret)` | 防护策略管理 |

## 关键方法

| 方法 | 描述 |
|------|------|
| `hosts.query_devices_by_filter(filter=, limit=)` | 查询主机 ID |
| `hosts.get_device_details(ids=[])` | 获取主机详情 |
| `hosts.perform_action(action_name="contain", ids=[])` | 隔离/解除隔离 |
| `detections.query_detects(filter=, sort=)` | 查询检测 ID |
| `detections.get_detect_summaries(body={"ids": []})` | 获取检测详情 |

## FQL 过滤器示例

```
platform_name:'Windows' + status:'normal'
last_seen:>='2024-01-01T00:00:00Z'
hostname:'*server*'
```

## 外部参考资料

- [FalconPy 文档](https://www.falconpy.io/)
- [CrowdStrike API Swagger](https://assets.falcon.crowdstrike.com/support/api/swagger.html)
- [FalconPy GitHub](https://github.com/CrowdStrike/falconpy)
