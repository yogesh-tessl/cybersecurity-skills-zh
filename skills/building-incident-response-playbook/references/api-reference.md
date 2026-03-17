# API 参考：构建事件响应手册

## TheHive API（案例管理）

```python
import requests

THEHIVE_URL = "http://thehive:9000"
headers = {"Authorization": "Bearer <api_key>"}

# 从手册创建新案例
resp = requests.post(f"{THEHIVE_URL}/api/v1/case", headers=headers, json={
    "title": "Ransomware - IR-2024-0450",
    "severity": 3,
    "tlp": 3,
    "pap": 2,
    "tags": ["ransomware", "playbook:ransomware-v2.1"],
    "description": "在 WORKSTATION-042 检测到勒索软件",
})

# 从手册阶段添加任务
resp = requests.post(f"{THEHIVE_URL}/api/v1/case/{case_id}/task",
    headers=headers, json={
        "title": "隔离受影响主机",
        "group": "Containment",
        "status": "Waiting",
    })

# 添加可观察对象（IOC）
resp = requests.post(f"{THEHIVE_URL}/api/v1/case/{case_id}/observable",
    headers=headers, json={
        "dataType": "ip",
        "data": "185.234.218.50",
        "message": "C2 服务器",
        "tlp": 2,
        "ioc": True,
    })
```

## Cortex XSOAR API（SOAR 手册）

```python
# 触发手册运行
resp = requests.post("https://xsoar/api/v2/incident/investigate",
    headers={"Authorization": "<api_key>"},
    json={"id": "incident-123", "playbookId": "Phishing_Response_v2"})

# 列出可用手册
resp = requests.get("https://xsoar/api/v2/playbook/search",
    headers={"Authorization": "<api_key>"},
    json={"query": "name:Phishing*"})
```

## Splunk SOAR (Phantom) API

```python
# 在容器上运行手册
resp = requests.post("https://phantom/rest/playbook_run",
    headers={"ph-auth-token": "<token>"},
    json={"container_id": 42, "playbook_id": 15, "scope": "new"})
```

## NIST SP 800-61r3 阶段

| 阶段 | 关键操作 |
|-------|-------------|
| 准备（Preparation） | 手册、工具、联系人、培训 |
| 检测与分析（Detection & Analysis） | 告警、分诊、定性、严重性 |
| 遏制（Containment） | 隔离、封锁、证据保全 |
| 根除（Eradication） | 根本原因清除、IOC 扫描 |
| 恢复（Recovery） | 恢复、验证、监控 |
| 事后处理（Post-Incident） | 经验教训、检测改进 |

### 参考资料

- TheHive API: https://docs.strangebee.com/thehive/api-docs/
- Cortex XSOAR API: https://xsoar.pan.dev/docs/reference/api/
- NIST SP 800-61r3: https://csrc.nist.gov/pubs/sp/800/61/r3/final
- Splunk SOAR API: https://docs.splunk.com/Documentation/SOAR/
