# API 参考：分析 Kubernetes 审计日志

## 审计日志格式（JSON Lines）

```json
{
  "kind": "Event",
  "apiVersion": "audit.k8s.io/v1",
  "level": "RequestResponse",
  "verb": "create",
  "user": {"username": "admin", "groups": ["system:masters"]},
  "sourceIPs": ["10.0.0.5"],
  "objectRef": {
    "resource": "pods",
    "subresource": "exec",
    "namespace": "default",
    "name": "web-pod"
  },
  "responseStatus": {"code": 200},
  "requestReceivedTimestamp": "2025-03-15T14:00:00Z"
}
```

## 安全关键审计事件

| 事件 | objectRef | 严重程度 |
|-------|-----------|----------|
| Pod exec | `resource: pods, subresource: exec` | 高 |
| Secret 访问 | `resource: secrets, verb: get/list` | 高 |
| RBAC 变更 | `resource: clusterrolebindings` | 严重 |
| 特权 Pod | `requestObject.spec.containers[].securityContext.privileged` | 严重 |
| 匿名访问 | `user.username: system:anonymous` | 严重 |

## 审计策略级别

| 级别 | 捕获内容 |
|-------|----------|
| None | 不记录 |
| Metadata | 时间戳、用户、verb、资源 |
| Request | Metadata + 请求体 |
| RequestResponse | 请求 + 响应体 |

## Python 解析

```python
import json
with open("audit.log") as f:
    for line in f:
        event = json.loads(line)
        print(event["verb"], event["objectRef"]["resource"])
```

### 参考资料

- K8s 审计：https://kubernetes.io/docs/tasks/debug/debug-cluster/audit/
- 审计策略：https://kubernetes.io/docs/reference/config-api/apiserver-audit.v1/
- Datadog k8s 审计：https://www.datadoghq.com/blog/monitor-kubernetes-audit-logs/
