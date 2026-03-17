# API 参考：BeyondCorp 零信任评估 Agent

## 依赖项

| 库 | 版本 | 用途 |
|----|------|------|
| requests | >=2.28 | Google Cloud IAP 和 Access Context Manager API 的 HTTP 客户端 |

## CLI 用法

```bash
python scripts/agent.py \
  --project my-gcp-project \
  --output-dir /reports/ \
  --output beyondcorp_report.json
```

## 函数

### `get_gcloud_token() -> str`
运行 `gcloud auth print-access-token` 获取 Bearer token。

### `list_iap_resources(project_id, token) -> list`
GET 项目的 IAP 隧道目标组。

### `get_iap_settings(project_id, resource, token) -> dict`
GET 特定计算服务资源的 IAP 设置。

### `list_access_levels(org_id, policy_name, token) -> list`
GET Access Context Manager 的 `/accessPolicies/{name}/accessLevels`。

### `audit_iap_bindings(project_id, token) -> list`
POST `getIamPolicy` 并过滤 IAP 相关角色绑定。

### `assess_zero_trust_posture(project_id, token) -> dict`
评估 IAP 覆盖率、绑定安全性，检查 allUsers 暴露情况。

### `generate_report(project_id, token) -> dict`
根据发现结果计算零信任评分（0-100）。

## 使用的 Google Cloud API

| API | 端点 |
|-----|------|
| IAP | `iap.googleapis.com/v1/projects/{id}/iap_tunnel/...` |
| Access Context Manager | `accesscontextmanager.googleapis.com/v1/accessPolicies/...` |
| Resource Manager | `cloudresourcemanager.googleapis.com/v1/projects/{id}:getIamPolicy` |

## 输出结构

```json
{
  "project": "my-project",
  "posture": {"iap_resources": 5, "findings": []},
  "zero_trust_score": 85
}
```
