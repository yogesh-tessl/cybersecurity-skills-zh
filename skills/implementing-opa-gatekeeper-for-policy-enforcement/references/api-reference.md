# API 参考：OPA Gatekeeper 策略强制执行

## OPA REST API（localhost:8181）

| 端点 | 方法 | 说明 |
|------|------|------|
| `/v1/data/{path}` | GET/POST | 查询策略 |
| `/v1/policies/{id}` | PUT | 创建/更新策略 |
| `/v1/data` | POST | 根据策略评估输入 |

## Gatekeeper CRD

| CRD | 说明 |
|-----|------|
| `ConstraintTemplate` | 定义策略模式 + Rego 逻辑 |
| `Constraint` | 实例化一个模板 |
| `Config` | 审计/同步配置 |

## ConstraintTemplate 示例
```yaml
apiVersion: templates.gatekeeper.sh/v1
kind: ConstraintTemplate
metadata:
  name: k8srequiredlabels
spec:
  crd:
    spec:
      names:
        kind: K8sRequiredLabels
  targets:
    - target: admission.k8s.gatekeeper.sh
      rego: |
        package k8srequiredlabels
        violation[{"msg": msg}] {
          not input.review.object.metadata.labels["app"]
          msg := "缺少必需的 Label：app"
        }
```

## 关键库

| 库 | 用途 |
|----|------|
| `kubernetes` | K8s API 客户端 |
| `requests` | OPA REST 查询 |
| `subprocess` | kubectl 命令 |
