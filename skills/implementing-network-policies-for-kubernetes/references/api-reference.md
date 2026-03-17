# API 参考：Kubernetes 网络策略

## 默认拒绝所有策略

```yaml
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: default-deny-all
  namespace: production
spec:
  podSelector: {}
  policyTypes:
  - Ingress
  - Egress
```

## 允许特定入站策略

```yaml
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: allow-frontend-to-backend
spec:
  podSelector:
    matchLabels:
      app: backend
  policyTypes:
  - Ingress
  ingress:
  - from:
    - podSelector:
        matchLabels:
          app: frontend
    ports:
    - protocol: TCP
      port: 8080
```

## kubectl 命令

```bash
# 获取命名空间中的所有网络策略
kubectl get networkpolicies -n <命名空间>

# 查看策略详情
kubectl describe networkpolicy <策略名称> -n <命名空间>

# 应用策略
kubectl apply -f network-policy.yaml

# 删除策略
kubectl delete networkpolicy <策略名称> -n <命名空间>

# 获取所有命名空间的策略
kubectl get networkpolicies --all-namespaces

# 以 YAML 格式导出策略
kubectl get networkpolicy <策略名称> -n <命名空间> -o yaml
```

## 策略类型

| 类型 | 说明 |
|------|------|
| Ingress（入站） | 控制到所选 Pod 的入站流量 |
| Egress（出站） | 控制从所选 Pod 发出的流量 |
| Ingress + Egress | 同时控制入站和出站流量 |

## 常见模式

| 模式 | 用途 |
|------|------|
| 默认拒绝入站 | 阻断所有未经授权的入站连接 |
| 默认拒绝出站 | 防止数据外泄 |
| 允许同命名空间 | 允许同一应用层内部通信 |
| 跨命名空间访问 | 允许监控、日志等基础设施 Pod 访问 |
| 阻断元数据端点 | 阻止访问云实例元数据服务（169.254.169.254/32） |
| 限制出站 CIDR | 将出站流量限制在特定 IP 段 |
