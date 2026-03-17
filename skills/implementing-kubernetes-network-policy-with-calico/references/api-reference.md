# API 参考：使用 Calico 实施 Kubernetes 网络策略

## Kubernetes NetworkPolicy

```yaml
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: default-deny-all
  namespace: production
spec:
  podSelector: {}
  policyTypes: [Ingress, Egress]
```

## Calico GlobalNetworkPolicy

```yaml
apiVersion: projectcalico.org/v3
kind: GlobalNetworkPolicy
metadata:
  name: deny-external
spec:
  order: 100
  selector: app == "backend"
  types: [Ingress]
  ingress:
    - action: Deny
      source:
        nets: ["0.0.0.0/0"]
```

## calicoctl CLI

```bash
# 应用策略
calicoctl apply -f policy.yaml
# 获取策略
calicoctl get globalnetworkpolicy -o yaml
# 获取主机端点
calicoctl get hostendpoint
```

## 策略类型

| 类型 | 作用域 | 排序 |
|------|-------|----------|
| NetworkPolicy | 命名空间 | 累加（OR） |
| GlobalNetworkPolicy | 集群级别 | 按 `order` 字段排序 |

## 常见策略模式

| 模式 | 说明 |
|---------|-------------|
| 默认拒绝 | 空 podSelector，无规则 |
| 允许 DNS | 出口到 kube-system UDP/TCP 53 |
| 允许来自命名空间的入口 | namespaceSelector 匹配 |
| 允许到外部 CIDR | 出口中使用 ipBlock |

### 参考资料

- Calico 文档：https://docs.tigera.io/calico/
- K8s NetworkPolicy：https://kubernetes.io/docs/concepts/services-networking/network-policies/
- Calico 策略教程：https://docs.tigera.io/calico/latest/network-policy/
