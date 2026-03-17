# API 参考：使用 Calico 实施容器网络策略

## calicoctl 命令

```bash
# 列出所有命名空间的网络策略
calicoctl get networkpolicy --all-namespaces -o json

# 列出全局网络策略
calicoctl get globalnetworkpolicy -o json

# 检查 Calico 节点状态
calicoctl node status

# 应用 Calico 网络策略
calicoctl apply -f policy.yaml

# 获取工作负载端点
calicoctl get workloadendpoint -o wide

# 检查 IP 池配置
calicoctl get ippool -o json
```

## Kubernetes NetworkPolicy 与 Calico 对比

| 功能 | K8s NetworkPolicy | Calico NetworkPolicy | Calico GlobalNetworkPolicy |
|---------|-------------------|---------------------|-----------------------------|
| 作用域 | 命名空间 | 命名空间 | 集群级别 |
| 选择器 | Pod 标签 | Pod + 服务账户 | 所有工作负载 + 主机端点 |
| 规则类型 | 入口、出口 | 入口、出口 | 入口、出口 |
| DNS 策略 | 不支持 | 支持 | 支持 |
| 顺序/优先级 | 不支持 | 支持（order 字段） | 支持（order 字段） |
| CIDR 范围 | 支持 | 支持 | 支持 |

## 默认拒绝策略模板

```yaml
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: default-deny-ingress
  namespace: production
spec:
  podSelector: {}
  policyTypes:
    - Ingress
```

## Python kubernetes 客户端

```python
from kubernetes import client, config

config.load_kube_config()
net_v1 = client.NetworkingV1Api()
policies = net_v1.list_network_policy_for_all_namespaces()
for p in policies.items:
    print(p.metadata.name, p.metadata.namespace)
```

安装：`pip install kubernetes`

## 参考资料

- Calico 网络策略：https://docs.tigera.io/calico/latest/network-policy/get-started/calico-policy/calico-network-policy
- calicoctl 参考：https://docs.tigera.io/calico-enterprise/latest/reference/clis/calicoctl/overview
- K8s 网络策略：https://kubernetes.io/docs/concepts/services-networking/network-policies/
