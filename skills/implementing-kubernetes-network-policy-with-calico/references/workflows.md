# 工作流程 - 使用 Calico 实施 Kubernetes 网络策略

## 阶段 1：发现与规划

### 映射应用通信流
```bash
# 列出所有命名空间
kubectl get namespaces

# 列出每个命名空间中的所有服务
kubectl get svc --all-namespaces -o wide

# 识别 Pod 标签
kubectl get pods --all-namespaces --show-labels

# 检查现有网络策略
kubectl get networkpolicy --all-namespaces
```

### 记录所需流量
创建流量矩阵，记录以下内容：
- 源 Pod/命名空间 -> 目标 Pod/命名空间
- 协议和端口
- 业务理由

## 阶段 2：安装并验证 Calico

```bash
# 安装 Tigera operator
kubectl create -f https://raw.githubusercontent.com/projectcalico/calico/v3.27.0/manifests/tigera-operator.yaml

# 等待 operator 就绪
kubectl wait --for=condition=Available deployment/tigera-operator -n tigera-operator --timeout=120s

# 安装 Calico 自定义资源
kubectl create -f https://raw.githubusercontent.com/projectcalico/calico/v3.27.0/manifests/custom-resources.yaml

# 验证所有 Calico Pod 正在运行
kubectl get pods -n calico-system -w

# 以 Pod 方式安装 calicoctl
kubectl apply -f https://raw.githubusercontent.com/projectcalico/calico/v3.27.0/manifests/calicoctl.yaml

# 验证节点状态
kubectl exec -n calico-system calicoctl -- calicoctl node status
```

## 阶段 3：应用默认拒绝策略

### 步骤 1 - 首先创建 DNS 允许策略
```bash
kubectl apply -f - <<EOF
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: allow-dns
  namespace: production
spec:
  podSelector: {}
  policyTypes:
    - Egress
  egress:
    - to: []
      ports:
        - protocol: UDP
          port: 53
        - protocol: TCP
          port: 53
EOF
```

### 步骤 2 - 应用默认拒绝入站策略
```bash
kubectl apply -f - <<EOF
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: default-deny-ingress
  namespace: production
spec:
  podSelector: {}
  policyTypes:
    - Ingress
EOF
```

### 步骤 3 - 应用默认拒绝出站策略
```bash
kubectl apply -f - <<EOF
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: default-deny-egress
  namespace: production
spec:
  podSelector: {}
  policyTypes:
    - Egress
EOF
```

### 步骤 4 - 按流量路径添加允许规则
```bash
# 允许前端访问后端
kubectl apply -f - <<EOF
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: allow-frontend-to-backend
  namespace: production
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
EOF
```

## 阶段 4：验证策略

### 连通性测试
```bash
# 测试允许路径（应成功）
kubectl exec -n production deploy/frontend -- wget -qO- --timeout=5 http://backend-svc:8080/health

# 测试阻止路径（应超时/失败）
kubectl exec -n production deploy/frontend -- wget -qO- --timeout=5 http://database-svc:5432

# 测试跨命名空间访问（若已拒绝则应失败）
kubectl exec -n staging deploy/test -- wget -qO- --timeout=5 http://backend-svc.production:8080/health
```

### 监控被拒绝的连接
```bash
# 查看 Calico 日志中被拒绝的连接
kubectl logs -n calico-system -l k8s-app=calico-node --tail=50 | grep -i deny

# 启用流日志（Calico Enterprise）
kubectl exec -n calico-system calicoctl -- calicoctl get felixconfiguration default -o yaml
```

## 阶段 5：Calico 高级策略

### 应用全局安全基线
```bash
kubectl exec -n calico-system calicoctl -- calicoctl apply -f - <<EOF
apiVersion: projectcalico.org/v3
kind: GlobalNetworkPolicy
metadata:
  name: security-baseline
spec:
  order: 100
  types:
    - Ingress
    - Egress
  egress:
    - action: Allow
      protocol: UDP
      destination:
        ports:
          - 53
    - action: Allow
      protocol: TCP
      destination:
        ports:
          - 53
  ingress:
    - action: Allow
      source:
        selector: "projectcalico.org/namespace in {'kube-system', 'monitoring'}"
EOF
```

## 阶段 6：日常运营

### 定期策略审计
1. 每月审查流量矩阵
2. 验证策略与已记录的流量是否一致
3. 删除已下线服务的过时策略
4. 新服务部署时更新策略

### 事件响应
1. 发现可疑流量时，立即应用紧急拒绝策略
2. 分析 Calico 流日志进行调查
3. 通过工作负载端点识别受损 Pod
4. 应用针对性拒绝策略隔离 Pod
