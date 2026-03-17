# 工作流程 - 检测 Kubernetes Pod 中的权限提升

## 阶段 1：评估当前状态
```bash
# 查找特权 Pod
kubectl get pods -A -o json | jq '[.items[] | select(.spec.containers[].securityContext.privileged==true) | {name:.metadata.name, ns:.metadata.namespace}]'

# 查找以 root 用户运行的 Pod
kubectl get pods -A -o json | jq '[.items[] | select(.spec.securityContext.runAsUser==0 or .spec.containers[].securityContext.runAsUser==0) | {name:.metadata.name, ns:.metadata.namespace}]'

# 查找 hostPath 挂载
kubectl get pods -A -o json | jq '[.items[] | select(.spec.volumes[]?.hostPath!=null) | {name:.metadata.name, ns:.metadata.namespace}]'
```

## 阶段 2：部署预防措施
1. 对命名空间应用 Pod Security Admission 标签
2. 部署 OPA Gatekeeper 约束策略
3. 使用不合规 Pod 进行测试（应被拒绝）

## 阶段 3：部署检测
1. 安装带权限提升检测规则的 Falco
2. 启用 Kubernetes 审计日志
3. 配置告警发送至 SIEM

## 阶段 4：响应告警
1. 识别失陷 Pod
2. 检查容器安全上下文（security context）
3. 审查进程列表和 capabilities
4. 通过 NetworkPolicy 进行隔离
5. 捕获取证数据
6. 删除失陷 Pod
