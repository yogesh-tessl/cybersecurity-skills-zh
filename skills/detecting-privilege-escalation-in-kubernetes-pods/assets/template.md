# Kubernetes Pod 权限提升检测清单

## 预防控制
- [ ] 生产命名空间已将 Pod Security Admission 设置为受限（restricted）
- [ ] OPA Gatekeeper 约束已阻止特权容器
- [ ] 已通过变更 Webhook 强制实施默认安全上下文
- [ ] 已在准入阶段阻断危险能力（capabilities）

## 检测控制
- [ ] 已为权限提升模式部署 Falco 规则
- [ ] Kubernetes 审计日志已启用
- [ ] 已配置严重（CRITICAL）发现告警
- [ ] 已安排定期集群扫描

## 应阻断的危险配置

| 配置项 | 风险等级 | PSA 配置文件 |
|--------------|------------|-------------|
| privileged: true | 严重（CRITICAL） | Baseline 阻断 |
| hostPID: true | 严重（CRITICAL） | Baseline 阻断 |
| hostNetwork: true | 高（HIGH） | Baseline 阻断 |
| allowPrivilegeEscalation: true | 高（HIGH） | Restricted 阻断 |
| runAsUser: 0 | 高（HIGH） | Restricted 阻断 |
| capabilities.add: SYS_ADMIN | 严重（CRITICAL） | Restricted 阻断 |
| hostPath volumes | 高（HIGH） | Restricted 阻断 |
| automountServiceAccountToken: true | 中（MEDIUM） | 手动处理 |
