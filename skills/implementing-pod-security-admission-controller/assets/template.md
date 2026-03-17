# Pod Security Admission 部署计划

## 命名空间 PSA 配置

| 命名空间 | 强制执行（Enforce） | 审计（Audit） | 警告（Warn） | 说明 |
|-----------|---------|-------|------|---------------|
| production | restricted | restricted | restricted | 生产工作负载 |
| staging | baseline | restricted | restricted | 预生产测试 |
| development | baseline | restricted | restricted | 开发工作负载 |
| kube-system | privileged | - | - | 系统组件 |
| monitoring | privileged | - | - | Prometheus、Grafana |
| ingress-nginx | baseline | restricted | restricted | Ingress 控制器 |

## 迁移检查清单

- [ ] 使用 dry-run 审计所有命名空间
- [ ] 记录每个命名空间的违规情况
- [ ] 先应用 audit+warn 模式
- [ ] 修复工作负载中的违规
- [ ] 用 dry-run 测试强制执行
- [ ] 应用 enforce 模式
- [ ] 设置集群级别默认值
- [ ] 监控被拒绝的 Pod
- [ ] 移除已弃用的 PSP（如适用）

## 合规安全上下文（Security Context）模板

```yaml
spec:
  securityContext:
    runAsNonRoot: true
    runAsUser: 1000
    fsGroup: 2000
    seccompProfile:
      type: RuntimeDefault
  containers:
    - securityContext:
        allowPrivilegeEscalation: false
        readOnlyRootFilesystem: true
        capabilities:
          drop: ["ALL"]
```
