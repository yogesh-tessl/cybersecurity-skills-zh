# Pod 安全标准（Pod Security Standards）实施模板

## 命名空间分类

| 命名空间 | 当前 PSS 级别 | 目标 PSS 级别 | 迁移状态 |
|-----------|------------------|------------------|------------------|
| kube-system | privileged | privileged | N/A |
| production | | restricted | |
| staging | | baseline | |
| development | | baseline | |

## PSS 标签配置

| 命名空间 | enforce | audit | warn | 版本 |
|-----------|---------|-------|------|---------|
| | | | | latest |

## 工作负载合规检查清单

### Pod 安全上下文
- [ ] runAsNonRoot: true
- [ ] runAsUser: 非零（例如 65534）
- [ ] runAsGroup: 非零
- [ ] fsGroup: 适当的组 ID
- [ ] seccompProfile.type: RuntimeDefault

### 容器安全上下文
- [ ] allowPrivilegeEscalation: false
- [ ] readOnlyRootFilesystem: true
- [ ] capabilities.drop: ["ALL"]
- [ ] capabilities.add: 仅在需要时添加 NET_BIND_SERVICE
- [ ] privileged: false（或未设置）

### Pod 规格
- [ ] automountServiceAccountToken: false（除非需要）
- [ ] 无 hostNetwork、hostPID、hostIPC
- [ ] 无 hostPath 卷
- [ ] 容器规格中无 hostPort
- [ ] 已定义资源请求和限制

## 迁移计划

| 阶段 | 操作 | 时间表 | 状态 |
|-------|--------|----------|--------|
| 1 | 应用 audit+warn 标签 | 第1周 | |
| 2 | 审查审计违规 | 第2-3周 | |
| 3 | 修复工作负载安全上下文 | 第4-6周 | |
| 4 | 启用 baseline 强制执行 | 第7周 | |
| 5 | 启用 restricted 强制执行 | 第8周 | |

## 例外情况

| 命名空间 | 工作负载 | 所需级别 | 理由 | 审批人 |
|-----------|----------|---------------|---------------|-------------|
| | | | | |
