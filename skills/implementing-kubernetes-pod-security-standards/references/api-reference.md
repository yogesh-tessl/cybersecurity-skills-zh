# API 参考：实施 Kubernetes Pod 安全标准

## PSA 命名空间标签

```bash
# 应用受限级别强制执行
kubectl label namespace production \
  pod-security.kubernetes.io/enforce=restricted \
  pod-security.kubernetes.io/audit=restricted \
  pod-security.kubernetes.io/warn=restricted --overwrite
```

## Pod 安全标准级别

| 级别 | 说明 | 阻止内容 |
|-------|-------------|--------|
| Privileged（特权级） | 不受限制 | 无 |
| Baseline（基线级） | 最低限制 | hostNetwork、privileged、hostPID/IPC |
| Restricted（受限级） | 严格限制 | + runAsNonRoot、丢弃所有能力、seccomp |

## PSA 模式

| 模式 | 行为 |
|------|----------|
| enforce（强制） | 拒绝违规 Pod |
| audit（审计） | 记录违规（允许 Pod） |
| warn（警告） | 警告用户（允许 Pod） |

## 基线级违规项

| 字段 | 禁止值 |
|-------|----------------|
| `spec.hostNetwork` | true |
| `spec.hostPID` | true |
| `spec.hostIPC` | true |
| `containers[*].securityContext.privileged` | true |
| `containers[*].securityContext.capabilities.add` | 非默认值 |

## 受限级违规项（在基线级基础上增加）

| 字段 | 要求 |
|-------|----------|
| `runAsNonRoot` | true |
| `allowPrivilegeEscalation` | false |
| `capabilities.drop` | ["ALL"] |
| `seccompProfile.type` | RuntimeDefault 或 Localhost |

### 参考资料

- K8s PSS：https://kubernetes.io/docs/concepts/security/pod-security-standards/
- PSA：https://kubernetes.io/docs/concepts/security/pod-security-admission/
- 从 PSP 迁移：https://kubernetes.io/docs/tasks/configure-pod-container/migrate-from-psp/
