# OPA Gatekeeper 策略部署检查清单

## 策略推广计划

### 部署前
- [ ] 策略已由安全团队审查并批准
- [ ] Rego 逻辑已通过 `opa test` 测试
- [ ] ConstraintTemplate 语法已验证
- [ ] 已识别豁免命名空间

### 部署步骤
1. [ ] 向集群部署 ConstraintTemplate
2. [ ] 验证 CRD 已创建：`kubectl get crd`
3. [ ] 以 `dryrun` 模式部署 Constraint
4. [ ] 等待24小时查看审计结果
5. [ ] 审查违规并修复/豁免
6. [ ] 切换到 `warn` 模式
7. [ ] 等待7天，监控问题
8. [ ] 切换到 `deny` 模式

### 部署后
- [ ] 验证强制执行已激活
- [ ] 使用已知违规资源测试（应被拒绝）
- [ ] 更新文档
- [ ] 通知工程团队

## 策略注册表

| 策略名称 | 类型 | 模式 | 命名空间 | 所有者 |
|-------------|------|------|------------|-------|
| block-privileged | K8sBlockPrivileged | deny | 除 kube-system 外全部 | 安全团队 |
| require-labels | K8sRequiredLabels | deny | 全部 | 平台团队 |
| allowed-repos | K8sAllowedRepos | deny | production、staging | 安全团队 |
| block-latest | K8sBlockLatestTag | warn | production | DevOps |
| require-limits | K8sRequireLimits | deny | production | SRE |

## 豁免申请表

| 字段 | 值 |
|-------|-------|
| Constraint 名称 | |
| 资源 | |
| 命名空间 | |
| 理由 | |
| 持续时间 | |
| 补偿控制措施 | |
| 审批人 | |
| 到期日期 | |
