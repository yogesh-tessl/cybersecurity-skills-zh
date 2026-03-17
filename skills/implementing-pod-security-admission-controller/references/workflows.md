# 工作流程 - 实施 Pod 安全准入控制器

## 阶段 1：评估
1. 列出所有命名空间及其当前安全状态
2. 对每个命名空间以 restricted 配置文件执行 dry-run
3. 记录违规情况和所需豁免项

## 阶段 2：应用审计模式
```bash
for ns in production staging; do
  kubectl label namespace $ns \
    pod-security.kubernetes.io/audit=restricted \
    pod-security.kubernetes.io/warn=restricted
done
```

## 阶段 3：修复违规
1. 更新 Deployments/StatefulSets，添加合规安全上下文
2. 添加 seccomp 配置文件
3. 将容器切换为非 root 运行
4. 删除所有（ALL）能力（capabilities）

## 阶段 4：启用强制执行
```bash
kubectl label namespace production \
  pod-security.kubernetes.io/enforce=restricted \
  pod-security.kubernetes.io/enforce-version=v1.28
```

## 阶段 5：设置集群默认值
1. 创建包含 baseline 默认值的 AdmissionConfiguration
2. 应用到 kube-apiserver
3. 豁免系统命名空间

## 阶段 6：监控
1. 监控 FailedCreate 事件
2. 每周审查审计日志
3. 按需更新豁免配置
