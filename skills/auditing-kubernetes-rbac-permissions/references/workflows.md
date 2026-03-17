# 工作流程 - RBAC 审计

## 工作流程 1：全面 RBAC 审计

```
[导出所有 RBAC] --> [识别 cluster-admin 绑定] --> [检查通配符权限]
       |                       |                                    |
       v                       v                                    v
  kubectl get all      标记非系统                      标记 * 动词、* 资源
  RBAC 资源            cluster-admin 用户              发现过度权限
       |                       |                                    |
       +----------+------------+------------------------------------+
                  |
                  v
       [检查服务账户权限]
                  |
                  v
       [识别权限提升路径]
                  |
                  v
       [生成修复建议报告]
```

## 工作流程 2：最小权限实施

```
步骤 1：按团队/服务清点当前权限
步骤 2：记录实际所需操作
步骤 3：创建最小 Role/ClusterRole
步骤 4：使用 auth can-i --dry-run 测试
步骤 5：应用新绑定
步骤 6：删除过度宽松的绑定
步骤 7：使用自动化审计验证
```

## 工作流程 3：持续 RBAC 监控

```yaml
# 每周 RBAC 审计 CronJob
apiVersion: batch/v1
kind: CronJob
metadata:
  name: rbac-audit
spec:
  schedule: "0 2 * * 1"  # 每周一凌晨 2 点
  jobTemplate:
    spec:
      template:
        spec:
          containers:
          - name: audit
            image: bitnami/kubectl:latest
            command:
            - /bin/sh
            - -c
            - |
              kubectl get clusterrolebindings -o json | jq '.items[] | select(.roleRef.name=="cluster-admin") | .metadata.name' > /audit/cluster-admin-bindings.txt
              kubectl get clusterroles -o json | jq '.items[] | select(.rules[]? | (.verbs | index("*")) and (.resources | index("*"))) | .metadata.name' > /audit/wildcard-roles.txt
          restartPolicy: Never
```
