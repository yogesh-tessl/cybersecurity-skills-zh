# 工作流程 - Kubernetes Pod 安全标准（Pod Security Standards）

## 工作流程 1：从 PodSecurityPolicy 迁移到 PSS

```
[识别 PSP 使用情况] --> [将 PSP 映射到 PSS 级别] --> [应用 audit/warn 标签]
        |                        |                           |
        v                        v                           v
  kubectl get psp          特权 PSP -> baseline    监控审计日志
  列出所有命名空间         限制性 PSP -> restricted  持续 2-4 周
        |                        |                           |
        +------------------------+---------------------------+
                                 |
                                 v
                    [按命名空间启用 enforce 模式]
                                 |
                                 v
                    [删除 PodSecurityPolicy 资源]
                                 |
                                 v
                    [禁用 PSP 准入控制器]
```

## 工作流程 2：新命名空间上线

```
步骤 1：对工作负载敏感度分类
  - 系统/基础设施 -> Privileged（仅 kube-system）
  - 通用工作负载 -> Baseline + Restricted 警告
  - 生产/敏感数据 -> Restricted enforce

步骤 2：创建带标签的命名空间
  kubectl create namespace $NS
  kubectl label namespace $NS \
    pod-security.kubernetes.io/enforce=$LEVEL \
    pod-security.kubernetes.io/audit=restricted \
    pod-security.kubernetes.io/warn=restricted

步骤 3：使用 dry-run 测试
  kubectl run test --image=nginx -n $NS --dry-run=server

步骤 4：使用合规安全上下文部署工作负载

步骤 5：验证强制执行
  kubectl get events -n $NS --field-selector reason=FailedCreate
```

## 工作流程 3：CI/CD PSS 合规检查

```yaml
# 部署前验证
name: PSS 合规检查
on: pull_request

jobs:
  validate:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4

      - name: 安装 kubescape
        run: curl -s https://raw.githubusercontent.com/kubescape/kubescape/master/install.sh | /bin/bash

      - name: 扫描清单文件以确保符合 PSS restricted 要求
        run: |
          kubescape scan framework nsa \
            --controls-config controls.json \
            --format junit --output results.xml \
            k8s-manifests/

      - name: 验证安全上下文
        run: |
          for file in k8s-manifests/*.yaml; do
            echo "Checking $file..."
            # 验证 runAsNonRoot
            if ! grep -q "runAsNonRoot: true" "$file"; then
              echo "FAIL: Missing runAsNonRoot in $file"
              exit 1
            fi
            # 验证 drop ALL
            if ! grep -q "drop:" "$file" || ! grep -A1 "drop:" "$file" | grep -q "ALL"; then
              echo "FAIL: Missing drop ALL capabilities in $file"
              exit 1
            fi
          done
```

## 工作流程 4：违规响应

```
[检测到 PSA 违规]
        |
        +-- enforce 模式 --> Pod 被拒绝 --> 通知开发者
        |                                         |
        |                                         v
        |                                   修复安全上下文
        |                                   重新部署
        |
        +-- audit 模式 --> Pod 允许运行，生成审计日志条目
        |                         |
        |                         v
        |                   每周审计审查
        |                   创建修复工单
        |
        +-- warn 模式 --> Pod 允许运行，向用户显示警告
                                |
                                v
                          开发者看到警告
                          在 enforce 模式推广前完成修复
```
