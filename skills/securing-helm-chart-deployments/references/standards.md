# 标准与参考 — 加固 Helm Chart 部署（Securing Helm Chart Deployments）

## NIST SP 800-190
- 第 4.1 节：镜像漏洞和配置缺陷
- 第 5.2 节：镜像仓库安全与 Chart 来源验证
- 第 5.4 节：安全部署配置

## CIS Kubernetes Benchmark v1.8
- 5.2.1-5.2.9：通过 Chart 默认值强制实施 Pod 安全标准
- 5.7.3：将安全上下文应用于 Pod 和容器

## SLSA（软件产物供应链安全级别，Supply chain Levels for Software Artifacts）
- 第 1 级：已记录的构建过程（Helm Chart CI）
- 第 2 级：源码版本控制，签名来源
- 第 3 级：加固的构建平台，签名产物
- 第 4 级：双方审查，密封构建（hermetic builds）

## Helm 安全资源

| 资源 | URL |
|----------|-----|
| Helm 安全最佳实践 | https://helm.sh/docs/chart_best_practices/ |
| Helm 来源与完整性 | https://helm.sh/docs/topics/provenance/ |
| kube-linter | https://github.com/stackrox/kube-linter |
| checkov Kubernetes 检查 | https://www.checkov.io/5.Policy%20Index/kubernetes.html |
| helm-secrets 插件 | https://github.com/jkroepke/helm-secrets |

## 合规映射

### PCI DSS v4.0
- 要求 6.3.1：安全漏洞的识别和管理
- 要求 6.5.1：变更通过变更控制流程进行管理

### SOC 2
- CC8.1：变更管理 — 受控的部署过程
