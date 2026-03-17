# 标准与参考 — 使用 kubesec 扫描 Kubernetes 清单（Kubesec Manifest Scanning）

## 行业标准

### CIS Kubernetes Benchmark v1.9
- 第 5.2 节：Pod 安全标准 — kubesec 验证特权模式、宿主命名空间
- 第 5.7 节：通用策略 — 服务账户配置、资源限制
- 直接映射到 kubesec 容器安全上下文评分检查项

### NIST SP 800-190：应用容器安全指南
- 第 3.1 节：镜像漏洞和配置缺陷
- 第 3.4 节：编排器安全 — 部署前进行清单验证
- 第 4.1 节：镜像漏洞对策

### Kubernetes Pod 安全标准（PSS）
- **特权级（Privileged）**：无限制（kubesec 评分最低）
- **基线级（Baseline）**：防止已知的权限提升（kubesec 验证 hostPID、hostNetwork、privileged）
- **受限级（Restricted）**：最佳实践执行（kubesec 验证所有建议的控制项）

## 合规映射

| kubesec 检查项 | CIS 控制 | NIST 800-190 | PCI DSS |
|---------------|-------------|--------------|---------|
| 特权容器 | 5.2.1 | 3.4.4 | 2.2 |
| 宿主 PID 命名空间 | 5.2.2 | 3.4.2 | 2.2 |
| 宿主网络 | 5.2.4 | 3.4.3 | 1.3 |
| 以 root 运行 | 5.2.6 | 3.4.1 | 7.1 |
| 只读根文件系统（ReadOnlyRootFilesystem） | 5.2.8 | 4.1.2 | 2.2 |
| 资源限制 | 5.4.1 | 4.3.1 | 2.2 |
| 服务账户 | 5.1.5 | 3.4.5 | 7.2 |

## 工具生态

### 互补扫描工具
- **Kubescape**：NSA/CISA 框架合规扫描
- **Checkov**：基础设施即代码安全扫描（涵盖 Kubernetes）
- **Datree**：使用自定义规则的策略执行
- **OPA/Gatekeeper**：作为准入控制器的运行时策略执行

### 集成点
- 开发者反馈的 pre-commit 钩子
- 阻止不安全部署的 CI/CD 流水线门禁
- 用于运行时强制执行的准入 Webhook
- 左移安全的 IDE 插件
