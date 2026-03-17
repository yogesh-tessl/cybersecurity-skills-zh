# 标准参考：加固 GitHub Actions 工作流（Securing GitHub Actions Workflows）

## NIST SSDF（SP 800-218）

### PS.1：保护所有形式的代码
- 工作流是代码，必须受到审查和保护
- 将 Action 依赖项固定到 SHA 摘要
- 最小化 GITHUB_TOKEN 权限

## CIS 软件供应链安全

- BD-1：定义构建过程的安全要求
- BD-2：自动化构建配置的安全验证
- BD-3：将所有外部依赖项固定到不可变引用

## OWASP CI/CD Top 10 风险

| 风险 | GitHub Actions 缓解措施 |
|------|--------------------------|
| CICD-SEC-1：流程控制不足 | 环境保护规则、CODEOWNERS |
| CICD-SEC-3：依赖链滥用 | Action 的 SHA 固定 |
| CICD-SEC-4：污染流水线执行（Poisoned Pipeline Execution） | 限制 pull_request_target，输入净化 |
| CICD-SEC-6：凭据卫生 | OIDC 联合、最小 GITHUB_TOKEN 范围 |
| CICD-SEC-9：产物完整性 | 在工作流中对产物进行签名 |

## SLSA 框架

- 第 2 级：托管构建服务（GitHub Actions 符合条件）
- 第 3 级：具有隔离保证的加固构建平台
- 工作流加固防止来源伪造
