# 标准与框架参考

## OWASP Top 10（2021 年）CodeQL 覆盖情况

| OWASP 类别 | CodeQL CWE 覆盖 | 查询套件 |
|----------------|---------------------|-------------|
| A01 访问控制失效 | CWE-22、CWE-284、CWE-639 | security-extended |
| A02 加密机制失效 | CWE-259、CWE-327、CWE-328 | security-extended |
| A03 注入 | CWE-77、CWE-78、CWE-79、CWE-89 | default |
| A04 不安全设计 | CWE-209、CWE-256、CWE-501 | security-and-quality |
| A05 安全配置错误 | CWE-16、CWE-611 | security-extended |
| A06 自带缺陷和过时的组件 | Dependency Review / Dependabot | 不适用（独立功能） |
| A07 身份认证和验证失效 | CWE-287、CWE-798 | default |
| A08 软件和数据完整性失效 | CWE-502、CWE-829 | security-extended |
| A09 安全日志记录和监控失效 | CWE-117、CWE-778 | security-and-quality |
| A10 SSRF | CWE-918 | default |

## NIST SP 800-218（SSDF）对齐

- **PO.3**：定义安全要求 --- CodeQL 通过查询套件强制执行安全策略
- **PW.4**：复用现有的安全软件 --- Dependabot 确保依赖项已打补丁
- **PW.7**：审查和测试代码漏洞 --- 每次 PR 自动进行代码扫描
- **PW.8**：测试可执行代码 --- SARIF 集成支持将 SAST 与 DAST 结果组合
- **RV.1**：识别和确认漏洞 --- 安全概览跨组织跟踪告警

## CIS 软件供应链安全指南

- **SCS-1**：源代码管理安全 --- 分支保护规则、必需的审查者
- **SCS-2**：构建流水线 --- CodeQL 在固定 Action 版本的 GitHub Actions 中运行
- **SCS-5**：制品管理 --- 依赖项审查防止存在漏洞的包合并

## ISO 27001 控制映射

| ISO 27001 控制 | GHAS 功能 |
|--------------------|--------------|
| A.8.25 安全开发生命周期 | CI/CD 流水线中的 CodeQL |
| A.8.26 应用安全要求 | 针对组织标准的自定义查询包 |
| A.8.28 安全编码 | PR 上的实时扫描 |
| A.8.29 开发和验收中的安全测试 | 带严重性门控的必需状态检查 |
| A.8.31 环境分离 | 分支保护和部署规则 |
