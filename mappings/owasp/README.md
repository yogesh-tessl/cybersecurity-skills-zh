# OWASP Top 10（2025）映射

本目录将仓库中的网络安全技能映射到 [OWASP Top 10](https://owasp.org/www-project-top-ten/) Web 应用安全风险分类。

## 概述

OWASP Top 10 代表了 Web 应用最关键的安全风险。此映射将实操技能连接到每个风险类别，使团队能够针对安全开发和应用安全测试构建有针对性的培训计划。

## OWASP Top 10 2025 技能映射

### A01:2025 -- 访问控制失效（Broken Access Control）

对已认证用户允许执行的操作限制未被正确执行。

| 相关子领域 | 技能数 | 关键主题 |
|-----------|--------|----------|
| web-application-security | 41 | IDOR、权限提升、路径遍历、CORS 配置错误 |
| identity-access-management | 33 | RBAC、ABAC、会话管理、OAuth/OIDC 缺陷 |
| api-security | 28 | 对象级授权失效（BOLA）、功能级授权失效 |
| zero-trust-architecture | 13 | 最小权限执行、微分段 |

**示例技能**：实施 RBAC、测试 IDOR 漏洞、安全配置 OAuth 2.0、执行 API 授权策略。

### A02:2025 -- 密码学失败（Cryptographic Failures）

与密码学相关的失败，导致敏感数据泄露。

| 相关子领域 | 技能数 | 关键主题 |
|-----------|--------|----------|
| cryptography | 13 | TLS 配置、密钥管理、哈希、静态加密 |
| web-application-security | 41 | HTTPS 强制执行、Cookie 安全标志、证书验证 |
| cloud-security | 48 | KMS 配置、密钥管理、传输加密 |
| api-security | 28 | API 传输安全、令牌加密 |

**示例技能**：配置 TLS 1.3、使用 KMS 实现信封加密、保护 JWT 令牌、证书固定。

### A03:2025 -- 注入（Injection）

用户提供的数据在未经适当验证的情况下作为命令或查询的一部分发送给解释器。

| 相关子领域 | 技能数 | 关键主题 |
|-----------|--------|----------|
| web-application-security | 41 | SQL 注入、XSS、命令注入、LDAP 注入 |
| api-security | 28 | GraphQL 注入、NoSQL 注入、头部注入 |
| devsecops | 16 | SAST/DAST 扫描、输入验证、参数化查询 |
| penetration-testing | 23 | 注入测试、载荷构造、WAF 绕过 |

**示例技能**：利用和修复 SQL 注入、测试存储型/反射型 XSS、配置参数化查询、SAST 流水线集成。

### A04:2025 -- 不安全设计（Insecure Design）

与设计和架构缺陷相关的风险，需要更多使用威胁建模和安全设计模式。

| 相关子领域 | 技能数 | 关键主题 |
|-----------|--------|----------|
| devsecops | 16 | 威胁建模、安全 SDLC、安全需求 |
| zero-trust-architecture | 13 | 零信任设计原则、纵深防御 |
| compliance-governance | 5 | 安全架构审查、风险评估框架 |
| web-application-security | 41 | 业务逻辑缺陷、信任边界定义 |

**示例技能**：使用 STRIDE 进行威胁建模、实施安全设计模式、定义信任边界、安全架构审查。

### A05:2025 -- 安全配置错误（Security Misconfiguration）

应用栈中缺少或不正确的安全加固。

| 相关子领域 | 技能数 | 关键主题 |
|-----------|--------|----------|
| cloud-security | 48 | 云服务配置错误、IAM 策略错误、S3 存储桶暴露 |
| container-security | 26 | 容器加固、Kubernetes RBAC、Pod 安全策略 |
| network-security | 33 | 防火墙规则、分段错误、默认凭据 |
| endpoint-security | 16 | 操作系统加固、不必要的服务、默认配置 |

**示例技能**：审计 AWS S3 存储桶权限、加固 Kubernetes 集群、配置安全头、CIS 基准合规。

### A06:2025 -- 易受攻击和过时的组件（Vulnerable and Outdated Components）

使用具有已知漏洞或不再维护的组件。

| 相关子领域 | 技能数 | 关键主题 |
|-----------|--------|----------|
| vulnerability-management | 24 | CVE 跟踪、漏洞扫描、补丁管理 |
| devsecops | 16 | SCA 扫描、依赖管理、SBOM 生成 |
| container-security | 26 | 镜像扫描、基础镜像更新、镜像仓库安全 |
| web-application-security | 41 | 第三方库漏洞、框架更新 |

**示例技能**：运行 Trivy 容器扫描、在 CI/CD 中实施 SCA、生成和分析 SBOM、使用 CVSS/EPSS 进行 CVE 优先级排序。

### A07:2025 -- 身份识别和认证失败（Identification and Authentication Failures）

认证和会话管理中的弱点。

| 相关子领域 | 技能数 | 关键主题 |
|-----------|--------|----------|
| identity-access-management | 33 | MFA 实施、密码策略、会话固定 |
| web-application-security | 41 | 凭据填充防御、暴力破解防护 |
| api-security | 28 | API 密钥管理、OAuth 令牌处理、JWT 验证 |
| phishing-defense | 16 | 凭据钓鱼预防、反钓鱼控制 |

**示例技能**：实施 FIDO2/WebAuthn、配置自适应 MFA、保护 API 认证、检测凭据填充攻击。

### A08:2025 -- 软件和数据完整性失败（Software and Data Integrity Failures）

与未保护完整性的代码和基础设施相关的失败。

| 相关子领域 | 技能数 | 关键主题 |
|-----------|--------|----------|
| devsecops | 16 | CI/CD 流水线安全、代码签名、制品完整性 |
| container-security | 26 | 镜像签名、准入控制、供应链验证 |
| cryptography | 13 | 数字签名、完整性哈希、代码签名证书 |
| vulnerability-management | 24 | 供应链风险、依赖完整性验证 |

**示例技能**：使用 Sigstore 实施容器签名、保护 CI/CD 流水线、验证软件供应链完整性、内容信任执行。

### A09:2025 -- 安全日志和监控失败（Security Logging and Monitoring Failures）

日志记录、检测、监控和主动响应不足。

| 相关子领域 | 技能数 | 关键主题 |
|-----------|--------|----------|
| soc-operations | 33 | SIEM 配置、日志聚合、告警调优 |
| threat-hunting | 35 | 日志分析、检测工程、假设驱动狩猎 |
| incident-response | 24 | 事件检测、基于日志的调查、响应自动化 |
| network-security | 33 | 网络监控、流分析、IDS/IPS 调优 |

**示例技能**：使用 Splunk 分析安全日志、编写 Sigma 检测规则、配置 SIEM 关联规则、实施集中化日志。

### A10:2025 -- 服务端请求伪造（Server-Side Request Forgery, SSRF）

在未验证用户提供的 URL 的情况下获取远程资源。

| 相关子领域 | 技能数 | 关键主题 |
|-----------|--------|----------|
| web-application-security | 41 | SSRF 利用、URL 验证、白名单 |
| cloud-security | 48 | IMDS 利用、云元数据访问、VPC 端点安全 |
| api-security | 28 | API 间 SSRF、Webhook 验证 |
| penetration-testing | 23 | SSRF 检测和利用技术 |

**示例技能**：测试 SSRF 漏洞、保护云元数据端点（IMDSv2）、实施 URL 验证和白名单、检测 API 集成中的 SSRF。

## 交叉引用：OWASP 到 ATT&CK

| OWASP 类别 | 相关 ATT&CK 技术 |
|-----------|-----------------|
| A01：访问控制失效 | T1078（有效账户）、T1548（滥用提权控制机制） |
| A02：密码学失败 | T1557（中间人攻击）、T1040（网络嗅探） |
| A03：注入 | T1190（利用面向公众的应用）、T1059（命令和脚本） |
| A04：不安全设计 | T1195（供应链入侵）、跨领域 |
| A05：安全配置错误 | T1574（劫持执行流）、T1190 |
| A06：易受攻击的组件 | T1190（利用面向公众的应用）、T1195 |
| A07：认证失败 | T1110（暴力破解）、T1539（窃取 Web 会话 Cookie） |
| A08：完整性失败 | T1195（供应链入侵）、T1554（入侵客户端软件） |
| A09：日志失败 | T1070（指标移除）、T1562（削弱防御） |
| A10：SSRF | T1190（利用面向公众的应用） |

## 交叉引用：OWASP 到 NIST CSF 2.0

| OWASP 类别 | NIST CSF 功能 | CSF 类别 |
|-----------|--------------|----------|
| A01：访问控制失效 | 保护 | PR.AA |
| A02：密码学失败 | 保护 | PR.DS |
| A03：注入 | 保护、检测 | PR.DS, DE.AE |
| A04：不安全设计 | 治理、保护 | GV.RM, PR.PS |
| A05：安全配置错误 | 保护 | PR.PS, PR.IR |
| A06：易受攻击的组件 | 识别、治理 | ID.RA, GV.SC |
| A07：认证失败 | 保护 | PR.AA |
| A08：完整性失败 | 保护、治理 | PR.DS, GV.SC |
| A09：日志失败 | 检测 | DE.CM, DE.AE |
| A10：SSRF | 保护、检测 | PR.DS, DE.AE |

## 参考资料

- [OWASP Top 10 项目](https://owasp.org/www-project-top-ten/)
- [OWASP API 安全 Top 10](https://owasp.org/API-Security/) -- 与 api-security 子领域相关
- [OWASP 移动 Top 10](https://owasp.org/www-project-mobile-top-10/) -- 与 mobile-security 子领域相关
- [OWASP 测试指南](https://owasp.org/www-project-web-security-testing-guide/)
- [OWASP ASVS](https://owasp.org/www-project-application-security-verification-standard/) -- 应用安全验证标准
